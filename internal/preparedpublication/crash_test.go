package preparedpublication

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/seal"
)

type crashDelete struct{ objstore.Store }

func (d crashDelete) DeleteVersion(context.Context, string, string) error {
	fmt.Println("publication-crash-boundary")
	select {}
}

type crashRead struct{ objstore.Store }

func (d crashRead) GetRange(context.Context, string, string, int64, int64) (io.ReadCloser, error) {
	fmt.Println("publication-crash-boundary")
	select {}
}
func TestCollectionCrashChild(t *testing.T) {
	mode := os.Getenv("SENTRY_PUBLICATION_CRASH_MODE")
	if mode == "" {
		return
	}
	life, err := OpenLifetime(os.Getenv("SENTRY_PUBLICATION_CRASH_SCOPE"))
	if err != nil {
		t.Fatal(err)
	}
	defer life.Close()
	db, err := boltcat.Open(os.Getenv("SENTRY_PUBLICATION_CRASH_CATALOG"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key, err := seal.NewKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	parts := make([]Partition, 2)
	for i := range parts {
		parts[i], err = life.LocalPartition("sentry-test", i)
		if err != nil {
			t.Fatal(err)
		}
	}
	if mode == "delete" {
		parts[0].Deleter = crashDelete{parts[0].Deleter}
	} else {
		parts[0].Reader = crashRead{parts[0].Reader}
	}
	r, err := Open(ctx, db, key, "sentry-test", "history-one", parts, life)
	if err != nil {
		t.Fatal(err)
	}
	id := os.Getenv("SENTRY_PUBLICATION_CRASH_INTENT")
	if mode == "delete" {
		_, err = r.Collect(ctx, id, eligible)
	} else {
		var in intent
		err = db.View(ctx, func(tx catalog.Tx) error { var err error; in, err = r.loadIntent(tx, id); return err })
		if err == nil {
			_, _, err = r.Read(ctx, in.Facts[0].Identity)
		}
	}
	t.Fatalf("crash barrier was not reached: %v", err)
}
func TestPhysicalRecoveryAfterProcessDeath(t *testing.T) {
	for _, mode := range []string{"read", "delete"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t, "bbolt")
			p := prepare(t, f, 0, 1)
			if _, err := f.r.Publish(ctx, p, validate); err != nil {
				t.Fatal(err)
			}
			if mode == "delete" {
				retireAll(t, f, p)
			}
			path := f.db.Describe().Location
			scope := f.r.life.path
			if err := f.r.life.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.db.Close(); err != nil {
				t.Fatal(err)
			}
			childCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(childCtx, os.Args[0], "-test.run=^TestCollectionCrashChild$")
			cmd.Env = append(os.Environ(), "SENTRY_PUBLICATION_CRASH_MODE="+mode, "SENTRY_PUBLICATION_CRASH_SCOPE="+scope, "SENTRY_PUBLICATION_CRASH_CATALOG="+path, "SENTRY_PUBLICATION_CRASH_INTENT="+p.ID())
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			reached := make(chan bool, 1)
			go func() {
				scan := bufio.NewScanner(out)
				for scan.Scan() {
					if scan.Text() == "publication-crash-boundary" {
						reached <- true
						return
					}
				}
				reached <- false
			}()
			select {
			case yes := <-reached:
				if !yes {
					cmd.Wait()
					t.Fatalf("child exited before boundary: %s", stderr.String())
				}
			case <-childCtx.Done():
				cmd.Wait()
				t.Fatal("child boundary timeout", stderr.String())
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err == nil {
				t.Fatal("child was not interrupted")
			}
			life, err := OpenLifetime(scope)
			if err != nil {
				t.Fatal(err)
			}
			defer life.Close()
			db, err := boltcat.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			parts := make([]Partition, 2)
			for i := range parts {
				parts[i], err = life.LocalPartition("sentry-test", i)
				if err != nil {
					t.Fatal(err)
				}
			}
			next, err := Open(ctx, db, f.r.key, "sentry-test", "history-one", parts, life)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "read" {
				out, err := next.Collect(ctx, p.ID(), eligible)
				if err != nil || !out.Blocked || out.ReapedPins != 1 {
					t.Fatal("dead reader pin was not recovered safely", out, err)
				}
				if _, _, err := next.Read(ctx, p.reservation.Facts[0].Identity); err != nil {
					t.Fatal("reader crash lost live evidence", err)
				}
				if err := next.Retire(ctx, p.reservation.Facts[0].Identity, eligible); err != nil {
					t.Fatal(err)
				}
			}
			collected, err := next.Collect(ctx, p.ID(), eligible)
			if err != nil || collected.State != "collected" || collected.Version != p.version {
				t.Fatal("crash recovery changed deletion scope", collected, err)
			}
		})
	}
}
