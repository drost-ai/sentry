package preparedpublication

import (
	"context"
	"testing"

	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/jackc/pgx/v5"
)

func TestCollectionHasNoExternalEffectsInsideRetriedTransactions(t *testing.T) {
	for _, phase := range []string{"authorize", "complete"} {
		t.Run(phase, func(t *testing.T) {
			f := setup(t, "postgresql")
			p := prepare(t, f, 0, 1)
			if _, err := f.r.Publish(ctx, p, validate); err != nil {
				t.Fatal(err)
			}
			retireAll(t, f, p)
			d := &deleteStore{Store: f.r.parts[0].Deleter}
			f.r.parts[0].Deleter = d
			var probe *pgtest.RetryProbe
			if phase == "authorize" {
				probe = f.pg.FailCommitOnce(t, "publication_test", intentsBucket, []byte(p.ID()), func(context.Context, *pgx.Conn) error {
					_, err := f.r.parts[0].Reader.Head(ctx, p.version.Key, p.version.VersionID)
					return err
				})
			} else {
				d.after = func() { probe = f.pg.FailCommitOnce(t, "publication_test", intentsBucket, []byte(p.ID()), nil) }
			}
			out, err := f.r.Collect(ctx, p.ID(), eligible)
			if probe == nil {
				t.Fatal("retry probe did not run")
			}
			probe.Wait(t)
			if err != nil || out.State != "collected" {
				t.Fatal(out, err)
			}
			d.mu.Lock()
			defer d.mu.Unlock()
			if len(d.keys) != 1 {
				t.Fatal("a retried catalog callback repeated physical deletion", d.keys)
			}
		})
	}
}
