package store

import (
	"errors"
	"fmt"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func scanPageFixture(t *testing.T, duplicateAt int) (*Store, int) {
	t.Helper()
	e := newEnv(t)
	s := e.open(t, nil)
	t.Cleanup(func() { s.Close() })
	if err := s.EnableGroupedCatalog(4); err != nil {
		t.Fatal(err)
	}
	count := 600
	if err := s.Update(func(tx *Tx) error {
		for _, group := range []string{"page_first"} {
			if err := tx.CreateCatalogGroup(group); err != nil {
				return err
			}
		}
		restore, err := tx.RouteGroup("page_first", "sensor_index")
		if err != nil {
			return err
		}
		for i := 0; i < count; i++ {
			if err := tx.PutRaw("sensor_index", fmt.Sprintf("k%04d", i), []byte("value")); err != nil {
				return err
			}
		}
		restore()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if duplicateAt >= 0 {
		// A second native transaction is intentional: one Store overlay has one
		// value per global key, so two routed puts in it overwrite rather than
		// construct the corruption this regression needs to detect.
		if err := s.Update(func(tx *Tx) error {
			native, err := tx.nativeGroups()
			if err != nil {
				return err
			}
			if err := native.CreateGroup("page_second"); err != nil {
				return err
			}
			return native.PutGroup("page_second", "sensor_index", []byte(fmt.Sprintf("k%04d", duplicateAt)), []byte("duplicate"))
		}); err != nil {
			t.Fatal(err)
		}
	}
	return s, count
}

func TestGroupedScanFindsDuplicateAtMergePageBoundary(t *testing.T) {
	for _, position := range []int{127, 255, 383, 511} {
		t.Run(fmt.Sprint(position), func(t *testing.T) {
			s, _ := scanPageFixture(t, position)
			err := s.View(func(tx *Tx) error {
				return tx.ForEach("sensor_index", "", "", func(string, []byte) error { return nil })
			})
			if !errors.Is(err, catalog.ErrDuplicateGroupedKey) {
				t.Fatal("duplicate crossed merge frontier without error", position, err)
			}
		})
	}
}

func TestGroupedScanSmallHintDoesNotReadLargeUnusedPage(t *testing.T) {
	s, _ := scanPageFixture(t, -1)
	var reads uint64
	if err := s.View(func(tx *Tx) error {
		report := tx.btx.(catalog.GroupWorkReporter)
		before := report.GroupWork()
		key, value, found, err := tx.SeekAfter("sensor_index", "", "k0000")
		after := report.GroupWork()
		reads = after.Reads - before.Reads
		if err != nil {
			return err
		}
		if !found || key != "k0001" || string(value) != "value" {
			t.Fatal(key, string(value), found)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("single-row seek native read requests=%d", reads)
	if reads > 4 {
		t.Fatal("single-row hint still drains a large native page", reads)
	}
}
