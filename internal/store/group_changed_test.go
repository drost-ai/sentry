package store

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestGroupChangedSitesAreCountedThroughJoinedAndWrappedErrors(t *testing.T) {
	a := groupChanged()
	b := groupChanged()
	joined := errors.Join(a, fmt.Errorf("group eg_1: %w", errors.Join(b, a)), errors.New("unrelated"), catalog.ErrGroupChanged)
	sites := GroupChangedSites(joined)
	if len(sites) != 2 || sites[0][len(sites[0])-3:] != " x2" || sites[1][len(sites[1])-3:] != " x1" {
		t.Fatalf("sites %q", sites)
	}
	if !errors.Is(joined, catalog.ErrGroupChanged) || GroupChangedSite(a) == "" {
		t.Fatal("a located conflict is no longer the catalog's group-changed error")
	}
	if got := GroupChangedSites(errors.New("other")); !reflect.DeepEqual(got, []string{}) {
		t.Fatalf("sites of an unrelated error: %q", got)
	}
}
