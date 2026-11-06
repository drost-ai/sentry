package pgcat

import (
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/catalogtest"
	"testing"
)

func TestNativeGroups(t *testing.T) {
	catalogtest.RunGroups(t, func(t *testing.T) catalog.Backend { _, db := setup(t); return open(t, db) })
}
