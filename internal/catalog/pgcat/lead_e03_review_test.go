package pgcat

import (
	"github.com/drost-ai/sentry/internal/catalog"
	"net/url"
	"testing"
)

func TestLeadE03DurableCatalogRejectsOrOverridesAsyncCommit(t *testing.T) {
	_, db := setup(t)
	u, err := url.Parse(db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("synchronous_commit", "off")
	u.RawQuery = q.Encode()
	b, err := Open(ctx, Options{DSN: u.String(), Schema: "sentry_cat", AllowInsecureLocal: true})
	if err != nil {
		return
	}
	defer b.Close()
	var setting string
	err = b.Update(ctx, func(tx catalog.Tx) error {
		p := tx.(*ptx)
		if err := p.tx.QueryRow(ctx, "SHOW synchronous_commit").Scan(&setting); err != nil {
			return err
		}
		return tx.Put("ordinary", []byte("key"), []byte("value"))
	})
	if err == nil && setting == "off" {
		t.Fatal("catalog reports successful commit with synchronous_commit=off")
	}
}
