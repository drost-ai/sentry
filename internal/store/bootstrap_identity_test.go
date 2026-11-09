package store

import (
	"github.com/drost-ai/sentry/internal/contract"
	"testing"
)

func TestBootstrapCatalogIdentityIsAtomicAndCannotAdoptAnotherCatalog(t *testing.T) {
	e := newEnv(t)
	id := contract.NewID("ct")
	opts := Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, BootstrapCatalogID: id}
	s, err := e.tryOpen(opts)
	if err != nil {
		t.Fatal(err)
	}
	if s.CatalogID() != id {
		t.Fatal("bootstrap did not commit expected identity", s.CatalogID())
	}
	s.Close()
	s, err = e.tryOpen(opts)
	if err != nil {
		t.Fatal("identical bootstrap retry failed", err)
	}
	s.Close()
	opts.BootstrapCatalogID = contract.NewID("ct")
	if s, err := e.tryOpen(opts); err == nil {
		s.Close()
		t.Fatal("bootstrap adopted different existing identity")
	}
	opts.BootstrapCatalogID = id
	s, err = e.tryOpen(opts)
	if err != nil {
		t.Fatal("refused bootstrap changed original catalog", err)
	}
	defer s.Close()
	if s.CatalogID() != id {
		t.Fatal("identity rewritten")
	}
}
