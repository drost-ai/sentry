package store

import (
	"errors"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

type pendingHeadCatalogProbe struct {
	catalog.Tx
	registryReads, headReads int
	registryErr, headErr     error
}

func (p *pendingHeadCatalogProbe) Writable() bool { return false }

func (p *pendingHeadCatalogProbe) MembershipGroupsForBucket(string) ([]catalog.GroupState, error) {
	p.registryReads++
	return nil, p.registryErr
}

func (p *pendingHeadCatalogProbe) OrdinaryCustodyPendingHead(int) (int, []byte, error) {
	p.headReads++
	return 1, []byte("first"), p.headErr
}

func TestOrdinaryPendingHeadKeepsFlatDependencyAndStickyErrors(t *testing.T) {
	registryErr := errors.New("unavailable native registry")
	aggregateErr := errors.New("unavailable ordinary read")
	probe := &pendingHeadCatalogProbe{registryErr: registryErr}
	flat := newTx(&Store{}, probe)
	n, first, handled, err := flat.OrdinaryCustodyPendingHead(1)
	if n != 1 || first != "first" || !handled || err != nil || probe.registryReads != 0 || probe.headReads != 1 {
		t.Fatalf("flat head added a native dependency: count=%d first=%q handled=%t error=%v registry=%d heads=%d", n, first, handled, err, probe.registryReads, probe.headReads)
	}
	probe.headErr = aggregateErr
	_, _, handled, err = flat.OrdinaryCustodyPendingHead(1)
	if !handled || err != aggregateErr || flat.err != aggregateErr || probe.registryReads != 0 {
		t.Fatalf("flat SQL failure not sticky: handled=%t error=%v transaction=%v registry=%d", handled, err, flat.err, probe.registryReads)
	}
	grouped := newTx(&Store{hasGroups: true}, probe)
	_, _, handled, err = grouped.OrdinaryCustodyPendingHead(1)
	if handled || err != registryErr || grouped.err != registryErr || probe.registryReads != 1 || probe.headReads != 2 {
		t.Fatalf("grouped registry failure hidden: handled=%t error=%v transaction=%v registry=%d heads=%d", handled, err, grouped.err, probe.registryReads, probe.headReads)
	}
}
