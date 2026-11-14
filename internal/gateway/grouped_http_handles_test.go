package gateway_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

// A control built from the handles of a grouped exchange: the handle exists
// only in the exchange's group until an action adopts it. Creating the
// action copies the sealed entry into the dictionary in the action's own
// transaction; the control then compiles, verifies and enforces, and keeps
// doing so across a restart, exactly as with the ordinary layout. A handle
// nobody adopted stays out of the dictionary.
//
// Not covered here, and required before the retirement fence comes off:
// adoption racing the group's retirement, and verification after the group
// is retired and collected.
func TestControlFromAGroupedExchangeAdoptsItsHandles(t *testing.T) {
	for _, grouped := range []bool{false, true} {
		t.Run(fmt.Sprintf("grouped=%v", grouped), func(t *testing.T) {
			// The release runtime: sealed-group custody on PostgreSQL, the
			// only place grouped HTTP exists.
			e := enforcementEnv(t, testenv.Options{InlineCommit: true, GroupedHTTP: grouped, Archive: "local", Catalog: "postgresql", CustodyRuntime: platform.SealedCustodyV1,
				GroupRetention: &store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: "routine", CustodyOverdueNanos: int64(10 * time.Minute),
					BucketSeconds: 600, RawSeconds: 3600, DerivedSeconds: 3600, JournalSeconds: 3600, HistorySeconds: 3600, Slots: 64, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20, ArchiveMaxRecords: 256},
				Metadata:    &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 3600, HardCapBytes: 1 << 30, ControlReserveBytes: 8 << 20}},
				ArchiveTune: func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = true; a.SegmentMaxAgeSeconds = 3600 }})
			const adoptedPath, otherPath = "/grouped-private-path-adopted", "/grouped-private-path-not-adopted"
			send(t, e.env, "GET", adoptedPath, "adopt-1", "X-Review-Flag", "1")
			send(t, e.env, "GET", otherPath, "other-1")
			adopted, _ := finalTransaction(t, e.env, "adopt-1")
			other, _ := finalTransaction(t, e.env, "other-1")
			var feats contract.FeaturePage
			if code := e.defender(t, "POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: []string{adopted, other}}, &feats); code != 200 || len(feats.Features) != 2 {
				t.Fatalf("features %d %+v", code, feats)
			}
			handles := map[string]string{}
			for _, f := range feats.Features {
				handles[f.EvidenceID] = f.Path.Handle
			}
			// where reports, for a handle: in the dictionary, in a group.
			where := func(handle string) (dictionary, group bool) {
				t.Helper()
				if err := e.env.Store().View(func(tx *store.Tx) error {
					dictionary = tx.GetRaw("match_handles", handle) != nil
					raw, err := tx.GroupHandle(handle)
					group = raw != nil
					if err != nil {
						return err
					}
					// Whatever holds it, the platform can open it.
					r, found, err := features.Resolve(tx, "demo-web", handle)
					if err != nil || !found || r.Kind != features.KindPath {
						t.Fatalf("handle %s unresolvable: found %v kind %q err %v", handle, found, r.Kind, err)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				return dictionary, group
			}
			if err := e.env.Store().View(func(tx *store.Tx) error {
				for _, id := range []string{adopted, other} {
					g, err := tx.EvidenceGroupFor(id)
					if err != nil {
						return err
					}
					if (g != nil) != grouped {
						t.Fatalf("fixture: %s grouped %v, layout grouped %v", id, g != nil, grouped)
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			for _, h := range handles {
				if dictionary, group := where(h); dictionary != !grouped || group != grouped {
					t.Fatalf("before any action: handle in dictionary %v, in a group %v, layout grouped %v", dictionary, group, grouped)
				}
			}
			// A handle from another target, or unknown, is still refused.
			if got := e.actExpectingRefusal(t, &contract.RequestPredicate{Route: &contract.RouteSelector{PathHandle: "mh_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}); got != contract.ErrPolicyInvalid {
				t.Fatalf("an unknown handle was not refused as an invalid policy: %s", got)
			}
			if dictionary, _ := where(handles[other]); dictionary != !grouped {
				t.Fatal("a refused action changed the dictionary")
			}
			pred := &contract.RequestPredicate{Route: &contract.RouteSelector{PathHandle: handles[adopted]}, Headers: []contract.FieldCondition{{Name: "x-review-flag", Op: "present"}}}
			control := e.actWithReason(t, pred, "grouped handle adoption")
			if dictionary, _ := where(handles[adopted]); !dictionary {
				t.Fatal("the action exists and its handle is not in the dictionary")
			}
			if dictionary, group := where(handles[other]); dictionary != !grouped || group != grouped {
				t.Fatalf("a handle no action uses moved: dictionary %v group %v", dictionary, group)
			}
			e.waitState(t, control.ActionID, contract.StateVerified)
			if r := send(t, e.env, "GET", adoptedPath, "adopt-2", "X-Review-Flag", "1"); r.StatusCode != 403 {
				t.Fatalf("the control is not enforced: %d", r.StatusCode)
			}
			if r := send(t, e.env, "GET", otherPath, "other-2"); r.StatusCode == 403 {
				t.Fatal("an unrelated path was denied")
			}
			e.env.StopGateway()
			e.env.StopPlatform()
			e.env.StartPlatform()
			e.env.StartGateway()
			if r := send(t, e.env, "GET", adoptedPath, "adopt-3", "X-Review-Flag", "1"); r.StatusCode != 403 {
				t.Fatalf("the control was lost across a restart: %d", r.StatusCode)
			}
			if got := e.action(t, control.ActionID); !contract.IsActiveState(got.State) {
				t.Fatalf("control after restart: %s", got.State)
			}
			if dictionary, _ := where(handles[adopted]); !dictionary {
				t.Fatal("the adopted handle is gone after a restart")
			}
			// Revoking the control releases its reference; the dictionary row
			// follows the ordinary counted lifecycle from there.
			if code := e.defender(t, "POST", "/v1/actions/"+control.ActionID+"/revoke", contract.RevokeRequest{Reason: "adoption test"}, nil); code != 200 {
				t.Fatalf("revoke %d", code)
			}
			e.waitState(t, control.ActionID, contract.StateReverted)
		})
	}
}

// actExpectingRefusal previews a deny action that must be refused (a
// predicate is compiled at preview, before any action exists) and returns
// the error code.
func (e *enforcement) actExpectingRefusal(t *testing.T, deny *contract.RequestPredicate) contract.ErrorCode {
	t.Helper()
	var body contract.ErrorBody
	code := e.defender(t, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: deny}, &body)
	if code < 400 {
		t.Fatalf("the preview was accepted: %d", code)
	}
	return body.Error.Code
}
