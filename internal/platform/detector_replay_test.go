//go:build detectorreplay

package platform_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

// TestRetainedDetectorDiagnostic runs detector batches against a mutable
// diagnostic copy of a preserved failed catalog and reports the complete
// error chain that production logging deliberately withholds. It offers no
// traffic and qualifies nothing. A successful batch advances the copy's
// detector checkpoint; a failed batch rolls back.
func TestRetainedDetectorDiagnostic(t *testing.T) {
	root := os.Getenv("SENTRY_RETAINED_DETECTOR_ROOT")
	if root == "" {
		t.Skip("requires an owner-created diagnostic copy")
	}
	marker, err := os.ReadFile(os.Getenv("SENTRY_RETAINED_DETECTOR_MARKER"))
	if err != nil || !strings.Contains(string(marker), "VERIFIED_FORENSIC_ARCHIVE") {
		t.Fatal("diagnostic copy lacks preserved-source marker")
	}
	open := func(groups *store.GroupRetention) *store.Store {
		cfg := &platform.Config{Format: platform.ConfigFormat, Installation: "local-test", StateDir: "platform-state", KeyFile: "secrets/platform.key",
			CustodyRuntime: platform.SealedCustodyV1, GroupRetention: groups, Archive: &platform.ArchiveConfig{ExperimentalIndexedWork: true},
			Metadata: &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 600, HardCapBytes: 1 << 30, ControlReserveBytes: 8 << 20, ConsumerLagDegradedSeconds: 2, GapAlertSeconds: 86400}},
			Catalog:  &platform.CatalogConfig{Backend: "postgresql", PostgreSQL: &platform.PostgreSQLConfig{DSNFile: "secrets/catalog.dsn", Schema: "sentry_local_test", AllowInsecureLocal: true}}}
		cfg.SetDir(root)
		st, err := platform.OpenStore(cfg, slog.New(slog.NewJSONHandler(os.Stderr, nil)))
		if err != nil {
			t.Fatal("open store:", err)
		}
		return st
	}
	secret, err := os.ReadFile(filepath.Join(root, "secrets/catalog.dsn"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	db, err := pgcat.Open(ctx, pgcat.Options{DSN: strings.TrimSpace(string(secret)), Schema: "sentry_local_test", Owner: "sentry-platform/local-test", AllowInsecureLocal: true})
	cancel()
	if err != nil {
		t.Fatal("open catalog:", err)
	}
	st, err := store.Open(store.Options{ExperimentalScopedNativeReads: true, Dir: filepath.Join(root, "platform-state"), KeyFile: filepath.Join(root, "secrets/platform.key"), Catalog: db, Installation: "local-test", ProtectedConsumers: []string{detect.CheckpointName}})
	if err != nil {
		db.Close()
		t.Fatal("open store for configuration:", err)
	}
	var groups store.GroupRetention
	var found bool
	if err := st.View(func(tx *store.Tx) error {
		var err error
		found, err = tx.Get("evidence_group_config", "current", &groups)
		return err
	}); err != nil || !found {
		t.Fatal("persisted group configuration:", found, err)
	}
	st.Close()
	st = open(&groups)
	defer st.Close()

	report := map[string]any{"group_configuration": groups}
	state := func() map[string]any {
		out := map[string]any{}
		st.View(func(tx *store.Tx) error {
			head, floor := tx.Head()
			out["journal_head"], out["journal_floor"], out["checkpoint"] = head, floor, tx.Checkpoint(detect.CheckpointName)
			return nil
		})
		return out
	}
	report["before"] = state()
	det := detect.New(st, slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	var attempts []map[string]any
	for i := 0; i < 6; i++ {
		n, err := det.ProcessAvailable()
		a := map[string]any{"attempt": i, "consumed": n, "state_after": state()}
		if err != nil {
			var chain []map[string]string
			for e := err; e != nil; e = errors.Unwrap(e) {
				chain = append(chain, map[string]string{"type": fmt.Sprintf("%T", e), "text": e.Error()})
			}
			a["error_chain"] = chain
			a["is_integrity"] = errors.Is(err, store.ErrIntegrity)
		}
		attempts = append(attempts, a)
		if err == nil && n == 0 {
			break
		}
	}
	report["attempts"] = attempts
	data, _ := json.MarshalIndent(report, "", " ")
	if out := os.Getenv("SENTRY_RETAINED_DETECTOR_REPORT"); out != "" {
		if err := os.WriteFile(filepath.Clean(out), append(data, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%s", data)
}

// TestRetainedProtectionCensus tallies protected-evidence claims in a
// diagnostic copy by owner kind. It runs read transactions only (opening the
// catalog still registers this process as its owner).
func TestRetainedProtectionCensus(t *testing.T) {
	root := os.Getenv("SENTRY_RETAINED_DETECTOR_ROOT")
	if root == "" {
		t.Skip("requires an owner-created diagnostic copy")
	}
	marker, err := os.ReadFile(os.Getenv("SENTRY_RETAINED_DETECTOR_MARKER"))
	if err != nil || !strings.Contains(string(marker), "VERIFIED_FORENSIC_ARCHIVE") {
		t.Fatal("diagnostic copy lacks preserved-source marker")
	}
	secret, err := os.ReadFile(filepath.Join(root, "secrets/catalog.dsn"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	db, err := pgcat.Open(ctx, pgcat.Options{DSN: strings.TrimSpace(string(secret)), Schema: "sentry_local_test", Owner: "sentry-platform/local-test", AllowInsecureLocal: true})
	cancel()
	if err != nil {
		t.Fatal("open catalog:", err)
	}
	st, err := store.Open(store.Options{ExperimentalScopedNativeReads: true, Dir: filepath.Join(root, "platform-state"), KeyFile: filepath.Join(root, "secrets/platform.key"), Catalog: db, Installation: "local-test", ProtectedConsumers: []string{detect.CheckpointName}})
	if err != nil {
		db.Close()
		t.Fatal("open store:", err)
	}
	defer st.Close()

	type kindTally struct {
		Claims        int   `json:"claims"`
		RawClaims     int   `json:"raw_claims"`
		Owners        int   `json:"distinct_owners"`
		SoleRecords   int   `json:"records_only_this_kind"`
		SoleReserved  int64 `json:"reserved_bytes_only_this_kind"`
		OwnersMissing int   `json:"incident_owners_without_head,omitempty"`
		owners        map[string]bool
	}
	kinds := map[string]*kindTally{}
	report := map[string]any{}
	var exceptions []store.GroupException
	err = st.View(func(tx *store.Tx) error {
		var usage map[string]any
		if _, err := tx.Get("evidence_group_protected_usage", "current", &usage); err != nil {
			return err
		}
		report["usage"] = usage
		return tx.ForEach("evidence_group_exceptions", "", "", func(_ string, raw []byte) error {
			var x store.GroupException
			if err := json.Unmarshal(raw, &x); err != nil {
				return err
			}
			exceptions = append(exceptions, x)
			return nil
		})
	})
	if err != nil {
		t.Fatal("exceptions:", err)
	}
	var reserved, actual int64
	multi, rawExpired, derivedExpired, missing := 0, 0, 0, 0
	groups := map[string]int{}
	ownersPer := map[int]int{}
	for start := 0; start < len(exceptions); start += 128 {
		chunk := exceptions[start:min(start+128, len(exceptions))]
		err = st.View(func(tx *store.Tx) error {
			for _, x := range chunk {
				reserved += x.ReservedBytes
				groups[x.Group]++
				ownersPer[len(x.Owners)]++
				seen := map[string]bool{}
				for key, raw := range x.Owners {
					kind, owner, _ := strings.Cut(key, "\x00")
					k := kinds[kind]
					if k == nil {
						k = &kindTally{owners: map[string]bool{}}
						kinds[kind] = k
					}
					k.Claims++
					if raw {
						k.RawClaims++
					}
					k.owners[owner] = true
					seen[kind] = true
				}
				if len(seen) > 1 {
					multi++
				} else {
					for kind := range seen {
						kinds[kind].SoleRecords++
						kinds[kind].SoleReserved += x.ReservedBytes
					}
				}
				rec, err := tx.MetadataRecord(x.EvidenceID)
				if err != nil {
					return err
				}
				switch {
				case !rec.Found:
					missing++
				case rec.DerivedExpiredAt != nil:
					derivedExpired++
				case rec.RawExpiredAt != nil:
					rawExpired++
				}
				for _, b := range []string{"records", "record_envelopes", "sensor_observations", "custody"} {
					actual += int64(len(tx.GetRaw(b, x.EvidenceID)))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal("exception members:", err)
		}
	}
	incidents, undecoded := 0, 0
	var oldest, newest time.Time
	updated := map[string]int{}
	heads := map[string]bool{}
	byEvidence := 0
	perIncident := map[string]int{}
	err = st.View(func(tx *store.Tx) error {
		if err := tx.ForEach("incident_head", "", "", func(key string, raw []byte) error {
			incidents++
			heads[key] = true
			var s struct {
				IncidentID string    `json:"incident_id"`
				UpdatedAt  time.Time `json:"updated_at"`
			}
			if json.Unmarshal(raw, &s) != nil || s.UpdatedAt.IsZero() {
				undecoded++
				return nil
			}
			heads[s.IncidentID] = true
			if oldest.IsZero() || s.UpdatedAt.Before(oldest) {
				oldest = s.UpdatedAt
			}
			if s.UpdatedAt.After(newest) {
				newest = s.UpdatedAt
			}
			updated[s.UpdatedAt.UTC().Format("2006-01-02T15:04")[:15]+"0"]++
			return nil
		}); err != nil {
			return err
		}
		return tx.ForEach("incident_by_evidence", "", "", func(_ string, raw []byte) error {
			byEvidence++
			perIncident[string(raw)]++
			return nil
		})
	})
	if err != nil {
		t.Fatal("incidents:", err)
	}
	evidenceHist := map[string]int{}
	for _, n := range perIncident {
		switch {
		case n == 1:
			evidenceHist["1"]++
		case n < 8:
			evidenceHist["2-7"]++
		case n < 64:
			evidenceHist["8-63"]++
		default:
			evidenceHist["64"]++
		}
	}
	for kind, k := range kinds {
		k.Owners = len(k.owners)
		if kind == "incident" {
			for owner := range k.owners {
				if !heads[owner] {
					k.OwnersMissing++
				}
			}
		}
	}
	report["exceptions"] = map[string]any{"records": len(exceptions), "reserved_bytes": reserved, "actual_row_bytes": actual, "records_with_several_owner_kinds": multi,
		"owner_count_histogram": ownersPer, "groups_with_exceptions": len(groups), "record_missing": missing, "raw_expired": rawExpired, "derived_expired": derivedExpired}
	report["by_owner_kind"] = kinds
	report["incidents"] = map[string]any{"heads": incidents, "undecoded_heads": undecoded, "oldest_update": oldest, "newest_update": newest, "updated_per_10min": updated,
		"evidence_links": byEvidence, "incidents_with_links": len(perIncident), "links_per_incident": evidenceHist}
	data, _ := json.MarshalIndent(report, "", " ")
	if out := os.Getenv("SENTRY_RETAINED_DETECTOR_REPORT"); out != "" {
		if err := os.WriteFile(filepath.Clean(out), append(data, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%s", data)
}
