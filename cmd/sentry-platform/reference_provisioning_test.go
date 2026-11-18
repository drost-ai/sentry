package main

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform/sizing"
)

func TestPlatformSizingReferenceProvisioningShipped(t *testing.T) {
	root := t.TempDir()
	start := time.Date(2025, 1, 6, 0, 0, 0, 0, time.UTC).Unix()
	gw := fixtureInput(t, root, "gateway", &sizing.GatewayScope{Target: "web", Route: "upstream"}, nil)
	sensor := fixtureInput(t, root, "sensor", nil, &sizing.SensorScope{
		Cluster: contract.ClusterIncarnation("synthetic", "9d2643e6-2801-41b6-815c-f53dc14edde8"),
		NodeUID: "2e98199c-4708-415c-bb8f-fd7322eb5a14",
		Sources: []sizing.SensorBinding{
			{Target: "web", Plane: contract.PlaneLog, Source: "sentry-cri"},
			{Target: "web", Plane: contract.PlaneFlow, Source: "tetragon"},
			{Target: "web", Plane: contract.PlaneProcess, Source: "tetragon"},
		},
	})
	plan := sizing.Plan{Format: sizing.PlanFormat, Installation: "synthetic", StartUnix: start, Days: 7, Sources: []sizing.Input{gw, sensor}}
	planPath, reviewPath, state, review := sizingTestPlan(t, root, plan)
	skewedState := filepath.Join(root, "skewed-state")
	var arrivals [60]uint64
	for i := range arrivals {
		arrivals[i] = 100
	}
	for day := range plan.Days {
		for minute := range 1440 {
			at := start + int64(day*86400+minute*60)
			sizingWrite(t, syntheticMinutePath(gw, at), sizingGatewayFixture(gw, at, arrivals))
			sizingWrite(t, syntheticMinutePath(sensor, at), referenceSensorMinute(sensor, at, false))
		}
		if got := collectSizingFixture(t, planPath, state); got.Inserted != 2*1440 {
			t.Fatalf("day %d: %+v", day, got)
		}
		for minute := range 1440 {
			at := start + int64(day*86400+minute*60)
			sizingWrite(t, syntheticMinutePath(sensor, at), referenceSensorMinute(sensor, at, true))
		}
		if got := collectSizingFixture(t, planPath, skewedState); got.Inserted != 2*1440 {
			t.Fatalf("skewed day %d: %+v", day, got)
		}
	}

	const gib = uint64(1 << 30)
	const archive = 452984832000
	ref := readSizingFixture(t, planPath, reviewPath, state)
	if ref.ReferenceProvisioning.Status != "unassessed" || len(ref.ReferenceProvisioning.RoleReserveBytes) != 0 ||
		ref.Envelope == nil || ref.Envelope.SensorEvents.PeakPerSecond != 766 {
		t.Fatalf("missing review assumptions lost observed data or produced reserves: %+v", ref.ReferenceProvisioning)
	}
	review.Provisioning = &sizing.ProvisioningReview{
		Profile: "capacity-4c8g-r1", ReferenceMixSHA256: strings.Repeat("3", 64), WALUnpinnedSinglePrimary: new(true),
		ArchiveAdapter: "local", ArchiveExpiry: "assumed", ArchiveHolds: "assumed_within_horizon",
	}
	sizingWrite(t, reviewPath, review)
	rep := readSizingFixture(t, planPath, reviewPath, state)
	p := rep.ReferenceProvisioning
	if p.Format != "drost.sentry.reference-provisioning.v1" || p.Status != "illustrative" || p.ObservedMixAssessment != "base_batch_shapes_consistent_eligibility_unestablished" ||
		p.CalibrationManifest != "4a183d60faedee29625ec5951c547b350dadf2fed0d7f8d18b8652414dfebe71" ||
		p.ReferenceMixEvidenceSHA256 != "6d85a61b73677c7809f329398c20e541ca9fefbf9aa397ec7c2337234980a873" ||
		p.AllowancePercent != 25 || p.DatabaseRoundingBytes != 4*gib || p.ArchiveRateRounding != 1<<20 ||
		p.Measurements.WALPeakOccupancyBytes != nil || p.Measurements.ArchiveSustainedServiceCapacity != nil ||
		p.Measurements.ArchiveGrowthBytesPerSecond != 5<<20 || p.Measurements.ArchiveShortBytesPerSecond != 8<<20 ||
		!reflect.DeepEqual(p.RoleReserveBytes, map[string]uint64{"postgresql_data": 52 * gib, "postgresql_wal": 36 * gib}) ||
		p.ArchivePolicyAssessment != "assumed_expiry_or_holds" || p.ArchiveExampleBytes == nil ||
		*p.ArchiveExampleBytes != archive || rep.Verdict != "does_not_fit" || rep.Storage.ArchiveBytes != nil {
		t.Fatalf("reference scenario or its limitations: %+v", p)
	}

	skewed := readSizingFixture(t, planPath, reviewPath, skewedState)
	if skewed.Envelope == nil || skewed.Envelope.SensorEvents.PeakPerSecond != 765 ||
		skewed.ReferenceProvisioning.Status != "outside_scope" ||
		skewed.ReferenceProvisioning.ObservedMixAssessment != "contradicts_reference_batch_shapes" ||
		len(skewed.ReferenceProvisioning.RoleReserveBytes) != 0 || skewed.ReferenceProvisioning.ArchiveExampleBytes != nil ||
		len(skewed.ReferenceRates) != 2 {
		t.Fatalf("the attestation overrode a measured 762 log / 1 exec / 1 exit / 1 socket mix: %+v", skewed.ReferenceProvisioning)
	}

	review.Provisioning.ArchiveExpiry = "operator_reported_enforced"
	review.Provisioning.ArchiveHolds = "operator_reported_within_horizon"
	sizingWrite(t, reviewPath, review)
	p = readSizingFixture(t, planPath, reviewPath, state).ReferenceProvisioning
	if p.ArchiveExampleBytes != nil || p.ArchivePolicyAssessment != "outside_scope_or_unbound_policy" {
		t.Fatalf("unbound archive enforcement generated space claims: %+v", p)
	}
	review.Provisioning.ArchivePolicySHA256 = strings.Repeat("4", 64)
	sizingWrite(t, reviewPath, review)
	inventoryPath := filepath.Join(root, "storage.json")
	for _, shared := range []bool{true, false} {
		inv := referenceInventory(shared)
		sizingWrite(t, inventoryPath, inv)
		p = readSizingFixture(t, planPath, reviewPath, state, "-storage-inventory", inventoryPath).ReferenceProvisioning
		if p.ArchivePolicyAssessment != "operator_reported_enforcement" ||
			p.RoleReserveBytes["archive"] != archive || p.Devices == nil || p.Devices.InventorySHA256 == "" ||
			len(p.Devices.UnmappedReserveRoles) != 0 {
			t.Fatalf("operator-reported enforcement and storage snapshot: %+v", p)
		}
		rows := p.Devices.Filesystems
		if shared {
			if len(rows) != 1 || rows[0].ReserveBytes != 88*gib+archive ||
				rows[0].AdditionalBytesNeeded != 88*gib+archive-460*gib || len(rows[0].Roles) != 3 {
				t.Fatalf("shared filesystem arithmetic: %+v", rows)
			}
		} else if len(rows) != 3 || rows[0].ReserveBytes != 52*gib || rows[1].ReserveBytes != 36*gib ||
			rows[2].ReserveBytes != archive || rows[1].AdditionalBytesNeeded != gib || rows[0].AdditionalBytesNeeded != 0 {
			t.Fatalf("split filesystem arithmetic: %+v", rows)
		}
	}

	conflict := referenceInventory(false)
	conflict.Filesystems[2].Roles = append(conflict.Filesystems[2].Roles, "postgresql_wal")
	sizingWrite(t, inventoryPath, conflict)
	_, err := sizingCommand(t, "sizing-report", "-plan", planPath, "-review", reviewPath, "-state-dir", state, "-storage-inventory", inventoryPath)
	if err == nil || !strings.Contains(err.Error(), "storage inventory assigns a role more than once") {
		t.Fatalf("ambiguous WAL device assignment was accepted: %v", err)
	}
	reverse := referenceInventory(false)
	reverse.Paths = reverse.Paths[:2]
	sizingWrite(t, inventoryPath, reverse)
	_, err = sizingCommand(t, "sizing-report", "-plan", planPath, "-review", reviewPath, "-state-dir", state, "-storage-inventory", inventoryPath)
	if err == nil || !strings.Contains(err.Error(), "without a matching path") {
		t.Fatalf("filesystem-only archive role was accepted: %v", err)
	}

	review.Provisioning.ArchiveHolds = "extends_horizon"
	review.Provisioning.WALUnpinnedSinglePrimary = new(false)
	sizingWrite(t, reviewPath, review)
	p = readSizingFixture(t, planPath, reviewPath, state).ReferenceProvisioning
	if p.ArchiveExampleBytes != nil || p.RoleReserveBytes["archive"] != 0 || p.RoleReserveBytes["postgresql_wal"] != 0 ||
		p.RoleReserveBytes["postgresql_data"] != 52*gib {
		t.Fatalf("pinning and extended holds must not have finite reserves: %+v", p)
	}

	review.GrowthPercent = new(uint64(10))
	sizingWrite(t, reviewPath, review)
	outside := readSizingFixture(t, planPath, reviewPath, state)
	if outside.ReferenceProvisioning.Status != "outside_scope" || len(outside.ReferenceProvisioning.RoleReserveBytes) != 0 ||
		outside.Verdict != "does_not_fit" {
		t.Fatalf("out-of-envelope scenario generated reserves: %+v", outside.ReferenceProvisioning)
	}
}

func referenceSensorMinute(input sizing.Input, at int64, skewed bool) map[string]any {
	// One-second totals represent the ordinary reference sensor mix. The
	// same counts are serialized through the current emitter's v2 format.
	perSecond := map[string]uint64{
		contract.SensorLogFragment: 549, contract.SensorSocket: 80,
		contract.SensorProcessExit: 67, contract.SensorProcessExec: 69,
	}
	if skewed {
		perSecond = map[string]uint64{contract.SensorLogFragment: 762, contract.SensorSocket: 1,
			contract.SensorProcessExit: 1, contract.SensorProcessExec: 1}
	}
	doc := sizingSensorFixture(input, at, [60]uint64{}, "observed", false)
	var rows []any
	for _, binding := range input.Sensor.Sources {
		var counts []any
		for _, kind := range contract.SensorKinds {
			if (&contract.SensorRecord{Kind: kind}).Plane() != binding.Plane {
				continue
			}
			var events, lengths [60]uint64
			for i := range events {
				events[i] = perSecond[kind]
				if !skewed && kind == contract.SensorProcessExec {
					// Counted-time fluctuations leave the base window
					// composition unchanged. The rate screen is separate.
					if i%2 == 0 {
						events[i]++
					} else {
						events[i]--
					}
				}
				if kind == contract.SensorLogFragment {
					lengths[i] = events[i] * 900
				}
			}
			counts = append(counts, map[string]any{"kind": kind, "events": perSecond[kind] * 60, "log_bytes": lengths[0] * 60,
				"events_by_second": events, "log_bytes_by_second": lengths})
		}
		rows = append(rows, map[string]any{"target": binding.Target, "plane": binding.Plane, "source": binding.Source,
			"coverage": "observed", "indeterminate": false, "counts": counts})
	}
	doc["sources"] = rows
	return doc
}

func referenceInventory(shared bool) contract.StorageInventory {
	const gib = uint64(1 << 30)
	inventory := contract.StorageInventory{Format: contract.StorageInventoryFormat, At: time.Unix(1795000000, 0).UTC(),
		Installation: "synthetic", Status: "measured"}
	roles := []string{"postgresql_data", "postgresql_wal", "archive"}
	devices := []string{"8:1", "8:2", "8:3"}
	available := []uint64{52 * gib, 35 * gib, 425 * gib}
	for i, role := range roles {
		device := devices[i]
		if shared {
			device = devices[0]
		}
		inventory.Paths = append(inventory.Paths, contract.StoragePath{Role: role, Status: "measured",
			Device: device, RequiredBytes: gib, Path: "/private/synthetic-do-not-export"})
		if !shared {
			inventory.Filesystems = append(inventory.Filesystems, contract.StorageFilesystem{Device: device,
				Roles: []string{role}, TotalBytes: 500 * gib, AvailableBytes: available[i], RequiredBytes: gib})
		}
	}
	if shared {
		inventory.Filesystems = []contract.StorageFilesystem{{Device: devices[0], Roles: roles,
			TotalBytes: 500 * gib, AvailableBytes: 460 * gib, RequiredBytes: 3 * gib}}
	}
	return inventory
}
