package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"os"
	"unicode/utf8"

	"github.com/drost-ai/sentry/internal/contract"
)

// MaterializeNativeCustody detaches one exception, preserving its effective
// prior rather than inventing pending state. Legacy payload/projection/custody
// and reference accounting must be installed before exclusion becomes visible.
// The callback may add full archive-specific fields that Store does not own.
func (t *Tx) MaterializeNativeCustody(id string, writeCustody func(*Tx, NativeCustody) error) (bool, error) {
	return t.materializeNativeCustody(id, false, writeCustody)
}

// QuarantineNativeCustody only detaches a positively missing/corrupt local raw
// member with no remote commitment. Its callback must make the loss visible;
// unknown IO/key failures cannot authorize this path.
func (t *Tx) QuarantineNativeCustody(id string, writeCustody func(*Tx, NativeCustody) error) (bool, error) {
	return t.materializeNativeCustody(id, true, writeCustody)
}
func (t *Tx) materializeNativeCustody(id string, quarantine bool, writeCustody func(*Tx, NativeCustody) error) (done bool, err error) {
	if t.custodyMaterializationActive {
		t.fail(ErrIntegrity)
		return false, ErrIntegrity
	}
	if writeCustody == nil {
		return false, ErrIntegrity
	}
	prior, handled, err := t.ResolveNativeCustody(id)
	if err != nil {
		return false, err
	}
	if !handled || prior == nil || prior.Ordinary {
		return false, nil
	}
	entered, finished := false, false
	defer func() {
		if entered {
			t.custodyMaterializationActive = false
		}
		if entered && (!finished || err != nil) {
			if err != nil {
				t.fail(err)
			} else {
				t.fail(ErrIntegrity)
			}
		}
	}()
	var row recordEntry
	found, err := t.readRecordEntry(id, &row)
	if err != nil {
		return false, err
	}
	if !found || row.Group == "" {
		return false, ErrIntegrity
	}
	g, err := t.EvidenceGroup(row.Group)
	if err != nil {
		return false, err
	}
	if g == nil || !g.SealedCustody() {
		return false, ErrIntegrity
	}
	// A complete membership certificate is required before a native bit can be
	// excluded. Open-group protection stays registered and is extracted later.
	h, err := t.GroupCustodySeal(g.ID)
	if err != nil {
		return false, err
	}
	state, err := t.custodyCoverage(h)
	if err != nil {
		return false, err
	}
	originalState := state
	index := int((row.GroupOrdinal - 1) / custodySealPageSize)
	cell, existed, err := t.custodyCoverageCell(h, state, index)
	if err != nil {
		return false, err
	}
	offset := int((row.GroupOrdinal - 1) % custodySealPageSize)
	mask := custodyBits{}
	mask[offset/64] = 1 << uint(offset%64)
	if cell.Excluded.has(offset) {
		return false, ErrIntegrity
	}
	if state.Version == math.MaxUint64 || cell.Version == math.MaxUint64 || state.Excluded >= h.Count {
		return false, ErrIntegrity
	}
	// Validate local raw bytes if they still exist. Preserve shared references
	// rather than copying a new file or mutating an immutable base envelope.
	var envelope []byte
	rawFault := false
	if row.ExpiredAt == nil && row.EvictedAt == nil {
		if _, err := t.RecordEnvelope(id); err != nil {
			if !quarantine || prior.CommittedAt != nil || prior.VersionID != "" || (!errors.Is(err, ErrIntegrity) && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, ErrCopyMissing)) {
				return false, err
			}
			rawFault = true
		}
		if row.Layout == layoutSplit {
			envelope = t.GetRaw(bucketEnvelopes, id)
			if envelope == nil && !rawFault {
				return false, ErrIntegrity
			}
		}
	}
	if quarantine && !rawFault {
		return false, ErrIntegrity
	}
	if row.ExpiredAt != nil || row.EvictedAt != nil {
		// Virtual group expiry/eviction may outlive its shared physical file.
		// A metadata transfer carries no dead local reference; its retained
		// remote custody remains the source for a permitted cold read.
		row.SharedEnvelope = nil
		row.Envelope = nil
	}
	// A sensor member's projection and time index, or an HTTP member's.
	httpMember := g.Kind == GroupKindHTTP
	projectionBucket, timeBucket := bucketSensorObs, bucketSensorTime
	if httpMember {
		projectionBucket, timeBucket = bucketObservations, bucketObsTime
	}
	projection := t.GetRaw(projectionBucket, id)
	if projection == nil {
		return false, ErrIntegrity
	}
	timeKey := row.Target + "\x00" + TimeKey(row.ObservedAt) + "\x00" + id
	var timeValue []byte
	if httpMember {
		// The HTTP time index entry carries no value; it must exist.
		if t.GetRaw(bucketObsTime, timeKey) == nil {
			return false, ErrIntegrity
		}
		timeValue = []byte{}
	} else {
		timeValue = t.placedRaw(id, bucketSensorTime, timeKey)
	}
	indexes := map[string][]byte{}
	for _, key := range row.GroupIndexKeys {
		v := t.placedRaw(id, bucketSensorIndex, key)
		if v == nil {
			return false, ErrIntegrity
		}
		indexes[key] = v
	}
	entered = true
	t.custodyMaterializationActive = true
	// An HTTP member's remaining rows are read from the group before the
	// record's placement changes, and written as ordinary rows below.
	var httpRows [][3]string
	if httpMember {
		blobsInGroup := row.GroupBlobs
		row.GroupBlobs = false
		keepRaw := row.ExpiredAt == nil && row.EvictedAt == nil && !rawFault
		source := row
		source.Group = g.ID
		if err := t.copyHTTPException(g, &source, blobsInGroup, keepRaw, func(bucket, key string, v []byte) error {
			if v != nil && bucket != bucketObservations && bucket != bucketObsTime {
				httpRows = append(httpRows, [3]string{bucket, key, string(v)})
			}
			return nil
		}); err != nil {
			return false, err
		}
	}
	row.OriginGroup = row.Group
	row.Group = ""
	if err := t.PutLegacy(bucketRecords, id, row); err != nil {
		return false, err
	}
	t.rememberLegacyRecord(id, t.GetRaw(bucketRecords, id))
	for _, r := range httpRows {
		if err := t.PutLegacyRaw(r[0], r[1], []byte(r[2])); err != nil {
			return false, err
		}
	}
	if envelope != nil {
		if err := t.PutLegacyRaw(bucketEnvelopes, id, envelope); err != nil {
			return false, err
		}
	}
	if row.Layout == layoutSharedEnvelope && row.SharedEnvelope != nil {
		if err := t.wakeSharedFile(row.SharedEnvelope.FileID, false); err != nil {
			return false, err
		}
	}
	if err := t.PutLegacyRaw(projectionBucket, id, projection); err != nil {
		return false, err
	}
	if timeValue != nil {
		if err := t.PutLegacyRaw(timeBucket, timeKey, timeValue); err != nil {
			return false, err
		}
	}
	for key, value := range indexes {
		if err := t.PutLegacyRaw(bucketSensorIndex, key, value); err != nil {
			return false, err
		}
	}
	copied := map[string]map[string][]byte{}
	capture := func(bucket, key string) error {
		e, ok := t.ov.writes[bucket][key]
		if !ok || e.deleted || e.group != "" {
			return ErrIntegrity
		}
		if copied[bucket] == nil {
			copied[bucket] = map[string][]byte{}
		}
		copied[bucket][key] = bytes.Clone(e.value)
		return nil
	}
	for _, bucket := range []string{bucketRecords, projectionBucket} {
		if err := capture(bucket, id); err != nil {
			return false, err
		}
	}
	if envelope != nil {
		if err := capture(bucketEnvelopes, id); err != nil {
			return false, err
		}
	}
	if timeValue != nil {
		if err := capture(timeBucket, timeKey); err != nil {
			return false, err
		}
	}
	for key := range indexes {
		if err := capture(bucketSensorIndex, key); err != nil {
			return false, err
		}
	}
	var sharedAuthority []byte
	if row.Layout == layoutSharedEnvelope && row.SharedEnvelope != nil {
		sharedAuthority = bytes.Clone(t.GetRaw(bucketSharedFiles, row.SharedEnvelope.FileID))
		if sharedAuthority == nil {
			return false, ErrIntegrity
		}
	}
	// The callback must write the detached ordinary custody before any reader
	// can treat the native bit as excluded; on any failure the TX is poisoned.
	copyPrior := *prior
	if prior.CommittedAt != nil {
		at := *prior.CommittedAt
		copyPrior.CommittedAt = &at
	}
	copyPrior.History = append([]contract.CustodyRevision(nil), prior.History...)
	lossNotBefore := t.s.clock()
	if err := writeCustody(t, copyPrior); err != nil {
		return false, err
	}
	if e, ok := t.ov.writes[sensorCustodyBucket][id]; !ok || e.deleted || e.group != "" {
		return false, ErrIntegrity
	}
	var actual NativeCustody
	found, err = t.Get(sensorCustodyBucket, id, &actual)
	if err != nil {
		return false, err
	}
	sameCommitted := (actual.CommittedAt == nil && prior.CommittedAt == nil) || (actual.CommittedAt != nil && prior.CommittedAt != nil && actual.CommittedAt.Equal(*prior.CommittedAt))
	expectedRaw, _ := json.Marshal(prior.History)
	actualRaw, _ := json.Marshal(actual.History)
	if quarantine {
		if actual.State != contract.ArchiveLost || len(actual.History) != len(prior.History)+1 || actual.History[len(actual.History)-1].Transition != contract.CustodyLost {
			return false, ErrIntegrity
		}
		loss := actual.History[len(actual.History)-1]
		if loss.Revision != len(actual.History) || loss.State != contract.ArchiveLost || loss.SegmentID != prior.SegmentID || loss.At.Before(lossNotBefore) || loss.At.After(t.s.clock()) || loss.At.Before(prior.History[len(prior.History)-1].At) || loss.Reason == "" || len(loss.Reason) > 256 || !utf8.ValidString(loss.Reason) {
			return false, ErrIntegrity
		}
		prefix, _ := json.Marshal(actual.History[:len(prior.History)])
		if !bytes.Equal(prefix, expectedRaw) {
			return false, ErrIntegrity
		}
		prior.State = actual.State
		prior.History = append([]contract.CustodyRevision(nil), actual.History...)
		expectedRaw = actualRaw
	}
	if !found || !sameCommitted || actual.EvidenceID != id || actual.Target != prior.Target || actual.State != prior.State || actual.SegmentID != prior.SegmentID || actual.VersionID != prior.VersionID || actual.Class != prior.Class || !actual.QueuedAt.Equal(prior.QueuedAt) || actual.Bytes != prior.Bytes || string(actualRaw) != string(expectedRaw) {
		return false, ErrIntegrity
	}
	currentState, err := t.custodyCoverage(h)
	if err != nil {
		return false, err
	}
	currentCell, currentExists, err := t.custodyCoverageCell(h, currentState, index)
	if err != nil {
		return false, err
	}
	if currentState.MAC != originalState.MAC || currentExists != existed || currentCell.MAC != cell.MAC {
		return false, ErrIntegrity
	}
	cell.Unclaimed = cell.Unclaimed.without(mask)
	committed := false
	for key, a := range cell.Assignments {
		if a.Active.has(offset) {
			committed = a.CommittedAt != nil
			a.Active = a.Active.without(mask)
			cell.Assignments[key] = a
		}
	}
	if committed {
		if state.Committed == 0 {
			return false, ErrIntegrity
		}
		state.Committed--
	}
	for i := range cell.Excluded {
		cell.Excluded[i] |= mask[i]
	}
	state.Excluded++
	cell.Version++
	state.Version++
	if !existed {
		state.Allocated[index/64] |= 1 << uint(index%64)
	}
	if index == state.CellsCreated {
		state.CellsCreated++
	}
	if index == state.NextCell && cell.Unclaimed.count() == 0 {
		state.NextCell++
	}
	for state.NextCell < len(h.PageDigests) && state.NextCell != index && state.Allocated[state.NextCell/64]&(1<<uint(state.NextCell%64)) != 0 {
		next, _, err := t.custodyCoverageCell(h, state, state.NextCell)
		if err != nil {
			return false, err
		}
		if next.Unclaimed.count() != 0 {
			break
		}
		state.NextCell++
	}
	state.CellsCreated = max(state.CellsCreated, state.NextCell)
	cell.MAC = t.s.coverageCellMAC(cell)
	state.MAC = t.s.coverageStateMAC(state)
	if err := t.putCoverageValue(g.ID, coverageCellKey(g.ID, index), cell); err != nil {
		return false, err
	}
	if err := t.putCoverageValue(g.ID, coverageStateKey(g.ID), state); err != nil {
		return false, err
	}
	if state.Committed+state.Excluded == h.Count {
		if err := t.ScheduleEvidenceGroup(g.ID, t.s.clock()); err != nil {
			return false, err
		}
	}
	if state.NextCell == len(h.PageDigests) {
		if err := t.Delete(nativeCustodyReadyQueue, g.ID); err != nil {
			return false, err
		}
	}
	for _, hook := range t.s.groupExceptionCopied {
		if err := hook(t, id); err != nil {
			return false, err
		}
	}
	// Extraction hooks may add archive-specific reference fields, but may not
	// delete/reroute the custody or change the effective prior it preserves.
	finalEntry, ok := t.ov.writes[sensorCustodyBucket][id]
	if !ok || finalEntry.deleted || finalEntry.group != "" {
		return false, ErrIntegrity
	}
	var final NativeCustody
	if json.Unmarshal(finalEntry.value, &final) != nil {
		return false, ErrIntegrity
	}
	historyRaw, _ := json.Marshal(final.History)
	finalCommitted := (final.CommittedAt == nil && prior.CommittedAt == nil) || (final.CommittedAt != nil && prior.CommittedAt != nil && final.CommittedAt.Equal(*prior.CommittedAt))
	if final.EvidenceID != id || final.Target != prior.Target || final.Class != prior.Class || final.State != prior.State || final.SegmentID != prior.SegmentID || final.VersionID != prior.VersionID || !final.QueuedAt.Equal(prior.QueuedAt) || final.Bytes != prior.Bytes || !finalCommitted || !bytes.Equal(historyRaw, expectedRaw) {
		return false, ErrIntegrity
	}
	if quarantine && row.Layout == layoutSplit && envelope == nil && t.GetRaw(bucketEnvelopes, id) != nil {
		return false, ErrIntegrity
	}
	if sharedAuthority != nil && !bytes.Equal(t.GetRaw(bucketSharedFiles, row.SharedEnvelope.FileID), sharedAuthority) {
		return false, ErrIntegrity
	}
	for bucket, entries := range copied {
		for key, want := range entries {
			e, ok := t.ov.writes[bucket][key]
			if !ok || e.deleted || e.group != "" || !bytes.Equal(e.value, want) {
				return false, ErrIntegrity
			}
		}
	}
	afterState, err := t.custodyCoverage(h)
	if err != nil {
		return false, err
	}
	afterCell, foundCell, err := t.custodyCoverageCell(h, afterState, index)
	if err != nil {
		return false, err
	}
	if !foundCell || afterState.MAC != state.MAC || afterCell.MAC != cell.MAC {
		return false, ErrIntegrity
	}
	finished = true
	return true, nil
}
