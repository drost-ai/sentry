package retention

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

const resourceHistoryDue = "resource_history_due"
const resourceHistoryState = "resource_history_state"

type resourceHistoryEntry struct {
	Intent    string    `json:"intent"`
	Subject   string    `json:"subject"`
	Completed time.Time `json:"completed"`
}

func scheduleResourceHistory(tx *store.Tx, in *Intent) error {
	cfg := tx.Store().GroupRetention()
	if cfg == nil || in.Kind != KindSegment || in.State != contract.IntentDone {
		return nil
	}
	key := store.TimeKey(in.UpdatedAt.Add(seconds(cfg.HistorySeconds))) + "\x00" + in.Subject
	return tx.Put(resourceHistoryDue, key, resourceHistoryEntry{in.ID, in.Subject, in.UpdatedAt})
}

// Existing outcomes are indexed once; new completions enqueue themselves in
// their committing transaction. No ordinary sensor member is revisited.
func backfillResourceHistory(tx *store.Tx, limit int) error {
	if string(tx.GetRaw(resourceHistoryState, "outcomes_done")) == "1" {
		return nil
	}
	after := string(tx.GetRaw(resourceHistoryState, "outcomes_after"))
	n := 0
	err := tx.ForEach(bucketIntents, "", after, func(key string, raw []byte) error {
		var in Intent
		if err := json.Unmarshal(raw, &in); err != nil {
			return err
		}
		if err := scheduleResourceHistory(tx, &in); err != nil {
			return err
		}
		after = key
		n++
		if n >= limit {
			return store.ErrStop
		}
		return nil
	})
	if err != nil {
		return err
	}
	if n < limit {
		return tx.PutRaw(resourceHistoryState, "outcomes_done", []byte("1"))
	}
	return tx.PutRaw(resourceHistoryState, "outcomes_after", []byte(after))
}

func (s *Service) resourceHistoryStep(tx *store.Tx, limit int) error {
	cfg := s.st.GroupRetention()
	if cfg == nil {
		return nil
	}
	ready, err := archive.BackfillLegacyReferences(tx, limit)
	if err != nil {
		return err
	}
	if err := backfillResourceHistory(tx, limit); err != nil {
		return err
	}
	if !ready {
		return nil
	}
	groupReady, err := tx.BackfillGroupArchiveReferences(limit)
	if err != nil {
		return err
	}
	if !groupReady {
		return nil
	}
	type row struct {
		key   string
		value resourceHistoryEntry
	}
	var rows []row
	now := s.st.Now()
	if err := tx.ForEach(resourceHistoryDue, "", "", func(key string, raw []byte) error {
		if key > store.TimeKey(now)+"\x00\xff" {
			return store.ErrStop
		}
		var entry resourceHistoryEntry
		if err := json.Unmarshal(raw, &entry); err != nil {
			return err
		}
		rows = append(rows, row{key, entry})
		if len(rows) >= limit {
			return store.ErrStop
		}
		return nil
	}); err != nil {
		return err
	}
	retired := uint64(0)
	for _, r := range rows {
		in, err := intentOf(tx, KindSegment, r.value.Subject)
		if err != nil {
			return err
		}
		if in == nil || in.ID != r.value.Intent || in.State != contract.IntentDone || !in.UpdatedAt.Equal(r.value.Completed) {
			if err := tx.Delete(resourceHistoryDue, r.key); err != nil {
				return err
			}
			continue
		}
		if now.Before(in.UpdatedAt.Add(seconds(cfg.HistorySeconds))) {
			if err := scheduleResourceHistory(tx, in); err != nil {
				return err
			}
			if err := tx.Delete(resourceHistoryDue, r.key); err != nil {
				return err
			}
			continue
		}
		active, err := work.Get(tx, archive.QueueSegments, in.Subject)
		if err != nil {
			return err
		}
		collector, err := work.Get(tx, Queue, "s:"+in.Subject)
		if err != nil {
			return err
		}
		count, err := archive.LegacyReferences(tx, in.Subject)
		if err != nil {
			return err
		}
		metadataGone, err := tx.GroupSegmentMetadataRetired(in.Subject)
		if err != nil {
			return err
		}
		if active != nil || collector != nil {
			if err := rescheduleResourceHistory(tx, r.key, r.value, now.Add(time.Second)); err != nil {
				return err
			}
			continue
		}
		if count > 0 || !metadataGone {
			if err := archive.CompactDeletedSegment(tx, in.Subject, in.UpdatedAt); err != nil {
				return err
			}
			if err := rescheduleResourceHistory(tx, r.key, r.value, now.Add(30*time.Second)); err != nil {
				return err
			}
			continue
		}
		if err := archive.DropDeletedSegmentMetadata(tx, in.Subject); err != nil {
			return err
		}
		if err := tx.ForgetGroupSegmentReferences(in.Subject); err != nil {
			return err
		}
		alias := KindSegment + "\x00" + in.Subject
		stored := string(tx.GetRaw(bucketIntentOf, alias))
		if stored == "" || (!strings.HasPrefix(stored, completedPrefix) && stored != in.ID) {
			return store.ErrIntegrity
		}
		if err := tx.Delete(bucketIntents, stored); err != nil {
			return err
		}
		if err := tx.Delete(bucketIntentOf, alias); err != nil {
			return err
		}
		var n int
		key := in.Target + "\x00" + contract.IntentDone
		if _, err := tx.Get(bucketCounts, key, &n); err != nil {
			return err
		}
		if n < 1 {
			return store.ErrIntegrity
		}
		if err := tx.Put(bucketCounts, key, n-1); err != nil {
			return err
		}
		if err := tx.Delete(resourceHistoryDue, r.key); err != nil {
			return err
		}
		retired++
	}
	if retired > 0 {
		var n uint64
		if _, err := tx.Get(resourceHistoryState, "retired", &n); err != nil {
			return err
		}
		return tx.Put(resourceHistoryState, "retired", n+retired)
	}
	return nil
}

func rescheduleResourceHistory(tx *store.Tx, old string, entry resourceHistoryEntry, at time.Time) error {
	if err := tx.Delete(resourceHistoryDue, old); err != nil {
		return err
	}
	return tx.Put(resourceHistoryDue, store.TimeKey(at)+"\x00"+entry.Subject, entry)
}
