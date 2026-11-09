package q01bench

import (
	"fmt"
	"os"
	"time"
)

type producerStallEvent struct {
	Stage string    `json:"stage"`
	At    time.Time `json:"at"`
	Stats genStats  `json:"stats"`
}
type producerStallControl struct {
	Path                       string               `json:"marker_path"`
	Phase                      string               `json:"phase"`
	Events                     []producerStallEvent `json:"events"`
	Complete                   bool                 `json:"complete"`
	requested, active, resumed time.Time
	base                       genStats
	resumeThrough              uint64
	GeneratorResumeThrough     uint64     `json:"generator_resume_through"`
	GeneratorResumedAt         *time.Time `json:"generator_resumed_at,omitempty"`
}

func freezeStallStats(s genStats) genStats {
	s.Seq = append([]uint64(nil), s.Seq...)
	s.Terminal = append([]uint64(nil), s.Terminal...)
	s.Settled = append([]uint64(nil), s.Settled...)
	s.PendingRecords = append([]int64(nil), s.PendingRecords...)
	s.OutboxBytes = append([]int64(nil), s.OutboxBytes...)
	s.Backlog = append([]int64(nil), s.Backlog...)
	s.DeliveryPaused = append([]bool(nil), s.DeliveryPaused...)
	s.DeliveryResumeThrough = append([]uint64(nil), s.DeliveryResumeThrough...)
	s.DeliveryResumedUnixNS = append([]int64(nil), s.DeliveryResumedUnixNS...)
	if s.PauseObservedAt != nil {
		at := *s.PauseObservedAt
		s.PauseObservedAt = &at
	}
	return s
}
func (f *producerStallControl) event(stage string, now time.Time, s genStats) {
	f.Events = append(f.Events, producerStallEvent{stage, now, freezeStallStats(s)})
}
func (f *producerStallControl) cleanup() {
	if raw, err := os.ReadFile(f.Path); err == nil && string(raw) == "producer-stall-v1" {
		_ = os.Remove(f.Path)
	}
}
func (f *producerStallControl) advance(now, start time.Time, s genStats) error {
	if f.Complete {
		return nil
	}
	if now.Before(start.Add(30 * time.Second)) {
		return nil
	}
	if len(s.Seq) != producers || len(s.Terminal) != producers || len(s.Settled) != producers || len(s.DeliveryPaused) != producers || len(s.PendingRecords) != producers || len(s.OutboxBytes) != producers {
		return fmt.Errorf("fault observations lack per-source bounds")
	}
	if s.PauseObservedAt == nil || s.PauseObservedAt.After(now) || now.Sub(*s.PauseObservedAt) > 2*time.Second {
		return fmt.Errorf("fault producer snapshot is stale or lacks its observation clock")
	}
	if s.Fatal != "" || s.Failed != 0 || s.HistoryBroken || s.HTTPErrors != 0 {
		return fmt.Errorf("capture/history/HTTP guard failed during stall")
	}
	switch f.Phase {
	case "":
		file, err := os.OpenFile(f.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err = file.WriteString("producer-stall-v1"); err != nil {
			file.Close()
			return err
		}
		if err = file.Close(); err != nil {
			return err
		}
		f.requested = now
		f.Phase = "requested"
		f.event("pause_requested", now, s)
	case "requested":
		if now.Sub(f.requested) > 5*time.Second {
			return fmt.Errorf("source delivery did not acknowledge pause within5s")
		}
		if s.DeliveryPaused[0] && !s.DeliveryPaused[1] {
			f.active = now
			f.base = freezeStallStats(s)
			f.Phase = "active"
			f.event("pause_effective", now, s)
		} else if now.Sub(f.requested) > 5*time.Second {
			return fmt.Errorf("source delivery did not acknowledge pause within5s")
		}
	case "active":
		if !s.DeliveryPaused[0] || s.DeliveryPaused[1] || s.Terminal[0] != f.base.Terminal[0] {
			return fmt.Errorf("paused source advanced terminal prefix or healthy source paused")
		}
		if s.OutboxBytes[0] > generatorOutboxBytes {
			return fmt.Errorf("paused source exceeded unchanged durable outbox budget")
		}
		if now.Sub(f.active) >= 30*time.Second {
			if s.Seq[0] <= f.base.Seq[0] || s.Terminal[1] <= f.base.Terminal[1] || s.PendingRecords[0] <= 0 || s.OutboxBytes[0] <= f.base.OutboxBytes[0] {
				return fmt.Errorf("capture, bounded backlog or independent healthy progress not demonstrated")
			}
			raw, err := os.ReadFile(f.Path)
			if err != nil || string(raw) != "producer-stall-v1" {
				return fmt.Errorf("pause marker authority changed")
			}
			if err := os.Remove(f.Path); err != nil {
				return err
			}
			f.resumeThrough = s.Seq[0]
			f.resumed = now
			f.Phase = "resuming"
			f.event("pause_released", now, s)
		}
	case "resuming":
		if len(s.DeliveryResumeThrough) != producers || len(s.DeliveryResumedUnixNS) != producers {
			return fmt.Errorf("resume lacks generator boundary observations")
		}
		if s.DeliveryResumedUnixNS[0] == 0 {
			if now.Sub(f.resumed) > 5*time.Second {
				return fmt.Errorf("generator did not report actual resume within5s")
			}
			return nil
		}
		actual := time.Unix(0, s.DeliveryResumedUnixNS[0]).UTC()
		through := s.DeliveryResumeThrough[0]
		if actual.Before(f.resumed) || actual.After(now) || through < f.resumeThrough {
			return fmt.Errorf("generator resume boundary predates release or omits captured prefix")
		}
		if f.GeneratorResumedAt == nil {
			if actual.Sub(f.resumed) > 5*time.Second || now.Sub(f.resumed) > 5*time.Second {
				return fmt.Errorf("actual generator resume was not observed within5s of release")
			}
			f.GeneratorResumedAt = &actual
			f.GeneratorResumeThrough = through
		} else if !f.GeneratorResumedAt.Equal(actual) || f.GeneratorResumeThrough != through {
			return fmt.Errorf("generator resume boundary changed")
		}
		if now.Sub(actual) > 60*time.Second {
			return fmt.Errorf("source did not commit and settle generator captured backlog within60s")
		}
		if !s.DeliveryPaused[0] && s.Terminal[0] >= through && s.Settled[0] >= through {
			f.Complete = true
			f.Phase = "recovered"
			f.event("backlog_committed_and_settled", now, s)
		}

	default:
		return fmt.Errorf("unknown producer stall phase")
	}
	return nil
}
