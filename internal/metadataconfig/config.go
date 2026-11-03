// Package metadataconfig defines deployment settings without importing
// storage backends, cloud providers or runtime services.
package metadataconfig

import "errors"

type Journal struct {
	RetainSeconds              int64 `json:"retain_seconds,omitempty"`
	RetainBytes                int64 `json:"retain_bytes,omitempty"`
	HardCapBytes               int64 `json:"hard_cap_bytes,omitempty"`
	ControlReserveBytes        int64 `json:"control_reserve_bytes,omitempty"`
	ConsumerLagDegradedSeconds int64 `json:"consumer_lag_degraded_seconds,omitempty"`
	GapAlertSeconds            int64 `json:"gap_alert_seconds,omitempty"`
}

func (l Journal) Enabled() bool {
	return l.RetainSeconds > 0 || l.RetainBytes > 0 || l.HardCapBytes > 0
}
func (l Journal) Validate() error {
	for _, v := range []int64{l.RetainSeconds, l.ConsumerLagDegradedSeconds, l.GapAlertSeconds} {
		if v < 0 || v > 10*365*86400 {
			return errors.New("journal time bounds must be within zero and ten years")
		}
	}
	for _, v := range []int64{l.RetainBytes, l.HardCapBytes, l.ControlReserveBytes} {
		if v < 0 || v > 1<<50 {
			return errors.New("journal byte bounds must be within zero and one PiB")
		}
	}
	if l.HardCapBytes > 0 && l.HardCapBytes < 4096 {
		return errors.New("journal admission cap must be at least 4096 bytes")
	}
	if l.ControlReserveBytes > 0 && (l.HardCapBytes == 0 || l.ControlReserveBytes >= l.HardCapBytes) {
		return errors.New("journal control reserve must be smaller than a configured admission cap")
	}
	return nil
}
func (l Journal) Reserve() int64 {
	if l.HardCapBytes == 0 {
		return 0
	}
	if l.ControlReserveBytes > 0 {
		return l.ControlReserveBytes
	}
	return min(l.HardCapBytes/8, 1<<20)
}

type Config struct {
	Journal  Journal `json:"journal,omitempty"`
	Outcomes struct {
		LookupSeconds        int64 `json:"lookup_seconds,omitempty"`
		ReceiptRetainSeconds int64 `json:"receipt_retain_seconds,omitempty"`
	} `json:"outcomes,omitempty"`
	Tombstones struct {
		LookupSeconds int64 `json:"lookup_seconds,omitempty"`
	} `json:"tombstones,omitempty"`
}

func (c Config) Validate() error {
	if err := c.Journal.Validate(); err != nil {
		return err
	}
	for _, v := range []int64{c.Outcomes.LookupSeconds, c.Outcomes.ReceiptRetainSeconds, c.Tombstones.LookupSeconds} {
		if v < 0 || v > 10*365*86400 {
			return errors.New("metadata horizons must be within zero (keep all) and ten years")
		}
	}
	if c.Tombstones.LookupSeconds > 0 && c.Outcomes.LookupSeconds == 0 {
		return errors.New("tombstone compaction requires completed-outcome compaction")
	}
	return nil
}
func (c Config) CompactionEnabled() bool {
	return c.Outcomes.LookupSeconds > 0 || c.Outcomes.ReceiptRetainSeconds > 0 || c.Tombstones.LookupSeconds > 0
}
func (c Config) Enabled() bool { return c.Journal.Enabled() || c.CompactionEnabled() }
