package contract

import (
	"fmt"
	"time"
)

// Producer settlement and the replay fence (E03 #1257,
// docs/metadata-lifecycle.md sections 2.4, 2.5 and 4.2).
const (
	FormatProducerSettlement   = "drost.sentry.producer-settlement.v1"
	FormatProducerSettlementV2 = "drost.sentry.producer-settlement.v2"
	FormatSettlementReceipt    = "drost.sentry.producer-settlement-receipt.v1"
	// FormatTerminalHistory names the versioned detail a
	// replay_below_floor refusal carries: the sequence lies in settled
	// history and holds no record, so it is never committed and no
	// ordinary receipt answers it.
	FormatTerminalHistory = "drost.sentry.terminal-history.v1"
	// MaxSettlementSpan bounds the sequences one settlement may close, and
	// MaxAbsentIntervals the intervals it may declare absent.
	MaxSettlementSpan  = 65536
	MaxAbsentIntervals = 256
)

// Reasons a producer declares a sequence absent.
const (
	// AbsentRejected: the platform refused the record permanently.
	AbsentRejected = "rejected"
	// AbsentAbandoned: the producer gave up capturing it (a capture
	// abandoned in flight, for example).
	AbsentAbandoned = "abandoned"
	// AbsentLost: the producer lost the record (spool damage, a retired
	// key); its content is unknown.
	AbsentLost = "lost"
)

// ProducerSettlement declares an epoch's terminal prefix: every sequence
// up to SettledThrough is acknowledged as committed or, listed in Absent,
// will never be sent. The platform verifies the declaration against its
// own commits: each sequence of the newly settled span must be committed
// or declared absent, and no declared-absent sequence may be committed.
// RestoreIncarnation names the platform's recovery history the producer
// last reconciled with ("" for a platform never restored); a settlement
// naming another is refused. A retry with the same IdempotencyKey and
// body is answered with the same receipt. V2 retains only the latest result;
// an older closed prefix explicitly reports unavailable receipt history.
type ProducerSettlement struct {
	Format             string           `json:"format" schema:"enum=drost.sentry.producer-settlement.v1|drost.sentry.producer-settlement.v2"`
	Epoch              string           `json:"epoch" schema:"pattern=^[0-9a-z]{16,32}$"`
	SettledThrough     uint64           `json:"settled_through" schema:"min=1"`
	RestoreIncarnation string           `json:"restore_incarnation,omitempty" schema:"maxLength=64"`
	IdempotencyKey     string           `json:"idempotency_key" schema:"pattern=^[A-Za-z0-9._-]{8,64}$"`
	Absent             []AbsentInterval `json:"absent,omitempty" schema:"maxItems=256"`
}

// AbsentInterval is a run of sequences the producer declares it will
// never send, with why. Each sequence was one record.
type AbsentInterval struct {
	From   uint64 `json:"from_sequence" schema:"min=1"`
	To     uint64 `json:"to_sequence" schema:"min=1"`
	Reason string `json:"reason" schema:"enum=rejected|abandoned|lost"`
	Detail string `json:"detail,omitempty" schema:"maxLength=256"`
}

// Validate checks what the schema cannot: the intervals are ordered,
// disjoint and inside the settled prefix.
func (s *ProducerSettlement) Validate() error {
	if s.Format != FormatProducerSettlement && s.Format != FormatProducerSettlementV2 {
		return Errorf(ErrInvalidRequest, "a settlement is a %s document", FormatProducerSettlement)
	}
	if !ValidEpoch(s.Epoch) || s.SettledThrough == 0 {
		return Errorf(ErrInvalidRequest, "a settlement names a registered epoch and a positive settled_through")
	}
	if s.Format == FormatProducerSettlementV2 && s.IdempotencyKey != BoundedSettlementKey(s.SettledThrough) {
		return Errorf(ErrInvalidRequest, "a v2 settlement key must canonically name settled_through")
	}
	if len(s.Absent) > MaxAbsentIntervals {
		return Errorf(ErrInvalidRequest, "at most %d absent intervals", MaxAbsentIntervals)
	}
	var prev uint64
	for i, a := range s.Absent {
		switch {
		case a.From == 0 || a.From > a.To:
			return Errorf(ErrInvalidRequest, "absent interval %d is empty or reversed", i)
		case i > 0 && a.From <= prev:
			return Errorf(ErrInvalidRequest, "absent intervals must be ordered and disjoint (interval %d)", i)
		case a.To > s.SettledThrough:
			return Errorf(ErrInvalidRequest, "absent interval %d ends beyond settled_through", i)
		case a.Reason != AbsentRejected && a.Reason != AbsentAbandoned && a.Reason != AbsentLost:
			return Errorf(ErrInvalidRequest, "absent interval %d: unknown reason %q", i, a.Reason)
		}
		prev = a.To
	}
	return nil
}

// SettlementReceipt answers a settlement: the epoch's replay floor (its
// verified settled prefix) under the platform's current restore
// incarnation, and what the settlement found. Duplicate marks an answer to
// a retry, or to a settlement that changed nothing.
type SettlementReceipt struct {
	Format             string    `json:"format" schema:"enum=drost.sentry.producer-settlement-receipt.v1"`
	Epoch              string    `json:"epoch" schema:"pattern=^[0-9a-z]{16,32}$"`
	ReplayFloor        uint64    `json:"replay_floor"`
	RestoreIncarnation string    `json:"restore_incarnation,omitempty" schema:"maxLength=64"`
	Revision           int       `json:"revision" schema:"min=0"`
	Committed          uint64    `json:"committed_in_settlement"`
	Absent             uint64    `json:"absent_in_settlement"`
	SettledAt          time.Time `json:"settled_at"`
	Duplicate          bool      `json:"duplicate"`
}

// BoundedSettlementKey binds a v2 request key to the requested terminal prefix.
// The protocol version is explicit, never inferred from a key's spelling.
func BoundedSettlementKey(through uint64) string { return fmt.Sprintf("ss2_%016x", through) }
