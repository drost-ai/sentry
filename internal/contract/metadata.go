package contract

import "time"

const (
	FormatDeletionReceipt = "drost.sentry.deletion-receipt.v1"
	FormatMetadataHistory = "drost.sentry.metadata-history.v1"
)

// SequenceRun is exact membership, never a minimum/maximum approximation.
type SequenceRun struct {
	From uint64 `json:"from_sequence" schema:"min=1"`
	To   uint64 `json:"to_sequence" schema:"min=1"`
}

// DeletionReceipt replaces completed per-record outcomes after their lookup
// horizon. It proves only its listed sequences, phase, policy and outcome.
type DeletionReceipt struct {
	Format             string        `json:"format" schema:"enum=drost.sentry.deletion-receipt.v1"`
	ReceiptID          string        `json:"receipt_id" schema:"pattern=^dr1_[0-9a-f]{64}$"`
	Installation       string        `json:"installation" schema:"maxLength=64"`
	Target             string        `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Producer           string        `json:"producer" schema:"maxLength=64"`
	Epoch              string        `json:"epoch" schema:"pattern=^[0-9a-z]{16,32}$"`
	PolicyRevision     int           `json:"policy_revision" schema:"min=1"`
	Phase              string        `json:"phase" schema:"enum=raw|derived"`
	Outcome            string        `json:"outcome" schema:"enum=done|cancelled"`
	RestoreIncarnation string        `json:"restore_incarnation,omitempty" schema:"maxLength=64"`
	Generation         uint64        `json:"generation" schema:"min=1"`
	Runs               []SequenceRun `json:"runs" schema:"minItems=1;maxItems=64"`
	Members            uint64        `json:"members" schema:"min=1;max=512"`
	CatalogOnly        uint64        `json:"catalog_only_members" schema:"max=512"`
	FirstOutcomeAt     time.Time     `json:"first_outcome_at"`
	LastOutcomeAt      time.Time     `json:"last_outcome_at"`
}

// MetadataHistoryQuery asks about one source identity. A cursor is scoped
// to this query and the platform's restore incarnation.
type MetadataHistoryQuery struct {
	Target   string `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Producer string `json:"producer" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Epoch    string `json:"epoch" schema:"pattern=^[0-9a-z]{16,32}$"`
	Sequence uint64 `json:"sequence" schema:"min=1"`
	Cursor   string `json:"cursor,omitempty" schema:"maxLength=2048"`
}

type MetadataHistory struct {
	Format             string            `json:"format" schema:"enum=drost.sentry.metadata-history.v1"`
	Target             string            `json:"target" schema:"maxLength=64"`
	Producer           string            `json:"producer" schema:"maxLength=64"`
	Epoch              string            `json:"epoch" schema:"maxLength=32"`
	Sequence           uint64            `json:"sequence"`
	RestoreIncarnation string            `json:"restore_incarnation,omitempty" schema:"maxLength=64"`
	ReplayFloor        uint64            `json:"replay_floor"`
	State              string            `json:"state" schema:"enum=committed|settled_absent|retired_history|unsettled|partial"`
	EvidenceID         string            `json:"evidence_id,omitempty" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Receipts           []DeletionReceipt `json:"receipts" schema:"maxItems=32"`
	Absent             *AbsentInterval   `json:"absent,omitempty"`
	NextCursor         string            `json:"next_cursor,omitempty" schema:"maxLength=2048"`
}
