package contract

import "time"

// Backups and migration (E03, docs/e03-custody-contract.md section 11).

// FormatBackupManifest identifies backup manifests.
const FormatBackupManifest = "drost.sentry.backup-manifest.v1"

// CatalogInventory describes a catalog and its blob directory exactly
// enough to detect drift or tampering.
type CatalogInventory struct {
	Kind          string            `json:"kind" schema:"maxLength=32"`
	Location      string            `json:"location" schema:"maxLength=1024"`
	Installation  string            `json:"installation" schema:"maxLength=64"`
	CatalogID     string            `json:"catalog_id,omitempty" schema:"maxLength=64"`
	SchemaVersion string            `json:"schema_version" schema:"maxLength=16"`
	CatalogSHA256 string            `json:"catalog_sha256,omitempty" schema:"maxLength=64"`
	Buckets       map[string]int    `json:"buckets" schema:"maxProperties=256"`
	Counters      map[string]uint64 `json:"counters" schema:"maxProperties=256"`
	ContentSHA256 string            `json:"content_sha256" schema:"pattern=^[0-9a-f]{64}$"`
	BlobFiles     int               `json:"blob_files" schema:"min=0"`
	BlobBytes     int64             `json:"blob_bytes" schema:"min=0"`
	BlobSHA256    string            `json:"blob_inventory_sha256" schema:"pattern=^[0-9a-f]{64}$"`
}

// BackupManifest describes one backup. The snapshot time is the recovery
// point: everything committed after it is lost by a restore of this
// backup. Archived objects and key material are not in a backup; they are
// named as separate responsibilities.
type BackupManifest struct {
	Format           string           `json:"format" schema:"enum=drost.sentry.backup-manifest.v1"`
	BackupID         string           `json:"backup_id" schema:"pattern=^bk_[a-z2-7]{26}$"`
	Directory        string           `json:"directory,omitempty" schema:"maxLength=1024"`
	Installation     string           `json:"installation" schema:"maxLength=64"`
	CatalogID        string           `json:"catalog_id" schema:"maxLength=64"`
	CatalogKind      string           `json:"catalog_kind" schema:"maxLength=32"`
	SchemaVersion    string           `json:"schema_version" schema:"maxLength=16"`
	KeyID            string           `json:"platform_key_id" schema:"maxLength=128"`
	SnapshotAt       time.Time        `json:"snapshot_at"`
	JournalHead      uint64           `json:"journal_head"`
	Inventory        CatalogInventory `json:"inventory"`
	BlobFiles        int              `json:"blob_files" schema:"min=0"`
	PendingArchive   []string         `json:"pending_archive" schema:"maxItems=1000000;itemPattern=^ev1_[0-9a-f]{32}$"`
	ArchiveSegments  []string         `json:"archive_segments" schema:"maxItems=1000000;itemMaxLength=1024"`
	KeyReferences    []string         `json:"key_references" schema:"maxItems=8;itemMaxLength=1024"`
	Responsibilities []string         `json:"responsibilities" schema:"maxItems=8;itemMaxLength=512"`
	DurationMS       int64            `json:"duration_ms" schema:"min=0"`
}

// BackupRequest asks the running platform for an online backup.
type BackupRequest struct {
	Reason string `json:"reason" schema:"minLength=1;maxLength=256"`
}
