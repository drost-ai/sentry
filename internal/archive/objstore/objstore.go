// Package objstore is the object-store contract the archive writes
// through (docs/e03-custody-contract.md section 8.3): conditional creation
// of immutable objects with a full-object SHA-256 checksum, exact version
// IDs, multipart uploads for large segments, ranged reads of exact
// versions, version listing, and version deletion for the retention role
// only. Implementations: local (a versioned directory, engineering
// profiles) and s3 (Amazon S3 through the AWS SDK; a test-only protocol
// fixture in development). Both run the same conformance suite
// (objstoretest).
package objstore

import (
	"context"
	"errors"
	"io"
)

// Errors every implementation returns for these conditions.
var (
	// ErrIncomplete means local version artifacts do not yet form a complete
	// publication. It must not be interpreted as confirmed absence.
	ErrIncomplete = errors.New("objstore: incomplete or untracked local version artifacts")
	// ErrExists: a current object already exists at the key (a
	// conditional create was refused). The caller compares it with what
	// it meant to write; it never overwrites.
	ErrExists = errors.New("objstore: an object already exists at this key")
	// ErrNotFound: no such key, version or upload.
	ErrNotFound = errors.New("objstore: not found")
	// ErrDenied: the credentials may not perform the operation.
	ErrDenied = errors.New("objstore: access denied")
	// ErrLocked: a retention lock prevents deleting the version.
	ErrLocked = errors.New("objstore: the version is locked by retention")
)

// Version is a stored object version as the store reports it.
type Version struct {
	Key       string
	VersionID string
	Size      int64
	// Checksum is the store's SHA-256 checksum (base64), whole-object for
	// a single upload, composite ("...-N") for a multipart upload.
	Checksum string
	ETag     string
	Latest   bool
	// DeleteMarker versions carry no bytes.
	DeleteMarker bool
}

// Part is one uploaded part.
type Part struct {
	Number   int
	ETag     string
	Size     int64
	Checksum string // base64 SHA-256 of the part
}

// Upload is an incomplete multipart upload.
type Upload struct {
	Key      string
	UploadID string
}

// BucketReport is what preflight learned about the bucket's configuration.
type BucketReport struct {
	Versioning       string            `json:"versioning"` // Enabled | Suspended | Disabled
	Lifecycle        []LifecycleRule   `json:"lifecycle,omitempty"`
	ObjectLock       bool              `json:"object_lock"`
	DefaultRetention *DefaultRetention `json:"default_retention,omitempty"`
	LifecycleKnown   bool              `json:"lifecycle_known"`
	EncryptionKnown  bool              `json:"encryption_known"`
	// Empty for the local adapter, which has no bucket-level encryption.
	Encryption []BucketEncryption `json:"encryption,omitempty"`
}

// DefaultRetention describes the provider's default Object Lock settings.
// Reporting these settings does not grant permission to bypass them.
type DefaultRetention struct {
	Mode      string             `json:"mode,omitempty"`
	Days      int                `json:"days,omitempty"`
	Years     int                `json:"years,omitempty"`
	EventHold *EventHoldDuration `json:"event_hold,omitempty"`
}

type EventHoldDuration struct {
	Days  int `json:"days,omitempty"`
	Years int `json:"years,omitempty"`
}

// BucketEncryption is server-side encryption metadata, separate from Sentry's
// application encryption and envelope-key provider.
type BucketEncryption struct {
	Algorithm    string   `json:"algorithm"`
	KMSKeyID     string   `json:"kms_key_id,omitempty"`
	BucketKey    bool     `json:"bucket_key_enabled"`
	BlockedTypes []string `json:"blocked_types,omitempty"`
}

// LifecycleRule is a bucket lifecycle rule relevant to a prefix.
type LifecycleRule struct {
	ID             string `json:"id"`
	Prefix         string `json:"prefix"`
	ExpirationDays int    `json:"expiration_days,omitempty"`
	NoncurrentDays int    `json:"noncurrent_days,omitempty"`
}

// Store is one role's view of an object store. Keys are relative to the
// configured prefix.
type Store interface {
	Kind() string
	// PutIfAbsent creates key with body (size bytes, SHA-256 checksum
	// base64) unless a current object exists (ErrExists).
	PutIfAbsent(ctx context.Context, key string, body io.ReadSeeker, size int64, checksum string) (Version, error)
	CreateUpload(ctx context.Context, key string) (uploadID string, err error)
	UploadPart(ctx context.Context, key, uploadID string, number int, body io.ReadSeeker, size int64, checksum string) (Part, error)
	ListParts(ctx context.Context, key, uploadID string) ([]Part, error)
	// CompleteUpload assembles the parts unless a current object exists
	// (ErrExists).
	CompleteUpload(ctx context.Context, key, uploadID string, parts []Part) (Version, error)
	AbortUpload(ctx context.Context, key, uploadID string) error
	ListUploads(ctx context.Context, prefix string) ([]Upload, error)
	// Head describes an exact version ("" = the current one).
	Head(ctx context.Context, key, versionID string) (Version, error)
	// GetRange reads n bytes at off of an exact version.
	GetRange(ctx context.Context, key, versionID string, off, n int64) (io.ReadCloser, error)
	ListVersions(ctx context.Context, prefix string) ([]Version, error)
	// DeleteVersion permanently removes one version (retention role).
	DeleteVersion(ctx context.Context, key, versionID string) error
	Preflight(ctx context.Context) (BucketReport, error)
}

// ReaderAt adapts ranged reads of one version to io.ReaderAt.
type ReaderAt struct {
	Ctx       context.Context
	Store     Store
	Key       string
	VersionID string
	Size      int64
}

// ReadAt reads len(p) bytes at off.
func (r ReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.Size {
		return 0, io.EOF
	}
	n := int64(len(p))
	if off+n > r.Size {
		n = r.Size - off
	}
	body, err := r.Store.GetRange(r.Ctx, r.Key, r.VersionID, off, n)
	if err != nil {
		return 0, err
	}
	defer body.Close()
	m, err := io.ReadFull(body, p[:n])
	if err == nil && int64(m) < int64(len(p)) {
		err = io.EOF
	}
	return m, err
}

// CompositeChecksum is the S3 composite SHA-256 of a multipart object:
// base64(SHA-256(part digests concatenated)) + "-" + part count.
func CompositeChecksum(partDigests [][]byte) string {
	return compositeChecksum(partDigests)
}
