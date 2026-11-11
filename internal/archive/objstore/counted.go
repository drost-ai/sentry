package objstore

import (
	"context"
	"io"
	"sync/atomic"
)

// Counts are the operations and bytes a Counted store passed to its
// store. They are cumulative, safe for concurrent use, and hold no keys or
// content: the archive trace (a diagnostics option) reports them so a
// workload's requests and bytes per record can be measured.
type Counts struct {
	Puts, PartUploads, Completes, Aborts atomic.Int64
	Heads, Gets, Lists, Deletes          atomic.Int64
	BytesWritten, BytesRead              atomic.Int64
}

// CountsSnapshot is a point-in-time copy of Counts.
type CountsSnapshot struct {
	Puts         int64 `json:"puts"`
	PartUploads  int64 `json:"part_uploads"`
	Completes    int64 `json:"completes"`
	Aborts       int64 `json:"aborts"`
	Heads        int64 `json:"heads"`
	Gets         int64 `json:"gets"`
	Lists        int64 `json:"lists"`
	Deletes      int64 `json:"deletes"`
	BytesWritten int64 `json:"bytes_written"`
	BytesRead    int64 `json:"bytes_read"`
}

// Snapshot copies the counters.
func (c *Counts) Snapshot() CountsSnapshot {
	return CountsSnapshot{Puts: c.Puts.Load(), PartUploads: c.PartUploads.Load(), Completes: c.Completes.Load(), Aborts: c.Aborts.Load(),
		Heads: c.Heads.Load(), Gets: c.Gets.Load(), Lists: c.Lists.Load(), Deletes: c.Deletes.Load(),
		BytesWritten: c.BytesWritten.Load(), BytesRead: c.BytesRead.Load()}
}

// Counted counts forwarded Store calls, including failures. Adapter-internal
// retries and S3 absence-witness listings are not separate Store calls; use
// the transport meter for actual provider request accounting.
type Counted struct {
	Store
	C *Counts
}

func (s Counted) PutIfAbsent(ctx context.Context, key string, body io.ReadSeeker, size int64, checksum string) (Version, error) {
	s.C.Puts.Add(1)
	s.C.BytesWritten.Add(size)
	return s.Store.PutIfAbsent(ctx, key, body, size, checksum)
}

func (s Counted) CreateUpload(ctx context.Context, key string) (string, error) {
	s.C.Puts.Add(1)
	return s.Store.CreateUpload(ctx, key)
}

func (s Counted) UploadPart(ctx context.Context, key, uploadID string, number int, body io.ReadSeeker, size int64, checksum string) (Part, error) {
	s.C.PartUploads.Add(1)
	s.C.BytesWritten.Add(size)
	return s.Store.UploadPart(ctx, key, uploadID, number, body, size, checksum)
}

func (s Counted) ListParts(ctx context.Context, key, uploadID string) ([]Part, error) {
	s.C.Lists.Add(1)
	return s.Store.ListParts(ctx, key, uploadID)
}

func (s Counted) CompleteUpload(ctx context.Context, key, uploadID string, parts []Part) (Version, error) {
	s.C.Completes.Add(1)
	return s.Store.CompleteUpload(ctx, key, uploadID, parts)
}

func (s Counted) AbortUpload(ctx context.Context, key, uploadID string) error {
	s.C.Aborts.Add(1)
	return s.Store.AbortUpload(ctx, key, uploadID)
}

func (s Counted) ListUploads(ctx context.Context, prefix string) ([]Upload, error) {
	s.C.Lists.Add(1)
	return s.Store.ListUploads(ctx, prefix)
}

func (s Counted) Head(ctx context.Context, key, versionID string) (Version, error) {
	s.C.Heads.Add(1)
	return s.Store.Head(ctx, key, versionID)
}

func (s Counted) GetRange(ctx context.Context, key, versionID string, off, n int64) (io.ReadCloser, error) {
	s.C.Gets.Add(1)
	r, err := s.Store.GetRange(ctx, key, versionID, off, n)
	if err != nil {
		return nil, err
	}
	return countingReader{r, &s.C.BytesRead}, nil
}

func (s Counted) ListVersions(ctx context.Context, prefix string) ([]Version, error) {
	s.C.Lists.Add(1)
	return s.Store.ListVersions(ctx, prefix)
}

func (s Counted) DeleteVersion(ctx context.Context, key, versionID string) error {
	s.C.Deletes.Add(1)
	return s.Store.DeleteVersion(ctx, key, versionID)
}

type countingReader struct {
	io.ReadCloser
	n *atomic.Int64
}

func (r countingReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.n.Add(int64(n))
	return n, err
}
