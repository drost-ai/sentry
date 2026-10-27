// Package objstoretest is the conformance suite every object-store adapter
// passes (local directory, S3 through the AWS SDK against the test-only
// protocol fixture or, in SC-17, AWS itself).
package objstoretest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/archive/objstore"
)

// Roles are one adapter's handles for the three roles.
type Roles struct {
	Writer, Reader, Deleter objstore.Store
}

var ctx = context.Background()

func put(t *testing.T, s objstore.Store, key string, data []byte) (objstore.Version, error) {
	t.Helper()
	return s.PutIfAbsent(ctx, key, bytes.NewReader(data), int64(len(data)), objstore.Checksum(data))
}

func read(t *testing.T, s objstore.Store, key, version string, off, n int64) ([]byte, error) {
	t.Helper()
	r, err := s.GetRange(ctx, key, version, off, n)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// Run runs the suite; open returns fresh, empty role handles.
func Run(t *testing.T, open func(t *testing.T) Roles) {
	t.Run("ConditionalCreateAndExactVersions", func(t *testing.T) {
		r := open(t)
		data := []byte("segment bytes 0123456789")
		v, err := put(t, r.Writer, "seg/a.dsa", data)
		if err != nil || v.VersionID == "" || v.Checksum != objstore.Checksum(data) {
			t.Fatalf("put: %+v %v", v, err)
		}
		if _, err := put(t, r.Writer, "seg/a.dsa", []byte("other content")); !errors.Is(err, objstore.ErrExists) {
			t.Fatalf("second create: %v", err)
		}
		for _, s := range []objstore.Store{r.Writer, r.Reader} {
			h, err := s.Head(ctx, "seg/a.dsa", v.VersionID)
			if err != nil || h.Size != int64(len(data)) || h.Checksum != v.Checksum || h.VersionID != v.VersionID {
				t.Fatalf("head: %+v %v", h, err)
			}
			got, err := read(t, s, "seg/a.dsa", v.VersionID, 8, 5)
			if err != nil || string(got) != string(data[8:13]) {
				t.Fatalf("range: %q %v", got, err)
			}
		}
		ra := objstore.ReaderAt{Ctx: ctx, Store: r.Reader, Key: "seg/a.dsa", VersionID: v.VersionID, Size: int64(len(data))}
		buf := make([]byte, 4)
		if n, err := ra.ReadAt(buf, int64(len(data))-4); err != nil || n != 4 || string(buf) != string(data[len(data)-4:]) {
			t.Fatalf("readat: %d %v %q", n, err, buf)
		}
		if _, err := r.Reader.Head(ctx, "seg/missing", ""); !errors.Is(err, objstore.ErrNotFound) {
			t.Fatalf("missing key: %v", err)
		}
		if _, err := r.Reader.Head(ctx, "seg/a.dsa", "no-such-version"); !errors.Is(err, objstore.ErrNotFound) {
			t.Fatalf("missing version: %v", err)
		}
		vs, err := r.Reader.ListVersions(ctx, "seg/")
		if err != nil || len(vs) != 1 || vs[0].VersionID != v.VersionID || !vs[0].Latest {
			t.Fatalf("versions %+v %v", vs, err)
		}
		if rep, err := r.Writer.Preflight(ctx); err != nil || rep.Versioning != "Enabled" {
			t.Fatalf("preflight %+v %v", rep, err)
		}
	})
	t.Run("ChecksumMismatchStoresNothing", func(t *testing.T) {
		r := open(t)
		data := []byte("payload")
		_, err := r.Writer.PutIfAbsent(ctx, "seg/bad.dsa", bytes.NewReader(data), int64(len(data)), objstore.Checksum([]byte("different")))
		if err == nil {
			t.Fatal("mismatched checksum accepted")
		}
		if _, err := r.Reader.Head(ctx, "seg/bad.dsa", ""); !errors.Is(err, objstore.ErrNotFound) {
			t.Fatalf("object stored after a checksum mismatch: %v", err)
		}
	})
	t.Run("MultipartUploads", func(t *testing.T) {
		r := open(t)
		p1 := bytes.Repeat([]byte("a"), 5<<20)
		p2 := []byte("tail of the segment")
		id, err := r.Writer.CreateUpload(ctx, "seg/big.dsa")
		if err != nil {
			t.Fatal(err)
		}
		var parts []objstore.Part
		var digests [][]byte
		for i, d := range [][]byte{p1, p2} {
			p, err := r.Writer.UploadPart(ctx, "seg/big.dsa", id, i+1, bytes.NewReader(d), int64(len(d)), objstore.Checksum(d))
			if err != nil {
				t.Fatal(err)
			}
			parts = append(parts, p)
			s := sha256.Sum256(d)
			digests = append(digests, s[:])
		}
		listed, err := r.Writer.ListParts(ctx, "seg/big.dsa", id)
		if err != nil || len(listed) != 2 || listed[1].ETag != parts[1].ETag {
			t.Fatalf("parts %+v %v", listed, err)
		}
		ups, _ := r.Writer.ListUploads(ctx, "seg/")
		if len(ups) != 1 || ups[0].UploadID != id {
			t.Fatalf("uploads %+v", ups)
		}
		v, err := r.Writer.CompleteUpload(ctx, "seg/big.dsa", id, parts)
		if err != nil || v.Checksum != objstore.CompositeChecksum(digests) {
			t.Fatalf("complete: %+v %v (want %s)", v, err, objstore.CompositeChecksum(digests))
		}
		got, err := read(t, r.Reader, "seg/big.dsa", v.VersionID, int64(len(p1))-2, 6)
		if err != nil || string(got) != "aatail" {
			t.Fatalf("read across parts %q %v", got, err)
		}
		if ups, _ := r.Writer.ListUploads(ctx, "seg/"); len(ups) != 0 {
			t.Fatalf("completed upload still listed %+v", ups)
		}
		// A second multipart upload to the same key cannot complete over it.
		id2, _ := r.Writer.CreateUpload(ctx, "seg/big.dsa")
		p, _ := r.Writer.UploadPart(ctx, "seg/big.dsa", id2, 1, bytes.NewReader(p2), int64(len(p2)), objstore.Checksum(p2))
		if _, err := r.Writer.CompleteUpload(ctx, "seg/big.dsa", id2, []objstore.Part{p}); !errors.Is(err, objstore.ErrExists) {
			t.Fatalf("complete over an existing object: %v", err)
		}
		if err := r.Writer.AbortUpload(ctx, "seg/big.dsa", id2); err != nil {
			t.Fatal(err)
		}
		if ups, _ := r.Writer.ListUploads(ctx, "seg/"); len(ups) != 0 {
			t.Fatalf("aborted upload still listed %+v", ups)
		}
		if _, err := r.Writer.ListParts(ctx, "seg/big.dsa", id2); !errors.Is(err, objstore.ErrNotFound) {
			t.Fatalf("parts of an aborted upload: %v", err)
		}
	})
	t.Run("RolesAreSeparated", func(t *testing.T) {
		r := open(t)
		v, err := put(t, r.Writer, "seg/r.dsa", []byte("keep"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := put(t, r.Reader, "seg/r2.dsa", []byte("x")); !errors.Is(err, objstore.ErrDenied) {
			t.Fatalf("reader wrote: %v", err)
		}
		for name, s := range map[string]objstore.Store{"writer": r.Writer, "reader": r.Reader} {
			if err := s.DeleteVersion(ctx, "seg/r.dsa", v.VersionID); !errors.Is(err, objstore.ErrDenied) {
				t.Fatalf("%s deleted a version: %v", name, err)
			}
		}
		if _, err := r.Deleter.GetRange(ctx, "seg/r.dsa", v.VersionID, 0, 4); !errors.Is(err, objstore.ErrDenied) {
			t.Fatalf("deleter read evidence: %v", err)
		}
		if err := r.Deleter.DeleteVersion(ctx, "seg/r.dsa", v.VersionID); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reader.Head(ctx, "seg/r.dsa", v.VersionID); !errors.Is(err, objstore.ErrNotFound) {
			t.Fatalf("deleted version still readable: %v", err)
		}
		if err := r.Deleter.DeleteVersion(ctx, "seg/r.dsa", v.VersionID); err != nil {
			t.Fatalf("repeated deletion: %v", err)
		}
		if !strings.Contains(r.Writer.Kind(), "") {
			t.Fatal("unreachable")
		}
	})
}
