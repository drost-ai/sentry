package objstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func checkLocalReaderVersions(t *testing.T, root, key string, want ...Version) *Local {
	t.Helper()
	reader, err := OpenLocal(root, "test", RoleReader)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.ListVersions(context.Background(), key)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("independent reader: got versions %+v, want %+v: %v", got, want, err)
	}
	return reader
}

func TestLocalPutValidationBeforePublication(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	writer, err := OpenLocal(root, "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("abc")
	for _, c := range []struct {
		name string
		size int64
		sum  string
		err  error
	}{
		{"short", 4, Checksum(body), errLocalSize},
		{"long", 2, Checksum(body), errLocalSize},
		{"negative size", -1, Checksum(body), errLocalSize},
		{"incorrect checksum", 3, Checksum([]byte("other")), errLocalChecksum},
		{"multipart checksum supplied for a single put", 3, Checksum(body) + "-1", errLocalChecksum},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := writer.PutIfAbsent(ctx, "object", bytes.NewReader(body), c.size, c.sum); !errors.Is(err, c.err) {
				t.Fatalf("got %v, want %v", err, c.err)
			}
			reader := checkLocalReaderVersions(t, root, "object")
			if _, err := reader.Head(ctx, "object", ""); !errors.Is(err, ErrNotFound) {
				t.Fatalf("rejected write became visible: %v", err)
			}
			entries, err := os.ReadDir(filepath.Join(root, "tmp"))
			if err != nil || len(entries) != 0 {
				t.Fatalf("failed attempt left staged files: %v, %v", entries, err)
			}
		})
	}
	version, err := writer.PutIfAbsent(ctx, "object", bytes.NewReader(body), int64(len(body)), Checksum(body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.PutIfAbsent(ctx, "object", bytes.NewReader([]byte("bad input")), 1, "bad"); !errors.Is(err, ErrExists) {
		t.Fatalf("expected original conditional write behavior, got %v", err)
	}
	reader := checkLocalReaderVersions(t, root, "object", version)
	got, err := reader.GetRange(ctx, "object", version.VersionID, 0, version.Size)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Close()
	content, err := io.ReadAll(got)
	if err != nil || !bytes.Equal(content, body) {
		t.Fatalf("independent reader: got body %q, want %q: %v", content, body, err)
	}
	if _, err := writer.PutIfAbsent(ctx, "empty", bytes.NewReader(nil), 0, Checksum(nil)); err != nil {
		t.Fatalf("empty object: %v", err)
	}
}

func TestLocalRejectedPutPreservesDeleteMarker(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	writer, err := OpenLocal(root, "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := writer.lock()
	if err != nil {
		t.Fatal(err)
	}
	marker, err := writer.writeVersion("object", localVersionInput{deleteMarker: true})
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	// ListVersions reports the marker as latest while Head reports absence.
	if _, err := writer.PutIfAbsent(ctx, "object", bytes.NewReader([]byte("ab")), 3, ""); !errors.Is(err, errLocalSize) {
		t.Fatalf("expected size rejection, got %v", err)
	}
	reader := checkLocalReaderVersions(t, root, "object", toVersion("object", marker, true))
	if _, err := reader.Head(ctx, "object", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete marker no longer masks current version: %v", err)
	}
	v, err := writer.PutIfAbsent(ctx, "object", bytes.NewReader([]byte("ab")), 2, "")
	if err != nil {
		t.Fatal(err)
	}
	versions, err := reader.ListVersions(ctx, "object")
	if err != nil || len(versions) != 2 {
		t.Fatalf("retry produced %d versions: %v", len(versions), err)
	}
	got, err := reader.Head(ctx, "object", "")
	if err != nil || got != v {
		t.Fatalf("retry committed wrong version: %+v, %v", got, err)
	}
}

func TestLocalMultipartValidatesStagedPartsBeforePublication(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	writer, err := OpenLocal(root, "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	const key = "object"
	partBody := []byte("valid data")
	upload, err := writer.CreateUpload(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	part, err := writer.UploadPart(ctx, key, upload, 1, bytes.NewReader(partBody), int64(len(partBody)), Checksum(partBody))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.UploadPart(ctx, key, upload, 1, bytes.NewReader(partBody), 1, Checksum(partBody)); !errors.Is(err, errLocalSize) {
		t.Fatalf("expected replacement rejection: %v", err)
	}
	parts, err := writer.ListParts(ctx, key, upload)
	if err != nil || len(parts) != 1 || parts[0] != part {
		t.Fatalf("rejected retry changed previous part: %+v, %v", parts, err)
	}
	for _, c := range []struct {
		body string
		err  error
	}{{"short", errLocalSize}, {"wrong data", errLocalChecksum}, {"longer than expected", errLocalSize}} {
		path := filepath.Join(writer.uploadDir(upload), "part-00001.data")
		if err := os.WriteFile(path, []byte(c.body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.CompleteUpload(ctx, key, upload, []Part{part}); !errors.Is(err, c.err) {
			t.Fatalf("expected assembly rejection: got %v, want %v", err, c.err)
		}
		checkLocalReaderVersions(t, root, key)
	}
	part, err = writer.UploadPart(ctx, key, upload, 1, bytes.NewReader(partBody), int64(len(partBody)), Checksum(partBody))
	if err != nil {
		t.Fatal(err)
	}
	v, err := writer.CompleteUpload(ctx, key, upload, []Part{part})
	if err != nil {
		t.Fatal(err)
	}
	checkLocalReaderVersions(t, root, key, v)
	sum := sha256.Sum256(partBody)
	if want := compositeChecksum([][]byte{sum[:]}); want != v.Checksum {
		t.Fatalf("got checksum %s, want %s", v.Checksum, want)
	}
}
