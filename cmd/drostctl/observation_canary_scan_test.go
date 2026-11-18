package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.etcd.io/bbolt"
)

type observationNeedle struct {
	label, encoding, text string
}

func observationCanary(t *testing.T, label string) string {
	t.Helper()
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		t.Fatal(err)
	}
	return label + "-" + hex.EncodeToString(value[:]) + "<&>"
}

func observationNeedles(t *testing.T, seeds map[string]string) []observationNeedle {
	t.Helper()
	var out []observationNeedle
	for label, value := range seeds {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		for kind, text := range map[string]string{
			"raw": value, "base64": base64.StdEncoding.EncodeToString([]byte(value)),
			"base64url": base64.RawURLEncoding.EncodeToString([]byte(value)),
			"url-query": url.QueryEscape(value), "url-path": url.PathEscape(value),
			"json": string(encoded[1 : len(encoded)-1]),
		} {
			out = append(out, observationNeedle{label, kind, text})
		}
	}
	return out
}

type observationScan struct {
	files, archiveEntries, compressedMinutes int
	matches                                  []string
}

func (scan *observationScan) bytes(where string, data []byte, needles []observationNeedle) {
	for _, needle := range needles {
		if bytes.Contains(data, []byte(needle.text)) {
			scan.matches = append(scan.matches, where+": "+needle.label+"/"+needle.encoding)
		}
	}
	// Decoding the whole field preserves alignment when a marker is
	// prefixed or suffixed by other data. Encoding the seed alone misses
	// it in two of the three possible base64 byte alignments. Treat '='
	// as a boundary so key=value fields and trailing padding work with
	// the unpadded decoders.
	for start := 0; start < len(data); {
		if !observationBase64Byte(data[start]) {
			start++
			continue
		}
		end := start + 1
		for end < len(data) && observationBase64Byte(data[end]) {
			end++
		}
		token := data[start:end]
		start = end
		if len(token) < 16 {
			continue
		}
		for _, encoding := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			decoded, err := encoding.DecodeString(string(token))
			if err != nil {
				continue
			}
			for _, needle := range needles {
				if needle.encoding == "raw" && bytes.Contains(decoded, []byte(needle.text)) {
					scan.matches = append(scan.matches, where+": "+needle.label+"/inside-base64")
				}
			}
			break
		}
	}
}

func observationBase64Byte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '+' || c == '/' || c == '-' || c == '_'
}

func scanObservationRoots(t *testing.T, roots []string, needles []observationNeedle) observationScan {
	t.Helper()
	scan, err := inspectObservationRoots(roots, needles)
	if err != nil {
		t.Fatalf("incomplete observation sweep: %v", err)
	}
	return scan
}

func inspectObservationRoots(roots []string, needles []observationNeedle) (observationScan, error) {
	var scan observationScan
	for n, root := range roots {
		entries := 0
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			entries++
			where := fmt.Sprintf("root %d entry %d", n+1, entries)
			scan.bytes(where+" name", []byte(entry.Name()), needles)
			if entry.IsDir() {
				return nil
			}
			if !entry.Type().IsRegular() {
				return fmt.Errorf("unexpected nonregular file in synthetic scan root")
			}
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			defer file.Close()
			data, err := boundedObservationBytes(file)
			if err != nil {
				return err
			}
			scan.files++
			scan.bytes(where, data, needles)
			switch {
			case strings.HasSuffix(path, ".tar.gz"):
				return scan.archive(where, data, needles)
			case entry.Name() == "sizing.db":
				return scan.sizingStore(path, needles)
			}
			return nil
		})
		if err != nil {
			return scan, fmt.Errorf("root %d: %w", n+1, err)
		}
	}
	return scan, nil
}

func boundedObservationBytes(r io.Reader) ([]byte, error) {
	const limit = 32 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if len(data) > limit {
		return nil, fmt.Errorf("synthetic scan object exceeds %d bytes", limit)
	}
	return data, err
}

func (scan *observationScan) archive(where string, data []byte, needles []observationNeedle) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			// Read through the end of gzip to verify the checksum even
			// when the tar terminator came before the stream footer.
			remaining, err := boundedObservationBytes(gz)
			if err != nil {
				return err
			}
			scan.bytes(where+" archive trailer", remaining, needles)
			return nil
		}
		if err != nil {
			return err
		}
		scan.archiveEntries++
		member := fmt.Sprintf("%s member %d", where, scan.archiveEntries)
		for _, part := range strings.Split(h.Name, "/") {
			scan.bytes(member+" name", []byte(part), needles)
		}
		switch h.Typeflag {
		case tar.TypeReg:
			entry, err := boundedObservationBytes(tr)
			if err != nil {
				return err
			}
			scan.bytes(member, entry, needles)
		case tar.TypeDir:
		default:
			return fmt.Errorf("unexpected nonregular archive entry")
		}
	}

}

func (scan *observationScan) sizingStore(path string, needles []observationNeedle) error {
	db, err := bbolt.Open(path, 0600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		return err
	}
	defer db.Close()
	return db.View(func(tx *bbolt.Tx) error {
		return tx.ForEach(func(name []byte, bucket *bbolt.Bucket) error {
			if !bytes.HasPrefix(name, []byte("source:")) {
				return nil
			}
			return bucket.ForEach(func(_, value []byte) error {
				const header = sha256.Size + 1
				if len(value) <= header {
					return fmt.Errorf("short sizing snapshot")
				}
				r, err := zlib.NewReader(bytes.NewReader(value[header:]))
				if err != nil {
					return err
				}
				defer r.Close()
				data, err := boundedObservationBytes(r)
				if err != nil {
					return err
				}
				sum := sha256.Sum256(data)
				if !bytes.Equal(sum[:], value[:sha256.Size]) {
					return fmt.Errorf("invalid stored sizing digest")
				}
				scan.compressedMinutes++
				scan.bytes("sizing.db!decoded-minute", data, needles)
				return nil
			})
		})
	})
}

func plantObservationControls(t *testing.T, roots []string, inputs string, needles []observationNeedle) {
	t.Helper()
	var markers []string
	for _, needle := range needles {
		markers = append(markers, needle.text)
	}
	plant := []byte(strings.Join(markers, "\n"))
	for _, root := range roots {
		if err := os.WriteFile(filepath.Join(root, "seed-positive.txt"), plant, 0600); err != nil {
			t.Fatal(err)
		}
		if got := scanObservationRoots(t, []string{root}, needles); len(got.matches) < len(needles) {
			t.Fatalf("positive control missed an encoding at %s", filepath.Base(root))
		}
	}
	// Plant only encoded/compressed representations in these controls.
	bundle := filepath.Join(inputs, "planted-support.tar.gz")
	f, err := os.Create(bundle)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tr := tar.NewWriter(gz)
	if err := tr.WriteHeader(&tar.Header{Name: "support/synthetic.txt", Mode: 0600, Size: int64(len(plant))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Write(plant); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	archive := scanObservationRoots(t, []string{bundle}, needles)
	if archive.archiveEntries != 1 || len(archive.matches) < len(needles) {
		t.Fatal("support archive positive control was missed")
	}
	var compressed bytes.Buffer
	sum := sha256.Sum256(plant)
	compressed.Write(sum[:])
	compressed.WriteByte(0)
	z := zlib.NewWriter(&compressed)
	if _, err := z.Write(plant); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(inputs, "sizing.db")
	db, err := bbolt.Open(path, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucket([]byte("source:synthetic"))
		if err != nil {
			return err
		}
		return b.Put([]byte{1}, compressed.Bytes())
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	decoded := scanObservationRoots(t, []string{path}, needles)
	if decoded.compressedMinutes != 1 || len(decoded.matches) < len(needles) {
		t.Fatal("compressed sizing row positive control was missed")
	}
	t.Logf("positive controls detected %d representations in each of %d roots, in support tar and in decoded sizing rows", len(needles), len(roots))
}

func TestObservationCanaryScannerCoverage(t *testing.T) {
	seed := observationCanary(t, "encoded-marker")
	needles := observationNeedles(t, map[string]string{"encoded-marker": seed})
	for name, encoding := range map[string]*base64.Encoding{
		"standard-padded": base64.StdEncoding, "standard-unpadded": base64.RawStdEncoding,
		"url-padded": base64.URLEncoding, "url-unpadded": base64.RawURLEncoding,
	} {
		for offset := range 3 {
			t.Run(fmt.Sprintf("%s-offset-%d", name, offset), func(t *testing.T) {
				// Nonzero bytes exercise the two different alphabets.
				raw := bytes.Repeat([]byte{255}, 3+offset)
				raw = append(raw, []byte(seed)...)
				raw = append(raw, []byte("trailing-data")...)
				if len(raw)%3 == 0 {
					raw = append(raw, 255)
				}
				root := t.TempDir()
				observationWrite(t, root, "escaped.json", map[string]string{"source_payload": encoding.EncodeToString(raw)})
				check := scanObservationRoots(t, []string{root}, needles)
				for _, match := range check.matches {
					if strings.HasSuffix(match, "encoded-marker/inside-base64") {
						return
					}
				}
				t.Fatal("embedded base64 marker was missed")
			})
		}
	}
	t.Run("nested directory only", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "hidden", seed, "empty"), 0700); err != nil {
			t.Fatal(err)
		}
		check := scanObservationRoots(t, []string{root}, needles)
		if check.files != 0 || len(check.matches) == 0 {
			t.Fatal("directory-only marker was missed")
		}
	})
	t.Run("archive directory only", func(t *testing.T) {
		root := t.TempDir()
		var data bytes.Buffer
		gz := gzip.NewWriter(&data)
		tarWriter := tar.NewWriter(gz)
		if err := tarWriter.WriteHeader(&tar.Header{Name: "hidden/" + seed + "/", Typeflag: tar.TypeDir, Mode: 0700}); err != nil {
			t.Fatal(err)
		}
		if err := tarWriter.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "directory.tar.gz")
		if err := os.WriteFile(path, data.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		check := scanObservationRoots(t, []string{root}, needles)
		if check.archiveEntries != 1 || len(check.matches) == 0 {
			t.Fatal("directory-only tar entry was missed")
		}
		data.Bytes()[data.Len()-8] ^= 1
		if err := os.WriteFile(path, data.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := inspectObservationRoots([]string{root}, needles); err == nil {
			t.Fatal("corrupt tar stream was treated as complete")
		}
	})
	t.Run("oversized and missing", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "oversized")
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(33 << 20); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := inspectObservationRoots([]string{root}, needles); err == nil {
			t.Fatal("oversized input was treated as complete")
		}
		if _, err := inspectObservationRoots([]string{filepath.Join(root, "absent")}, needles); err == nil {
			t.Fatal("missing input was treated as complete")
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses file read permissions")
		}
		root := t.TempDir()
		path := observationWrite(t, root, "unreadable", "synthetic")
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := inspectObservationRoots([]string{root}, needles); err == nil {
			t.Fatal("unreadable file was treated as complete")
		}
	})
}

func TestObservationCanaryLogFieldSeparators(t *testing.T) {
	seed := observationCanary(t, "log-field-marker")
	needles := observationNeedles(t, map[string]string{"log-field-marker": seed})
	for name, encoding := range map[string]*base64.Encoding{
		"standard-padded": base64.StdEncoding, "standard-unpadded": base64.RawStdEncoding,
		"url-padded": base64.URLEncoding, "url-unpadded": base64.RawURLEncoding,
	} {
		for offset := range 3 {
			t.Run(fmt.Sprintf("%s-offset-%d", name, offset), func(t *testing.T) {
				raw := append(bytes.Repeat([]byte{255}, 3+offset), seed...)
				raw = append(raw, []byte("other-application-data")...)
				if len(raw)%3 == 0 {
					raw = append(raw, 255)
				}
				line := "level=info payload=" + encoding.EncodeToString(raw) + " status=200"
				var scan observationScan
				scan.bytes("text log", []byte(line), needles)
				if len(scan.matches) == 0 {
					t.Fatal("embedded marker missed in an unquoted log field")
				}
			})
		}
	}
	t.Run("split fields and padding", func(t *testing.T) {
		left := base64.StdEncoding.EncodeToString([]byte(seed[:len(seed)/2]))
		right := base64.URLEncoding.EncodeToString([]byte(seed[len(seed)/2:]))
		line := "first=" + left + " second=" + right + " unrelated=YQ=="
		var scan observationScan
		scan.bytes("text log", []byte(line), needles)
		if len(scan.matches) != 0 {
			t.Fatal("separate fields were combined into a marker")
		}
	})
}
