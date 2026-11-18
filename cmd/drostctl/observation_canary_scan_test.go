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
}

func scanObservationRoots(t *testing.T, roots []string, needles []observationNeedle) observationScan {
	t.Helper()
	var scan observationScan
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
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
			where := fmt.Sprintf("%s file %d", filepath.Base(root), scan.files)
			scan.bytes(where+" name", []byte(filepath.Base(path)), needles)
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
			t.Fatalf("scan %s: %v", filepath.Base(root), err)
		}
	}
	return scan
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
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg {
			entry, err := boundedObservationBytes(tr)
			if err != nil {
				return err
			}
			scan.archiveEntries++
			member := fmt.Sprintf("%s member %d", where, scan.archiveEntries)
			scan.bytes(member+" name", []byte(h.Name), needles)
			scan.bytes(member, entry, needles)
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
