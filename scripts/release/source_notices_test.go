package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestNoticeExcerptsMatchReviewedSourceAndArchitecture(t *testing.T) {
	dir := t.TempDir()
	const header = "// upstream attribution\n// the upstream terms\n"
	source := []byte("package example\n" + header + "func example() {}\n")
	for _, name := range []string{"common.go", "copy_amd64.s"} {
		if err := os.WriteFile(filepath.Join(dir, name), source, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	both := sourceNotice{ID: "generic", Path: "common.go", SourceBytes: int64(len(source)), SourceSHA256: sha(source), FirstLine: 2, LastLine: 3, SHA256: sha([]byte(header))}
	amd := both
	amd.ID, amd.Path, amd.Architecture = "arch-copy", "copy_amd64.s", "amd64"
	render := func(arch string, notices []sourceNotice) []byte {
		t.Helper()
		files, err := appendSourceNotices(nil, dir, "licenses/test", arch, notices)
		if err != nil || len(files) != 1 || files[0].Path != "licenses/test/third-party-source-notices.txt" {
			t.Fatalf("render %s: %v (%d files)", arch, err, len(files))
		}
		return files[0].Data
	}
	got := render("amd64", []sourceNotice{amd, both})
	if !bytes.Equal(got, render("amd64", []sourceNotice{both, amd})) || bytes.Count(got, []byte(header)) != 1 ||
		!bytes.Contains(got, []byte("copy_amd64.s:2-3")) || bytes.Contains(got, []byte("func example")) {
		t.Fatalf("unexpected generated attribution: %s", got)
	}
	if arm := render("arm64", []sourceNotice{both, amd}); bytes.Contains(arm, []byte("copy_amd64.s")) || !bytes.Contains(arm, []byte(header)) {
		t.Fatalf("incorrect arm64 attribution: %s", arm)
	}
	for _, mutate := range []func(*sourceNotice){
		func(n *sourceNotice) { n.SourceSHA256 = sha([]byte("different source")) },
		func(n *sourceNotice) { n.SHA256 = sha([]byte("different excerpt")) },
		func(n *sourceNotice) { n.LastLine++ },
		func(n *sourceNotice) { n.SourceBytes-- },
		func(n *sourceNotice) { n.Path = "../common.go" },
		func(n *sourceNotice) { n.Architecture = "unknown" },
	} {
		n := both
		mutate(&n)
		if _, err := appendSourceNotices(nil, dir, "licenses/test", "amd64", []sourceNotice{n}); err == nil {
			t.Fatalf("accepted invalid review of %s", n.Path)
		}
	}
}
