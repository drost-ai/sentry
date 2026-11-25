package console

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadCredential(t *testing.T) {
	dir := t.TempDir()
	// systemd hands a service its credentials group-readable; that is the
	// case a token file check would refuse.
	if err := os.WriteFile(filepath.Join(dir, "console.token"), []byte("sst_reader_example\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "blank"), []byte(" \n"), 0o440); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "other.token")
	if err := os.WriteFile(outside, []byte("sst_reader_other"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if token, err := ReadCredential("console.token"); err != nil || token != "sst_reader_example" {
		t.Fatalf("credential: %q %v", token, err)
	}
	for _, name := range []string{"", ".", "..", "missing", "blank", "../" + filepath.Base(filepath.Dir(outside)) + "/other.token", outside, "sub/console.token"} {
		if token, err := ReadCredential(name); err == nil {
			t.Fatalf("credential %q was accepted: %q", name, token)
		}
	}

	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if _, err := ReadCredential("console.token"); err == nil || !strings.Contains(err.Error(), "LoadCredential") {
		t.Fatalf("outside a unit with credentials: %v", err)
	}
}
