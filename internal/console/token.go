package console

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ReadCredential returns the token held in the named systemd credential
// (LoadCredential= or SetCredential= in the unit). systemd gives the service
// a private copy in a directory only that service can read and whose files
// it cannot replace, so the owner-only mode required of a token file on disk
// does not apply: that copy is group-readable by design.
func ReadCredential(name string) (string, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return "", errors.New("no systemd credentials directory: a credential can be read only in a unit that sets LoadCredential= or SetCredential=")
	}
	if name == "" || name == "." || name == ".." || name != filepath.Base(name) {
		return "", fmt.Errorf("credential name %q must be a plain file name", name)
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return "", fmt.Errorf("read credential %s: %w", name, err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("credential %s is empty", name)
	}
	return token, nil
}
