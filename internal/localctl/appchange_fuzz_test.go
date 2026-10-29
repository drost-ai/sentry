package localctl

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzAppChangeJournal: arbitrary bytes in the application change journal
// (or a reviewed change plan file) either fail to decode or decode into a
// record whose backup paths are computed without panicking.
func FuzzAppChangeJournal(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.app-change-plan.v1","files":[{"path":"/x/compose.yaml","before_sha256":"aaaaaaaaaaaaaaaa","after_sha256":"bbbbbbbbbbbbbbbb"}],"journal_state":"intent","backups":[""],"before_bindings":["127.0.0.1:8080"],"listener_conflict":true}`))
	f.Add([]byte(`{"files":[{"path":"","before_sha256":"","after_sha256":"x"}],"backups":["a","b","c"]}`))
	f.Add([]byte(`[]`))
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		l := Layout{Root: dir}
		os.MkdirAll(l.appChangeDir(), 0o700)
		os.WriteFile(filepath.Join(l.appChangeDir(), "journal.json"), data, 0o600)
		j, err := loadAppJournal(l)
		if err != nil || j == nil {
			return
		}
		for i := range j.Files {
			_ = j.backup(l, i)
		}
		AppChangeFromFile(filepath.Join(l.appChangeDir(), "journal.json"))
	})
}
