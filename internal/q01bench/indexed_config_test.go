package q01bench

import "testing"

func TestIndexedArchiveBenchmarkSelectionIsExplicit(t *testing.T) {
	t.Setenv("SENTRY_Q01_INDEXED_ARCHIVE_WORK", "0")
	c, err := loadConfig()
	if err != nil || c.IndexedArchiveWork {
		t.Fatal(c, err)
	}
	t.Setenv("SENTRY_Q01_INDEXED_ARCHIVE_WORK", "1")
	t.Setenv("SENTRY_TEST_ARCHIVE", "local")
	c, err = loadConfig()
	if err != nil || !c.IndexedArchiveWork {
		t.Fatal(c, err)
	}
	t.Setenv("SENTRY_TEST_ARCHIVE", "none")
	if _, err := loadConfig(); err == nil {
		t.Fatal("indexed work accepted without archive")
	}
	t.Setenv("SENTRY_Q01_INDEXED_ARCHIVE_WORK", "bad")
	if _, err := loadConfig(); err == nil {
		t.Fatal("invalid selection ignored")
	}
}
