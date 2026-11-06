package q01bench

import "testing"

func TestWriterQueryClassesContainNoSQLOrEvidence(t *testing.T) {
	for _, x := range []struct{ q, want string }{
		{"SELECT e.key FROM x.catalog_group_entries e WHERE e.key=ANY($1)", "group.lookup"},
		{"SELECT e.key FROM x.catalog_group_entries e ORDER BY e.key LIMIT 4", "group.scan"},
		{"INSERT INTO x.catalog_group_entries VALUES ('SECRET')", "group.write"},
		{"SELECT * FROM x.catalog_groups", "group.registry"},
		{"SELECT * FROM x.catalog_entries WHERE key='SECRET'", "legacy.lookup"},
		{"SELECT 'SECRET'", "other"},
	} {
		if got := writerQueryClass(x.q); got != x.want {
			t.Fatalf("class %q, want %q", got, x.want)
		}
	}
}
