package q01bench

import "testing"

func TestArchivePublicationQualificationBoundIsExplicitAndValidated(t *testing.T) {
	if n, err := archivePublicationBound("", false); err != nil || n != 0 {
		t.Fatal("default changed", n, err)
	}
	for _, v := range []string{"1", "64", "128", "256", "4096"} {
		if n, err := archivePublicationBound(v, true); err != nil || n < 1 {
			t.Fatal(v, n, err)
		}
	}
	for _, v := range []string{"0", "-1", "4097", "invalid"} {
		if _, err := archivePublicationBound(v, true); err == nil {
			t.Fatal("invalid bound accepted", v)
		}
	}
	if _, err := archivePublicationBound("128", false); err == nil {
		t.Fatal("bound silently ignored outside grouped mode")
	}
}
