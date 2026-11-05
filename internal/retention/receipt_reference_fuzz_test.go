package retention

import (
	"strings"
	"testing"
)

func FuzzDoneReference(f *testing.F) {
	f.Add([]byte(doneReferencePrefix + "dr1_" + strings.Repeat("a", 64)))
	f.Add([]byte("\x02unknown\x00x"))
	f.Add([]byte("\x01finished\x00legacy"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 65536 {
			return
		}
		id, ref, err := parseDoneReference(raw)
		if err != nil {
			return
		}
		if ref {
			if len(id) != 68 || !strings.HasPrefix(id, "dr1_") {
				t.Fatal("invalid successful reference")
			}
			again, ok, err := parseDoneReference([]byte(doneReferencePrefix + id))
			if err != nil || !ok || again != id {
				t.Fatal("reference round trip changed identity")
			}
		} else if len(raw) > 0 && raw[0] == 2 {
			t.Fatal("unknown reference version treated as legacy")
		}
	})
}
