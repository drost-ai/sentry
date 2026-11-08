package store

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestReviewNativePagesBinaryMergeByteFrontier(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	t.Cleanup(func() { s.Close() })
	if err := s.EnableGroupedCatalog(4); err != nil {
		t.Fatal(err)
	}
	prefix := []byte{0xfa, 0, 'p'}
	key := func(c byte) string { return string(append(bytes.Clone(prefix), c)) }
	bigNative := bytes.Repeat([]byte{'N'}, 4<<20)
	bigLegacy := bytes.Repeat([]byte{'L'}, 4<<20)
	native := map[string][]byte{key('a'): bigNative, key('c'): bigNative, key('e'): []byte("end"), "outside": []byte("ignored")}
	legacy := map[string][]byte{key('b'): bigLegacy, key('c'): []byte("ordinary override"), key('d'): bigLegacy}
	if err := s.Update(func(tx *Tx) error {
		if err := tx.CreateCatalogGroup("review_merge"); err != nil {
			return err
		}
		restore, err := tx.RouteGroup("review_merge", "sensor_index")
		if err != nil {
			return err
		}
		defer restore()
		for k, v := range native {
			if err := tx.PutRaw("sensor_index", k, v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		for k, v := range legacy {
			if err := tx.PutLegacyRaw("sensor_index", k, v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wantValues := map[string][]byte{}
	for k, v := range native {
		wantValues[k] = v
	}
	for k, v := range legacy {
		wantValues[k] = v
	}
	for _, reverse := range []bool{false, true} {
		for _, hint := range []int{1, 3, 256, 257} {
			t.Run(fmt.Sprintf("reverse=%v/hint=%d", reverse, hint), func(t *testing.T) {
				o := catalog.ScanOptions{Prefix: prefix, Reverse: reverse, PageRows: hint}
				if hint == 3 {
					if reverse {
						o.Start = []byte(key('d'))
					} else {
						o.Start = []byte(key('b'))
					}
					o.Exclusive = true
				}
				var expected []string
				for k := range wantValues {
					if !bytes.HasPrefix([]byte(k), prefix) {
						continue
					}
					if o.Start != nil {
						c := bytes.Compare([]byte(k), o.Start)
						if (!reverse && (c < 0 || o.Exclusive && c == 0)) || (reverse && (c > 0 || o.Exclusive && c == 0)) {
							continue
						}
					}
					expected = append(expected, k)
				}
				sort.Slice(expected, func(i, j int) bool {
					c := bytes.Compare([]byte(expected[i]), []byte(expected[j]))
					if reverse {
						return c > 0
					}
					return c < 0
				})
				i := 0
				if err := s.View(func(tx *Tx) error {
					return tx.scanCommitted("sensor_index", o, func(k, v []byte) error {
						if i >= len(expected) || string(k) != expected[i] {
							return fmt.Errorf("row %d key=%x expected=%q", i, k, expected)
						}
						if !bytes.Equal(v, wantValues[string(k)]) {
							return fmt.Errorf("row %d lost ordinary precedence", i)
						}
						i++
						return nil
					})
				}); err != nil {
					t.Fatal(err)
				}
				if i != len(expected) {
					t.Fatalf("received %d, expected %d", i, len(expected))
				}
			})
		}
	}
}

func TestReviewNativeDuplicateByteFrontierEarlyStop(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	t.Cleanup(func() { s.Close() })
	if err := s.EnableGroupedCatalog(4); err != nil {
		t.Fatal(err)
	}
	large := bytes.Repeat([]byte{'x'}, 4<<20)
	if err := s.Update(func(tx *Tx) error {
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		if err := native.CreateGroup("review_first"); err != nil {
			return err
		}
		for _, k := range []string{"a", "b", "c"} {
			if err := native.PutGroup("review_first", "sensor_index", []byte(k), large); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// A separate actual native transaction creates two physical copies of b.
	if err := s.Update(func(tx *Tx) error {
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		if err := native.CreateGroup("review_second"); err != nil {
			return err
		}
		return native.PutGroup("review_second", "sensor_index", []byte("b"), []byte("duplicate"))
	}); err != nil {
		t.Fatal(err)
	}
	for _, reverse := range []bool{false, true} {
		for _, hint := range []int{1, 256} {
			t.Run(fmt.Sprintf("reverse=%v/hint=%d", reverse, hint), func(t *testing.T) {
				seenDuplicate := false
				err := s.View(func(tx *Tx) error {
					native, err := tx.nativeGroups()
					if err != nil {
						return err
					}
					return native.ScanGrouped("sensor_index", catalog.ScanOptions{Reverse: reverse, PageRows: hint}, func(_ string, k, v []byte) error {
						if string(k) == "b" {
							seenDuplicate = true
							return catalog.ErrStop
						}
						return nil
					})
				})
				if !errors.Is(err, catalog.ErrDuplicateGroupedKey) || seenDuplicate {
					t.Fatalf("duplicate reached callback=%v, err=%v", seenDuplicate, err)
				}
			})
		}
	}
}

func TestReviewNativeDuplicateRowLookaheadByteThreshold(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	t.Cleanup(func() { s.Close() })
	if err := s.EnableGroupedCatalog(4); err != nil {
		t.Fatal(err)
	}
	// 256*(len(key)+len(value)) is just below 8 MiB; the 257th
	// (SQL lookahead) row crosses it. Both duplicate copies have this size.
	value := bytes.Repeat([]byte{'x'}, (8<<20)/256-6)
	if err := s.Update(func(tx *Tx) error {
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		if err := native.CreateGroup("review_row_first"); err != nil {
			return err
		}
		for i := 0; i < 513; i++ {
			if err := native.PutGroup("review_row_first", "sensor_index", []byte(fmt.Sprintf("k%04d", i)), value); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		if err := native.CreateGroup("review_row_second"); err != nil {
			return err
		}
		return native.PutGroup("review_row_second", "sensor_index", []byte("k0256"), value)
	}); err != nil {
		t.Fatal(err)
	}
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse=%v", reverse), func(t *testing.T) {
			seenDuplicate := false
			err := s.View(func(tx *Tx) error {
				native, err := tx.nativeGroups()
				if err != nil {
					return err
				}
				return native.ScanGrouped("sensor_index", catalog.ScanOptions{Reverse: reverse, PageRows: 256}, func(_ string, k, v []byte) error {
					if string(k) == "k0256" {
						seenDuplicate = true
						return catalog.ErrStop
					}
					return nil
				})
			})
			if !errors.Is(err, catalog.ErrDuplicateGroupedKey) || seenDuplicate {
				t.Fatalf("duplicate reached callback=%v, err=%v", seenDuplicate, err)
			}
		})
	}
}
