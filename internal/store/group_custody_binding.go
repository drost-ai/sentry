package store

import (
	"crypto/subtle"
	"encoding/json"
)

type custodyCurrentBinding struct {
	Root   string               `json:"root"`
	Native custodyNativeBinding `json:"native"`
	MAC    string               `json:"mac"`
}

func (s *Store) currentBindingMAC(b custodyCurrentBinding) string {
	b.MAC = ""
	raw, _ := json.Marshal(b)
	return s.MAC([]byte("custody-current-binding/v1"), raw)
}
func (t *Tx) installCustodyBinding(h *GroupCustodySeal, native custodyNativeBinding) error {
	b := custodyCurrentBinding{Root: h.MAC, Native: native}
	b.MAC = t.s.currentBindingMAC(b)
	restore, err := t.RouteGroup(h.Group+"_d", custodySealState)
	if err != nil {
		return err
	}
	defer restore()
	return t.Put(custodySealState, "binding/"+h.Group, b)
}
func (t *Tx) currentCustodyBinding(h *GroupCustodySeal) (custodyNativeBinding, error) {
	var b custodyCurrentBinding
	found, err := t.sealGet(h.Group, "binding/"+h.Group, &b)
	if err != nil {
		return custodyNativeBinding{}, err
	}
	if !found {
		return h.Native, nil
	}
	if b.Root != h.MAC || len(b.MAC) != 64 || subtle.ConstantTimeCompare([]byte(b.MAC), []byte(t.s.currentBindingMAC(b))) != 1 {
		return custodyNativeBinding{}, ErrIntegrity
	}
	return b.Native, nil
}
