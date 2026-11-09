package store

import "time"

// The storage primitive stays private in product builds. Existing independent
// storage-level probes retain their exact call/assertions through this adapter.
func (t *Tx) ApplyCustodyPublication(p *PreparedCustodyPublication, authorize func(*Tx, CustodyObjectProof) error, publish func(*Tx, time.Time) error) error {
	return t.applyCustodyPublication(p, authorize, publish)
}
