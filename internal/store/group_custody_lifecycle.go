package store

import "errors"

// Until sparse materialization/group retirement is integrated, individual
// lifecycle helpers must not rewrite a sealed base row or remove its bytes.
// Detached ordinary exceptions have Group=="" and use ordinary lifecycle rules.
func (t *Tx) requireIndividualCustodyLifecycle(row *recordEntry) error {
	if row.Group == "" {
		return nil
	}
	g, err := t.EvidenceGroup(row.Group)
	if err != nil {
		return err
	}
	if g == nil {
		return ErrIntegrity
	}
	if g.SealedCustody() {
		return errors.New("sealed native evidence requires materialized exception or group lifecycle; individual lifecycle is not enabled")
	}
	return nil
}
