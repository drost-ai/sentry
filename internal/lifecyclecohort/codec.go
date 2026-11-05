// Package lifecyclecohort is an isolated prototype for immutable completed
// lifecycle facts. No shipped command uses it yet. The codec preserves opaque
// record/outcome bytes; it does not decide whether those facts are valid or
// whether a record may be deleted. Those checks belong to the publishing and
// retiring transaction, under current authority and retention guards.
package lifecyclecohort

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/drost-ai/sentry/internal/contract"
)

const (
	MaxMembers = 128
	MaxDecoded = 512 << 10
	MaxEncoded = MaxDecoded + 4096
	headerSize = 12
	idDomain   = "drost.sentry.lifecycle-cohort.v1\x00"
)

var (
	magic        = [8]byte{'D', 'R', 'L', 'C', 0, 0, 0, 1}
	ErrInvalid   = errors.New("invalid lifecycle cohort")
	ErrReference = errors.New("lifecycle cohort reference mismatch")
)

// Source is one exact producer epoch. A cohort never fills sequence holes.
type Source struct{ Installation, Target, Producer, Epoch string }

func (s Source) identity(seq uint64) contract.EvidenceIdentity {
	return contract.EvidenceIdentity{Installation: s.Installation, Target: s.Target, Producer: s.Producer, Epoch: s.Epoch, Sequence: seq}
}
func (s Source) validate() error { return s.identity(1).Validate() }

// Member retains the original serialized facts and outcome identifiers.
// Encode copies these bytes. Their schema and completed-state validation are
// deliberately outside this representation layer; successful decoding is not
// authorization or proof of a completed deletion.
type Member struct {
	Sequence       uint64
	Record         []byte
	RawID          string
	RawOutcome     []byte
	DerivedID      string
	DerivedOutcome []byte
}

// Reference binds the storage object and slot to the expected evidence source.
// Callers must still authorize access before resolving it.
type Reference struct {
	CohortID string
	Slot     uint16
	Identity contract.EvidenceIdentity
}

// Cohort is immutable to its callers. Resolve returns independent byte copies.
type Cohort struct {
	id      string
	source  Source
	members []Member
}

func (c *Cohort) ID() string     { return c.id }
func (c *Cohort) Source() Source { return c.source }
func (c *Cohort) Len() int       { return len(c.members) }
func (c *Cohort) References() []Reference {
	refs := make([]Reference, len(c.members))
	for i, m := range c.members {
		refs[i] = Reference{CohortID: c.id, Slot: uint16(i), Identity: c.source.identity(m.Sequence)}
	}
	return refs
}

// ResolveEvidence binds an internal locator to its actual catalog key and
// installation. The caller still authorizes the target before serving data.
func (c *Cohort) ResolveEvidence(installation, evidenceID string, slot uint16) (Member, error) {
	if c.source.Installation != installation || int(slot) >= len(c.members) {
		return Member{}, ErrReference
	}
	identity := c.source.identity(c.members[slot].Sequence)
	if identity.EvidenceID() != evidenceID {
		return Member{}, ErrReference
	}
	return c.Resolve(Reference{CohortID: c.id, Slot: slot, Identity: identity})
}

func (c *Cohort) Resolve(ref Reference) (Member, error) {
	if ref.CohortID != c.id || int(ref.Slot) >= len(c.members) {
		return Member{}, ErrReference
	}
	m := c.members[ref.Slot]
	if ref.Identity != c.source.identity(m.Sequence) {
		return Member{}, ErrReference
	}
	m.Record = bytes.Clone(m.Record)
	m.RawOutcome = bytes.Clone(m.RawOutcome)
	m.DerivedOutcome = bytes.Clone(m.DerivedOutcome)
	return m, nil
}

func digest(b []byte) string {
	h := sha256.New()
	h.Write([]byte(idDomain))
	h.Write(b)
	return "lc1_" + hex.EncodeToString(h.Sum(nil))
}

// A record always remains while a member exists. Version 2 permits an
// individual outcome to be absent after its phase has moved to an exact
// receipt. Both its bytes and original ID disappear together; empty fields
// never mean an unfinished or failed deletion.
func validateMembers(members []Member, partial bool) error {
	if len(members) == 0 || len(members) > MaxMembers {
		return fmt.Errorf("%w: member count", ErrInvalid)
	}
	ids := make(map[string]bool, len(members)*2)
	for i, m := range members {
		if m.Sequence == 0 || i > 0 && m.Sequence <= members[i-1].Sequence {
			return fmt.Errorf("%w: sequence order", ErrInvalid)
		}
		if len(m.Record) == 0 || len(m.Record) > MaxDecoded {
			return fmt.Errorf("%w: record fact size", ErrInvalid)
		}
		for _, phase := range []struct {
			id   string
			body []byte
		}{{m.RawID, m.RawOutcome}, {m.DerivedID, m.DerivedOutcome}} {
			if phase.id == "" && len(phase.body) == 0 && partial {
				continue
			}
			if !contract.ValidID("dl", phase.id) || ids[phase.id] || len(phase.body) == 0 || len(phase.body) > MaxDecoded {
				return fmt.Errorf("%w: outcome identity or facts", ErrInvalid)
			}
			ids[phase.id] = true
		}
	}
	return nil
}

// Encode sorts a private copy by sequence and returns locators for that order.
// It is deterministic for the pinned toolchain. The content ID binds the full
// versioned compressed frame; changing the compression in a later version must
// not reinterpret an existing ID. No input member or input byte slice is kept.
func Encode(source Source, members []Member) (string, []byte, []Reference, error) {
	invalid := func(err error) (string, []byte, []Reference, error) { return "", nil, nil, err }
	if err := source.validate(); err != nil {
		return invalid(fmt.Errorf("%w: source", ErrInvalid))
	}
	if len(members) == 0 || len(members) > MaxMembers {
		return invalid(fmt.Errorf("%w: member count", ErrInvalid))
	}
	ordered := append([]Member(nil), members...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Sequence < ordered[j].Sequence })
	if err := validateMembers(ordered, true); err != nil {
		return invalid(err)
	}
	raw := make([]byte, 0, 4096)
	text := func(s string) { raw = binary.BigEndian.AppendUint16(raw, uint16(len(s))); raw = append(raw, s...) }
	for _, s := range []string{source.Installation, source.Target, source.Producer, source.Epoch} {
		text(s)
	}
	raw = binary.BigEndian.AppendUint16(raw, uint16(len(ordered)))
	blob := func(b []byte) bool {
		if len(raw) > MaxDecoded-4-len(b) {
			return false
		}
		raw = binary.BigEndian.AppendUint32(raw, uint32(len(b)))
		raw = append(raw, b...)
		return true
	}
	for _, m := range ordered {
		raw = binary.BigEndian.AppendUint64(raw, m.Sequence)
		text(m.RawID)
		text(m.DerivedID)
		if !blob(m.Record) || !blob(m.RawOutcome) || !blob(m.DerivedOutcome) {
			return invalid(fmt.Errorf("%w: decoded size", ErrInvalid))
		}
	}
	// An extracted single-member exception uses the plain frame: allocating a
	// compressor per retained member would make sparse retirement expensive.
	payload, mode := raw, byte(0)
	if len(ordered) > 1 {
		var packed bytes.Buffer
		z, err := flate.NewWriter(&packed, flate.BestSpeed)
		if err != nil {
			return invalid(err)
		}
		if _, err = z.Write(raw); err != nil {
			return invalid(err)
		}
		if err = z.Close(); err != nil {
			return invalid(err)
		}
		if packed.Len() < len(raw) {
			payload, mode = packed.Bytes(), 1
		}
	}
	encoded := append([]byte(nil), magic[:]...)
	encoded[6] = mode
	for _, m := range ordered {
		if m.RawID == "" || m.DerivedID == "" {
			encoded[7] = 2
			break
		}
	}
	encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(raw)))
	encoded = append(encoded, payload...)
	if len(encoded) > MaxEncoded {
		return invalid(fmt.Errorf("%w: encoded size", ErrInvalid))
	}
	id := digest(encoded)
	refs := make([]Reference, len(ordered))
	for i, m := range ordered {
		refs[i] = Reference{CohortID: id, Slot: uint16(i), Identity: source.identity(m.Sequence)}
	}
	return id, encoded, refs, nil
}

// Decode verifies the immutable frame and bounds all decompression and parsing.
// It rejects trailing compressed/plain bytes, unknown versions, duplicate
// identities and unsorted members. Corruption never selects a legacy fallback.
func Decode(expectedID string, encoded []byte) (*Cohort, error) {
	invalid := func(why string) (*Cohort, error) { return nil, fmt.Errorf("%w: %s", ErrInvalid, why) }
	if len(encoded) < headerSize || len(encoded) > MaxEncoded {
		return invalid("encoded size")
	}
	if !bytes.Equal(encoded[:6], magic[:6]) || (encoded[7] != 1 && encoded[7] != 2) || encoded[6] > 1 {
		return invalid("version")
	}
	if digest(encoded) != expectedID {
		return invalid("content identity")
	}
	size := binary.BigEndian.Uint32(encoded[8:12])
	if size == 0 || size > MaxDecoded {
		return invalid("decoded size")
	}
	var raw []byte
	if encoded[6] == 0 {
		if len(encoded)-headerSize != int(size) {
			return invalid("plain frame size")
		}
		raw = bytes.Clone(encoded[headerSize:])
	} else {
		input := bytes.NewReader(encoded[headerSize:])
		z := flate.NewReader(input)
		var err error
		raw, err = io.ReadAll(io.LimitReader(z, int64(size)+1))
		closeErr := z.Close()
		if err != nil || closeErr != nil || len(raw) != int(size) || input.Len() != 0 {
			return invalid("compressed frame")
		}
	}
	d := decoder{b: raw}
	source := Source{Installation: d.text(), Target: d.text(), Producer: d.text(), Epoch: d.text()}
	if d.err != nil || source.validate() != nil {
		return invalid("source")
	}
	n := d.u16()
	if d.err != nil || n == 0 || n > MaxMembers {
		return invalid("member count")
	}
	members := make([]Member, 0, n)
	for i := 0; i < int(n); i++ {
		m := Member{Sequence: d.u64(), RawID: d.text(), DerivedID: d.text()}
		m.Record = d.blob()
		m.RawOutcome = d.blob()
		m.DerivedOutcome = d.blob()
		if len(m.RawOutcome) == 0 {
			m.RawOutcome = nil
		}
		if len(m.DerivedOutcome) == 0 {
			m.DerivedOutcome = nil
		}
		if d.err != nil {
			return invalid("member framing")
		}
		members = append(members, m)
	}
	if d.off != len(d.b) {
		return invalid("trailing facts")
	}
	if err := validateMembers(members, encoded[7] == 2); err != nil {
		return nil, err
	}
	return &Cohort{id: expectedID, source: source, members: members}, nil
}

type decoder struct {
	b   []byte
	off int
	err error
}

func (d *decoder) take(n int) []byte {
	if d.err != nil {
		return nil
	}
	if n < 0 || n > len(d.b)-d.off {
		d.err = ErrInvalid
		return nil
	}
	b := d.b[d.off : d.off+n]
	d.off += n
	return b
}
func (d *decoder) u16() uint16 {
	b := d.take(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}
func (d *decoder) u64() uint64 {
	b := d.take(8)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}
func (d *decoder) text() string { return string(d.take(int(d.u16()))) }
func (d *decoder) blob() []byte {
	b := d.take(4)
	if b == nil {
		return nil
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(d.b)-d.off) {
		d.err = ErrInvalid
		return nil
	}
	return d.take(int(n))
}
