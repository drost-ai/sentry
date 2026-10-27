// Package contract defines Sentry's canonical public contract: identities,
// evidence and observation records, events, incidents, principals, grants,
// actions, gateway policies, errors, capabilities and the HTTP route table.
//
// The Go types are executable: JSON Schemas and OpenAPI are generated from
// them (see internal/schema and cmd/... generators) and every request is
// validated against the generated schema before semantic validation.
package contract

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Grammar for operator-chosen names (installation, target, producer, executor
// and route identifiers). Lowercase, digits and hyphens; no path separators.
const NamePattern = `^[a-z0-9][a-z0-9-]{0,62}$`

// EpochPattern is the producer epoch grammar. Producers generate a fresh
// epoch whenever their spool sequence space is (re)created.
const EpochPattern = `^[0-9a-z]{16,32}$`

// Generated identifier grammars. Every generated ID is a fixed prefix plus
// 26 lowercase base32 characters of 128 random bits (or of a SHA-256 prefix
// for deterministic identities).
const (
	EvidenceIDPattern    = `^ev1_[0-9a-f]{32}$`
	PrincipalIDPattern   = `^pr_[a-z2-7]{26}$`
	GrantIDPattern       = `^gr_[a-z2-7]{26}$`
	ActionIDPattern      = `^ac_[a-z2-7]{26}$`
	PolicyIDPattern      = `^po_[a-z2-7]{26}$`
	PreviewIDPattern     = `^ip_[a-z2-7]{26}$`
	AssessmentIDPattern  = `^as_[a-z2-7]{26}$`
	IncidentIDPattern    = `^in_[a-z2-7]{26}$`
	ProbeIDPattern       = `^pb_[a-z2-7]{26}$`
	BlobIDPattern        = `^bl_[a-z2-7]{26}$`
	HandlePattern        = `^mh_[a-z2-7]{26}$`
	EventIDPattern       = `^je_[0-9a-f]{16}$`
	RequestIDPattern     = `^rq_[a-z2-7]{26}$`
	RestorationIDPattern = `^er_[a-z2-7]{26}$`
	// E03 custody identifiers.
	CatalogIDPattern      = `^ct_[a-z2-7]{26}$`
	SegmentIDPattern      = `^sg_[a-z2-7]{26}$`
	PreservationIDPattern = `^pv_[a-z2-7]{26}$`
	HoldIDPattern         = `^hd_[a-z2-7]{26}$`
	DeletionIDPattern     = `^dl_[a-z2-7]{26}$`
	RetentionPlanPattern  = `^rp_[a-z2-7]{26}$`
	BackupIDPattern       = `^bk_[a-z2-7]{26}$`
	MigrationIDPattern    = `^mg_[a-z2-7]{26}$`
	WorkIDPattern         = `^wk_[a-z2-7]{26}$`
	IdempotencyPattern    = `^[A-Za-z0-9._:-]{8,128}$`
	TokenPattern          = `^sst_[a-z]{2,10}_[A-Za-z0-9_-]{43}$`
)

var (
	nameRE     = regexp.MustCompile(NamePattern)
	epochRE    = regexp.MustCompile(EpochPattern)
	evidenceRE = regexp.MustCompile(EvidenceIDPattern)
	idempRE    = regexp.MustCompile(IdempotencyPattern)
	generated  = map[string]*regexp.Regexp{
		"pr": regexp.MustCompile(PrincipalIDPattern),
		"gr": regexp.MustCompile(GrantIDPattern),
		"ac": regexp.MustCompile(ActionIDPattern),
		"po": regexp.MustCompile(PolicyIDPattern),
		"ip": regexp.MustCompile(PreviewIDPattern),
		"as": regexp.MustCompile(AssessmentIDPattern),
		"in": regexp.MustCompile(IncidentIDPattern),
		"pb": regexp.MustCompile(ProbeIDPattern),
		"bl": regexp.MustCompile(BlobIDPattern),
		"mh": regexp.MustCompile(HandlePattern),
		"rq": regexp.MustCompile(RequestIDPattern),
		"er": regexp.MustCompile(RestorationIDPattern),
		"ct": regexp.MustCompile(CatalogIDPattern),
		"sg": regexp.MustCompile(SegmentIDPattern),
		"pv": regexp.MustCompile(PreservationIDPattern),
		"hd": regexp.MustCompile(HoldIDPattern),
		"dl": regexp.MustCompile(DeletionIDPattern),
		"rp": regexp.MustCompile(RetentionPlanPattern),
		"bk": regexp.MustCompile(BackupIDPattern),
		"mg": regexp.MustCompile(MigrationIDPattern),
		"wk": regexp.MustCompile(WorkIDPattern),
	}
)

var lowerBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// ValidName reports whether s matches NamePattern.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// ValidEpoch reports whether s matches EpochPattern.
func ValidEpoch(s string) bool { return epochRE.MatchString(s) }

// ValidEvidenceID reports whether s is a well-formed evidence identifier.
func ValidEvidenceID(s string) bool { return evidenceRE.MatchString(s) }

// ValidIdempotencyKey reports whether s is an acceptable client idempotency key.
func ValidIdempotencyKey(s string) bool { return idempRE.MatchString(s) }

// ValidID reports whether s is a well-formed generated ID with the given
// two-letter prefix (for example "ac" for actions).
func ValidID(prefix, s string) bool {
	re, ok := generated[prefix]
	return ok && re.MatchString(s)
}

// NewID returns prefix + "_" + 26 base32 characters of 128 random bits.
func NewID(prefix string) string {
	if _, ok := generated[prefix]; !ok {
		panic("contract: unknown ID prefix " + prefix)
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("contract: crypto/rand failed: " + err.Error())
	}
	return prefix + "_" + lowerBase32.EncodeToString(b[:])
}

// DerivedID returns a deterministic ID: prefix + "_" + base32 of the first
// 16 bytes of SHA-256 over a domain-separated, length-prefixed encoding of
// parts. Used for identities that must be stable across retries and restarts.
func DerivedID(prefix, domain string, parts ...string) string {
	if _, ok := generated[prefix]; !ok {
		panic("contract: unknown ID prefix " + prefix)
	}
	sum := domainHash(domain, parts...)
	return prefix + "_" + lowerBase32.EncodeToString(sum[:16])
}

func domainHash(domain string, parts ...string) [32]byte {
	h := sha256.New()
	writeField(h, domain)
	for _, p := range parts {
		writeField(h, p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func writeField(h interface{ Write([]byte) (int, error) }, s string) {
	h.Write([]byte(strconv.Itoa(len(s))))
	h.Write([]byte{':'})
	h.Write([]byte(s))
}

// EvidenceIdentity is the stable identity of one producer record. It exists
// before any archive segment is assigned and never changes afterwards.
type EvidenceIdentity struct {
	Installation string `json:"installation" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Target       string `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Producer     string `json:"producer" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Epoch        string `json:"epoch" schema:"pattern=^[0-9a-z]{16,32}$"`
	Sequence     uint64 `json:"sequence" schema:"min=1"`
}

// EvidenceIDDomain separates evidence ID hashing from every other use.
const EvidenceIDDomain = "drost.sentry.evidence-id.v1"

// Validate checks every identity component.
func (i EvidenceIdentity) Validate() error {
	switch {
	case !ValidName(i.Installation):
		return errors.New("installation does not match the name grammar")
	case !ValidName(i.Target):
		return errors.New("target does not match the name grammar")
	case !ValidName(i.Producer):
		return errors.New("producer does not match the name grammar")
	case !ValidEpoch(i.Epoch):
		return errors.New("epoch does not match the epoch grammar")
	case i.Sequence == 0:
		return errors.New("sequence must be at least 1")
	}
	return nil
}

// EvidenceID returns the canonical evidence identifier:
//
//	"ev1_" + hex(SHA-256(len:domain len:installation len:target len:producer
//	                      len:epoch len:decimal(sequence))[0:16])
//
// where len is the decimal byte length followed by ':'. The length prefixes
// make the encoding injective, so distinct identities cannot collide by
// concatenation.
func (i EvidenceIdentity) EvidenceID() string {
	sum := domainHash(EvidenceIDDomain, i.Installation, i.Target, i.Producer, i.Epoch, strconv.FormatUint(i.Sequence, 10))
	return "ev1_" + hex.EncodeToString(sum[:16])
}

func (i EvidenceIdentity) String() string {
	return fmt.Sprintf("%s/%s/%s/%s/%d", i.Installation, i.Target, i.Producer, i.Epoch, i.Sequence)
}

// NewEpoch returns a fresh producer epoch: 26 lowercase base32 characters of
// 128 random bits. Epoch strings are compared for equality only; ordering of
// epochs is recorded by the platform at registration time.
func NewEpoch() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("contract: crypto/rand failed: " + err.Error())
	}
	return lowerBase32.EncodeToString(b[:])
}

// EventID formats a journal sequence as a public event identifier.
func EventID(sequence uint64) string { return fmt.Sprintf("je_%016x", sequence) }

// Cursor is a resumable position in the event journal. The encoded form is
// "c1_" + 8 hex characters binding the installation + "_" + 16 hex sequence
// digits. It identifies the last event the client has consumed.
type Cursor struct {
	Installation string
	Sequence     uint64
	// Generation is the catalog restore generation the cursor was issued
	// in (E03): 0 for a catalog never restored, so E01/E02 cursors are
	// unchanged.
	Generation int
}

func installationTag(installation string, generation int) string {
	if generation > 0 {
		installation = fmt.Sprintf("%s#restore-%d", installation, generation)
	}
	sum := domainHash("drost.sentry.cursor.v1", installation)
	return hex.EncodeToString(sum[:4])
}

// Encode returns the opaque cursor string.
func (c Cursor) Encode() string {
	return fmt.Sprintf("c1_%s_%016x", installationTag(c.Installation, c.Generation), c.Sequence)
}

// ErrMalformedCursor is returned for malformed or foreign cursors.
var ErrMalformedCursor = errors.New("cursor is malformed or belongs to a different installation")

// DecodeCursor parses a cursor issued by installation. The empty string is the
// beginning of the journal.
func DecodeCursor(installation string, generation int, s string) (Cursor, error) {
	if s == "" {
		return Cursor{Installation: installation, Generation: generation}, nil
	}
	parts := strings.Split(s, "_")
	if len(parts) != 3 || parts[0] != "c1" || len(parts[1]) != 8 || len(parts[2]) != 16 {
		return Cursor{}, ErrMalformedCursor
	}
	// Only the encoding Encode produces (lowercase hex) is accepted: one
	// position has one cursor string.
	if strings.ToLower(parts[2]) != parts[2] {
		return Cursor{}, ErrMalformedCursor
	}
	seq, err := strconv.ParseUint(parts[2], 16, 64)
	if err != nil {
		return Cursor{}, ErrMalformedCursor
	}
	for g := generation; g >= 0; g-- {
		if parts[1] == installationTag(installation, g) {
			return Cursor{Installation: installation, Sequence: seq, Generation: g}, nil
		}
	}
	return Cursor{}, ErrMalformedCursor
}
