package catalog

import (
	"errors"
	"regexp"
)

var (
	ErrGroupChanged        = errors.New("catalog group membership changed")
	ErrGroupRetired        = errors.New("catalog group is retired")
	ErrGroupMissing        = errors.New("catalog group does not exist")
	ErrGroupCapacity       = errors.New("catalog group capacity exhausted")
	ErrDuplicateGroupedKey = errors.New("catalog key exists in multiple live groups")
	groupName              = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

func ValidGroup(id string) bool { return groupName.MatchString(id) }

type GroupState struct {
	NamespaceComplete bool
	KeyRevision       uint64
	// ValueRevision changes on every record-value mutation, including direct SQL.
	ValueRevision uint64
	KeyFilterHead []byte
	Buckets       []string
	ID            string
	Generation    uint64
	Slot          int
	Retired       bool
}
type GroupValue struct {
	Group string
	Value []byte
}

// GroupTx is a physically grouped namespace. Logical retirement is atomic
// with ordinary catalog writes. PhysicalDropGroup requires caller quiescence
// of earlier snapshots (in Store, the payload/backup gate) and current owner
// authorization; it must never silently discard an active group.
// Logical retirement does not promise constant physical page/byte work.
type GroupTx interface {
	GroupAllocationReader
	PrepareGroupSlots(n int) error
	CreateGroup(id string) error
	GroupState(id string) (GroupState, bool, error)
	Groups(includeRetired bool) ([]GroupState, error)
	GroupBuckets(id string) ([]string, error)
	GetGroup(id, bucket string, key []byte) ([]byte, error)
	GetGrouped(bucket string, key []byte) (GroupValue, bool, error)
	GetGroupedMany(bucket string, keys [][]byte) (map[string]GroupValue, error)
	PutGroup(id, bucket string, key, value []byte) error
	DeleteGroupKey(id, bucket string, key []byte) error
	WriteGroupBatch(id string, b Batch) error
	ScanGroup(id, bucket string, opts ScanOptions, fn func(key, value []byte) error) error
	ScanGrouped(bucket string, opts ScanOptions, fn func(group string, key, value []byte) error) error
	RetireGroup(id string) error
	PhysicalDropGroup(id string) error
}

type GroupWork struct{ Reads, Writes, PhysicalDrops uint64 }
type GroupWorkReporter interface{ GroupWork() GroupWork }

// GroupBatchReader reads related values whose authoritative placement was
// already resolved in this transaction. It never changes registry visibility.
type GroupBatchReader interface {
	GetGroupMany(id, bucket string, keys [][]byte) (map[string][]byte, error)
}

// GroupOverlayReader combines ordinary values and one already resolved native
// group in the same snapshot. Ordinary values retain precedence, including
// empty values. Unknown identities still require GetGroupedMany, not this API.
// On a missing/retired group, any ordinary values are returned with the group
// error only if at least one requested key still needs the native lookup.
type GroupOverlayReader interface {
	GetGroupOverlayMany(id, bucket string, keys [][]byte) (map[string]GroupValue, error)
}

// GroupOverlayBatch contains positive ordinary/native values and classified
// unavailable requested groups. Unresolved keys are NOT an absence proof.
// Callers decide whether an unavailable location requires global fallback or
// is an error under their authoritative origin semantics.
type GroupOverlayBatch struct {
	Values      map[string]GroupValue
	Unavailable map[string]error
}

// MultiGroupOverlayReader reads exact (group,key) pairs in one snapshot, with
// ordinary values taking precedence (including empty bytes). A key requested
// from different groups is invalid. Backend/reader-fence errors are fatal;
// missing/retired groups are reported separately without hiding other values.
type MultiGroupOverlayReader interface {
	GetGroupsOverlayMany(bucket string, requests map[string][][]byte) (GroupOverlayBatch, error)
}

// MultiGroupBatchReader reads native-only exact (group,key) pairs, matching
// repeated GroupBatchReader.GetGroupMany calls. It does not inspect ordinary
// storage. Callers needing ordinary precedence must resolve it first or use
// MultiGroupOverlayReader. Unresolved keys never certify global absence.
type MultiGroupBatchReader interface {
	GetGroupsMany(bucket string, requests map[string][][]byte) (GroupOverlayBatch, error)
}

// GroupShareReader pins both existing member and group state against writes
// through this transaction. Absent keys do not acquire an existence lock.
type GroupShareReader interface {
	GetGroupedForShare(bucket string, key []byte) (GroupValue, bool, error)
}

// GroupAllocationReader returns occupied physical slots in this transaction,
// including retired groups awaiting collection. Backends maintain the count
// with native allocation/drop, never by scanning the live group registry.
// Backups reconstruct it from imported native groups rather than copying it.
type GroupAllocationReader interface {
	AllocatedGroupCount() (int, error)
}

// GroupMembershipTx exposes version-fenced immutable record-key summaries.
// Unknown/unready heads are never absence proofs. Key-set mutations advance
// KeyRevision and clear the head atomically, including native bulk writes.
type GroupMembershipTx interface {
	MembershipGroups() ([]GroupState, error)
	ScanGroupRecordKeys(id string, fn func([]byte) error) error
	ScanGroupIdentityKeys(id string, fn func([]byte) error) error
	ScanGroupPendingKeys(id string, fn func([]byte) error) error
	ScanGroupJournalKeys(id string, fn func([]byte) error) error
	InstallGroupRangeHead(expected GroupState, head []byte) error
	InstallGroupKeyFilter(expected GroupState, head, bitmap []byte) error
	GetGroupedSubset(bucket string, keys [][]byte, groups []string) (map[string]GroupValue, error)
}

// GroupBucketLister optionally answers, from the transaction's registry
// snapshot, which live groups hold rows of one namespace. It is a discovery
// aid for reads (which slots to look in), never a fence: a caller that needs
// current revisions uses the membership interfaces.
type GroupBucketLister interface {
	LiveGroupsWithBucket(bucket string) ([]string, error)
}

// GroupNamespaceMembershipTx optionally narrows discovery in the current
// transaction. It must include every live group whose namespace is possible,
// including unknown/incomplete namespace metadata. This is not an absence
// certificate and must never install a partial list as a full registry cache.
type GroupNamespaceMembershipTx interface {
	MembershipGroupsForBucket(bucket string) ([]GroupState, error)
}

// GroupSubsetScanner reads only current native bindings named by the caller.
// It supplies no absence proof; callers must conservatively select candidates.
type GroupSubsetScanner interface {
	ScanGroupedSubset(bucket string, opts ScanOptions, groups []string, fn func(group string, key, value []byte) error) error
}

const RecordKeyFilterBucket = "group_key_filter"
