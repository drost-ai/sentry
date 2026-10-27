# Archive segment format (DSA1)

`drost.sentry.archive-segment.v1`, implemented in
`internal/archive/segment`. One segment is one immutable encrypted object
holding whole records of one installation, target and retention class: each
record's envelope (the canonical producer-record JSON, which carries the URI,
headers and other sensitive fields) and each of its body parts. Records keep
their evidence IDs; a segment never re-cuts E02's stream segments or changes
byte accounting. The custody contract is in
[e03-custody-contract](e03-custody-contract.md#8-archive).

## Keys

Every segment has its own fresh 256-bit payload key from a key provider
(`internal/keys`). It is wrapped under the segment's binding:

- installation
- target
- class
- segment ID (`sg_…`)
- format

The binding is authenticated: AES-GCM associated data for the local
provider, the KMS encryption context for AWS KMS. A wrapped key copied to
another segment, target, class or installation does not unwrap. The local
provider is a key-ring directory of owner-only `archive-<n>.key` files.
The newest file wraps new keys and every file unwraps what it wrapped, so
rotation adds a file and old segments stay readable. Removing a version
makes its segments `key_unavailable`; they are never rewrapped or read
with another version.

The payload key is used only to encrypt this segment. Preservation copies
are written as new segments with new payload keys
([preservation](e03-custody-contract.md#103-preservation)), never by
rewrapping a routine key.

## Layout

All integers are big-endian.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `DSA1` |
| 4 | 1 | version (1) |
| 5 | 4 | header length H (at most 64 KiB) |
| 9 | H | header: JSON `{format, segment_id, installation, target, class, created_at, frame_size, key}`; `key` is the wrapped payload key (provider, key reference, version, ciphertext) |
| 9+H | … | entries, back to back |
| … | L | index: 12-byte nonce, then AES-256-GCM ciphertext of the index JSON (at most 4 MiB of plaintext) |
| end−32 | 32 | trailer: index offset (8), index length L (8), header length H (4), entry count (4), `DSA1TAIL` (8) |

### Entries

An entry is one part's plaintext, split into 64 KiB frames. Each frame is
sealed with AES-256-GCM under the payload key; the last frame may be
shorter, and an empty part is one empty last frame.

- **Nonce:** the entry's random 7-byte prefix, then a 32-bit frame counter,
  then a last-frame flag (`0x00` or `0x01`). This is the STREAM
  construction also used by SSB1, age and Tink.
- **Associated data:** SHA-256 of the header bytes [0, 9+H), then the
  entry index (4 bytes), then SHA-256 of the entry name
  `evidence_id "/" part`.

So the following all fail authentication:
- a frame moved to another entry or another segment
- reordered, duplicated or dropped frames
- truncation, including exactly at a frame boundary
- a changed header

### Index

The index lists, for each entry:
- the evidence ID and part
- the offset and ciphertext length
- the plaintext size and SHA-256
- the nonce prefix

It is encrypted under the payload key, with the header digest and `index`
as associated data. Plaintext digests exist only inside it, never in a
manifest or object name.

## Reading

Opening a segment reads and checks the header, the trailer and the index.
- **Bounds:** the reader reads at most 64 KiB + 4 MiB + 41 bytes,
  whatever the object's size claims.
- **Binding:** the header must name the expected segment, installation,
  target and class; otherwise the segment is refused before any key is
  unwrapped.
- **Index checks:** every entry must lie in the data region, back to back,
  with a length consistent with its size, no duplicates, and the trailer's
  entry count.

Reading one entry reads only that entry's byte range. Plaintext is
returned frame by frame after each frame authenticates, with two frame
buffers at most. At EOF the reader checks the size and SHA-256 against
the index and returns an integrity error instead of EOF if they differ.
A caller never receives unverified bytes as complete.

## Tests and fuzzing

`internal/archive/segment`:

| Test | What it checks |
| --- | --- |
| `TestRoundTripAndIndexedRetrieval` | Empty, single-frame, exact-frame and multi-frame entries round-trip; no plaintext in the object |
| `TestBoundedRetrieval` | One small entry of a 96 MiB segment reads under 128 KiB; streaming the 96 MiB entry grows the heap by under 4 MiB |
| `TestTamperingFailsVerification` | Rejects a flipped header, ciphertext, tag or index bit; truncation; trailer changes; swapped entries or frames; another expected binding; a rewritten header binding (the key does not unwrap) |
| `TestLocalKeyRotationAndCache` | Rotation reads old segments and wraps new ones with the newest version; a removed version is `key_unavailable`; the key cache never serves a key for another binding |
| `FuzzOpenSegment` | Arbitrary and mutated objects never panic, never read beyond the bounds, and never yield an unverified entry |
