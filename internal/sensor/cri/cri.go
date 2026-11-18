// Package cri maps container runtime (CRI) log files, as kubelet and the
// runtime write them under /var/log/pods, to sensor log records
// (docs/e05-sensor-contract.md section 9). A physical line is
// "<RFC3339Nano timestamp> <stdout|stderr> <F|P> <content>"; P marks a
// partial line the runtime split, continued by later lines of the same
// stream up to an F. Fragments keep the exact source bytes (a line that
// does not parse is kept whole as malformed); a partial sequence becomes a
// derived log record citing its fragments.
package cri

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/sensor/follow"
)

// Prefix is a parsed CRI line prefix.
type Prefix struct {
	Timestamp time.Time
	Stream    string // stdout | stderr
	Tag       string // F | P
	Content   int    // offset of the content in the line
}

// ParsePrefix parses a line's CRI prefix; ok is false for a malformed line.
func ParsePrefix(line []byte) (p Prefix, ok bool) {
	sp := bytes.IndexByte(line, ' ')
	if sp <= 0 {
		return p, false
	}
	ts, err := time.Parse(time.RFC3339Nano, string(line[:sp]))
	if err != nil {
		return p, false
	}
	rest := line[sp+1:]
	switch {
	case bytes.HasPrefix(rest, []byte("stdout ")):
		p.Stream = contract.LogStdout
	case bytes.HasPrefix(rest, []byte("stderr ")):
		p.Stream = contract.LogStderr
	default:
		return p, false
	}
	rest = rest[len("stdout "):]
	if len(rest) == 0 || rest[0] != 'F' && rest[0] != 'P' {
		return p, false
	}
	p.Tag, p.Content = string(rest[:1]), sp+1+len("stdout ")+1
	if len(rest) > 1 {
		if rest[1] != ' ' {
			return p, false
		}
		p.Content++
	}
	p.Timestamp = ts.UTC()
	return p, true
}

// LineState carries a physical line across its chunks (a line longer than
// the follower's bound arrives in pieces, possibly across batches): the
// prefix parsed from its first chunk and the running digest of the whole
// line. It is stored with the file's checkpoint.
type LineState struct {
	Stream    string     `json:"stream,omitempty"`
	Tag       string     `json:"tag,omitempty"`
	Timestamp *time.Time `json:"timestamp,omitempty"`
	Malformed bool       `json:"malformed,omitempty"`
	Hash      []byte     `json:"hash,omitempty"`
}

func marshalHash(h interface{ Sum([]byte) []byte }) []byte {
	b, _ := h.(encoding.BinaryMarshaler).MarshalBinary()
	return b
}

func restoreHash(state []byte) (hashState, error) {
	h := sha256.New()
	if len(state) > 0 {
		if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
			return nil, err
		}
	}
	return h, nil
}

type hashState interface {
	Write([]byte) (int, error)
	Sum([]byte) []byte
}

// Fragment maps one follower chunk to a log fragment (its File is filled by
// the caller) and advances the line state; the state is cleared after the
// line's last chunk.
func (s *LineState) Fragment(l follow.Line) (contract.LogFragment, error) {
	if l.Chunk == 0 {
		*s = LineState{}
		if p, ok := ParsePrefix(l.Data); ok {
			ts := p.Timestamp
			s.Stream, s.Tag, s.Timestamp = p.Stream, p.Tag, &ts
		} else {
			s.Stream, s.Malformed = contract.LogUnknown, true
		}
	} else if s.Stream == "" {
		return contract.LogFragment{}, errors.New("a continuation chunk without its line's first chunk")
	}
	h, err := restoreHash(s.Hash)
	if err != nil {
		return contract.LogFragment{}, err
	}
	h.Write(l.Data)
	content := l.Data
	if l.Chunk == 0 && !s.Malformed {
		p, _ := ParsePrefix(l.Data)
		content = l.Data[p.Content:]
	}
	f := contract.LogFragment{Stream: s.Stream, Tag: s.Tag, Timestamp: s.Timestamp, Malformed: s.Malformed,
		Content: append([]byte(nil), content...), ChunkIndex: l.Chunk, LastChunk: l.Last}
	if l.Last {
		f.LineSHA256 = hex.EncodeToString(h.Sum(nil))
		*s = LineState{}
	} else {
		s.Hash = marshalHash(h)
	}
	return f, nil
}

// MaxChainFragments bounds a derived record's citations; a longer partial
// sequence is split into records marked incomplete.
const MaxChainFragments = 256

// PartialChainEnd classifies a partial sequence's last fragment.
func PartialChainEnd(f *contract.LogFragment, count int) (ends, complete bool) {
	complete = f.Tag == "F" && f.LastChunk
	return complete || count >= MaxChainFragments, complete
}

// Chain is an open partial sequence of one stream.
type Chain struct {
	Fragments []string  `json:"fragments"`
	Length    int64     `json:"length"`
	Hash      []byte    `json:"hash"`
	FirstAt   time.Time `json:"first_at"`
	LastAt    time.Time `json:"last_at"`
}

// Chains are a file's open partial sequences per target and stream; they
// are stored with the file's checkpoint.
type Chains map[string]map[string]*Chain

// Clone returns an independent copy (the caller applies the copy only once
// its records are committed).
func (c Chains) Clone() Chains {
	out := Chains{}
	for t, streams := range c {
		out[t] = map[string]*Chain{}
		for s, ch := range streams {
			cp := *ch
			cp.Fragments = append([]string(nil), ch.Fragments...)
			cp.Hash = append([]byte(nil), ch.Hash...)
			out[t][s] = &cp
		}
	}
	return out
}

// Add appends one committed fragment (its evidence ID known) of target and
// returns the logical record it completes: an F line closing a partial
// sequence, or a sequence reaching MaxChainFragments (incomplete). A
// complete line with no partial sequence before it is its own message and
// derives nothing.
func (c Chains) Add(target string, f *contract.LogFragment, evidenceID string) (*contract.LogRecord, error) {
	if f.Malformed {
		return nil, nil
	}
	streams := c[target]
	if streams == nil {
		streams = map[string]*Chain{}
		c[target] = streams
	}
	ch := streams[f.Stream]
	if ch == nil {
		if f.Tag == "F" {
			return nil, nil
		}
		ch = &Chain{FirstAt: *f.Timestamp}
		streams[f.Stream] = ch
	}
	h, err := restoreHash(ch.Hash)
	if err != nil {
		return nil, err
	}
	h.Write(f.Content)
	ch.Fragments = append(ch.Fragments, evidenceID)
	ch.Length += int64(len(f.Content))
	ch.LastAt = *f.Timestamp
	ch.Hash = marshalHash(h)
	ends, closes := PartialChainEnd(f, len(ch.Fragments))
	if !ends {
		return nil, nil
	}
	delete(streams, f.Stream)
	return &contract.LogRecord{Stream: f.Stream, Fragments: ch.Fragments, Length: ch.Length, SHA256: hex.EncodeToString(h.Sum(nil)),
		Complete: closes, FirstAt: ch.FirstAt, LastAt: ch.LastAt}, nil
}

var (
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
)

// Siblings selects kubelet's rotated generations of a container log
// (base.<YYYYMMDD-HHMMSS>[.gz]), oldest first.
func Siblings(base string, names []string) []string {
	var out []string
	for _, n := range names {
		stamp, ok := strings.CutPrefix(strings.TrimSuffix(n, ".gz"), base+".")
		if !ok || len(stamp) != len("20060102-150405") {
			continue
		}
		if _, err := time.Parse("20060102-150405", stamp); err == nil {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.TrimSuffix(out[i], ".gz"), strings.TrimSuffix(out[j], ".gz")
		if a == b {
			return !strings.HasSuffix(out[i], ".gz")
		}
		return a < b
	})
	return out
}

// LogPath returns the kubelet log file of one container instance
// (<root>/<namespace>_<pod>_<uid>/<container>/<restart>.log). The parts
// come from the inventory, never from log content; a part that could
// leave the root is refused.
func LogPath(root, namespace, pod, podUID, container string, restart int) (string, error) {
	if !dnsLabel.MatchString(namespace) || !dnsLabel.MatchString(container) || !dnsSubdomain.MatchString(pod) || strings.Contains(pod, "..") ||
		!contract.ValidKubeUID(podUID) || restart < 0 {
		return "", fmt.Errorf("log path parts %q/%q/%q are not Kubernetes names", namespace, pod, container)
	}
	p := filepath.Join(root, namespace+"_"+pod+"_"+podUID, container, strconv.Itoa(restart)+".log")
	if rel, err := filepath.Rel(root, p); err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("log path %s leaves %s", p, root)
	}
	return p, nil
}
