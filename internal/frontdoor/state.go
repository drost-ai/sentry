package frontdoor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/emergency"
)

// persisted is the front door's durable restoration state. It is written
// atomically (temporary file, fsync, rename, directory fsync) before an
// activation opens the path and when a closure retires a generation.
type persisted struct {
	// RetiredThrough is the highest restoration generation retired here;
	// no activation at or below it is accepted again.
	RetiredThrough uint64 `json:"retired_through"`
	// Active is the open activation, kept so a restart resumes it until
	// its expiry (or closes it at once when it expired meanwhile).
	Active string `json:"active,omitempty"`
	// UsedIDs are restoration identifiers already activated or retired
	// here (bounded; oldest dropped first).
	UsedIDs []string `json:"used_ids,omitempty"`
	// Receipts are closure receipts by restoration ID (bounded).
	Receipts map[string]string `json:"receipts,omitempty"`
	// ReceiptOrder keeps the insertion order of Receipts for bounding.
	ReceiptOrder []string `json:"receipt_order,omitempty"`
}

const (
	maxUsedIDs  = 1000
	maxReceipts = 200
)

func (p *persisted) used(id string) bool {
	for _, u := range p.UsedIDs {
		if u == id {
			return true
		}
	}
	return false
}

func (p *persisted) markUsed(id string) {
	if p.used(id) {
		return
	}
	p.UsedIDs = append(p.UsedIDs, id)
	if len(p.UsedIDs) > maxUsedIDs {
		p.UsedIDs = p.UsedIDs[len(p.UsedIDs)-maxUsedIDs:]
	}
}

func (p *persisted) addReceipt(id, receipt string) {
	if p.Receipts == nil {
		p.Receipts = map[string]string{}
	}
	if _, ok := p.Receipts[id]; !ok {
		p.ReceiptOrder = append(p.ReceiptOrder, id)
	}
	p.Receipts[id] = receipt
	for len(p.ReceiptOrder) > maxReceipts {
		delete(p.Receipts, p.ReceiptOrder[0])
		p.ReceiptOrder = p.ReceiptOrder[1:]
	}
}

// clone copies the state, maps and slices included, so a committed copy
// does not change with the live one.
func (p persisted) clone() persisted {
	c := p
	c.UsedIDs = append([]string(nil), p.UsedIDs...)
	c.ReceiptOrder = append([]string(nil), p.ReceiptOrder...)
	if p.Receipts != nil {
		c.Receipts = make(map[string]string, len(p.Receipts))
		for k, v := range p.Receipts {
			c.Receipts[k] = v
		}
	}
	return c
}

func loadState(path string) (persisted, error) {
	var p persisted
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("state file %s: %w", path, err)
	}
	return p, nil
}

// writeState and auditWrite are the front door's two writes to disk; tests
// replace them to fail on demand.
var (
	writeState = saveState
	auditWrite = func(f *os.File, b []byte) (int, error) { return f.Write(b) }
)

func writeFileSync(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func saveState(path string, p persisted) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeFileSync(path, append(data, '\n'))
}

// auditLog appends signed, hash-chained entries to audit.jsonl. Entries
// about the restoration lifecycle are synced before the call returns;
// connection entries are synced at most a second later.
type auditLog struct {
	mu       sync.Mutex
	f        *os.File
	size     int64 // bytes of complete entries; a failed append is cut back to it
	signer   *emergency.Signer
	inst     string
	target   string
	seq      uint64
	prev     string
	dirty    bool
	errors   int64
	recovery string
	// marks is the restoration lifecycle the log held when it was opened.
	marks auditMarks
}

// auditMarks summarizes the restoration lifecycle an audit log records:
// the activations it accepted, the highest generation a retirement or
// closure ended, and the closures with their receipts. The lifecycle
// entries are synced before the state file is written, so at a restart
// they show a retirement whose state write failed (and an activation whose
// own entry never made it to disk, which therefore never opened).
type auditMarks struct {
	accepted       map[string]uint64 // restoration ID -> generation
	retiredThrough uint64
	closures       map[string]auditClosure
}

type auditClosure struct {
	generation uint64
	receipt    string
}

func readMarks(lines [][]byte) auditMarks {
	m := auditMarks{accepted: map[string]uint64{}, closures: map[string]auditClosure{}}
	for _, line := range lines {
		if !bytes.Contains(line, []byte(`_accepted"`)) && !bytes.Contains(line, []byte(`"closure"`)) {
			continue
		}
		var e struct {
			Kind          string `json:"kind"`
			RestorationID string `json:"restoration_id"`
			Generation    uint64 `json:"generation"`
			Detail        struct {
				Receipt string `json:"receipt"`
			} `json:"detail"`
		}
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		switch e.Kind {
		case emergency.AuditActivationAccepted:
			m.accepted[e.RestorationID] = e.Generation
		case emergency.AuditRetirementAccepted:
			m.retiredThrough = max(m.retiredThrough, e.Generation)
		case emergency.AuditClosure:
			m.retiredThrough = max(m.retiredThrough, e.Generation)
			m.closures[e.RestorationID] = auditClosure{e.Generation, e.Detail.Receipt}
		}
	}
	return m
}

func openAudit(path string, signer *emergency.Signer, inst, target string) (*auditLog, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	a := &auditLog{f: f, signer: signer, inst: inst, target: target}
	// Find the last complete line; a torn final line (a crash during an
	// append) is cut off and reported in the next start entry.
	data, err := io.ReadAll(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	end := bytes.LastIndexByte(data, '\n') + 1
	if end < len(data) {
		if err := f.Truncate(int64(end)); err != nil {
			f.Close()
			return nil, err
		}
		a.recovery = fmt.Sprintf("truncated %d bytes of an incomplete final entry", len(data)-end)
		data = data[:end]
	}
	if _, err := f.Seek(int64(end), io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	a.size = int64(end)
	var lines [][]byte
	if end > 0 {
		lines = bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
		last := lines[len(lines)-1]
		var e emergency.AuditEntry
		if err := json.Unmarshal(last, &e); err != nil {
			f.Close()
			return nil, fmt.Errorf("audit log %s: last entry: %w", path, err)
		}
		a.seq, a.prev = e.Seq, emergency.LineSHA256(last)
	}
	a.marks = readMarks(lines)
	return a, nil
}

// append signs and writes an entry; sync forces it to disk now.
func (a *auditLog) append(kind, restorationID string, generation uint64, detail any, sync bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := emergency.AuditEntry{Seq: a.seq + 1, PrevSHA256: a.prev, At: time.Now().UTC(), Installation: a.inst, Target: a.target,
		Kind: kind, RestorationID: restorationID, Generation: generation}
	if detail != nil {
		raw, err := json.Marshal(detail)
		if err != nil {
			return err
		}
		e.Detail = raw
	}
	line, err := a.signer.SignEntry(&e)
	if err != nil {
		return err
	}
	if _, err := auditWrite(a.f, append(line, '\n')); err != nil {
		// Cut a partial entry so the chain continues from the last
		// complete one.
		a.f.Truncate(a.size)
		a.f.Seek(a.size, io.SeekStart)
		a.errors++
		return err
	}
	a.seq, a.prev = e.Seq, emergency.LineSHA256(line)
	a.size += int64(len(line) + 1)
	if sync {
		a.dirty = false
		if err := a.f.Sync(); err != nil {
			a.errors++
			return err
		}
		return nil
	}
	a.dirty = true
	return nil
}

func (a *auditLog) flush() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.dirty {
		a.dirty = false
		if a.f.Sync() != nil {
			a.errors++
		}
	}
}

func (a *auditLog) position() (uint64, string, int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.seq, a.prev, a.errors
}

func (a *auditLog) close() error {
	a.flush()
	return a.f.Close()
}

// readAudit returns up to limit raw lines with seq > after and, when upTo
// is not zero, seq <= upTo, read from the file (so a reader gets exactly
// the bytes the chain hashes cover).
func readAudit(path string, after uint64, limit int, upTo uint64) ([]json.RawMessage, uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var out []json.RawMessage
	var last uint64
	for sc.Scan() {
		line := sc.Bytes()
		var head struct {
			Seq uint64 `json:"seq"`
		}
		if json.Unmarshal(line, &head) != nil {
			return nil, 0, errors.New("audit log has a malformed entry")
		}
		if head.Seq <= after {
			continue
		}
		if len(out) == limit || (upTo > 0 && head.Seq > upTo) {
			break
		}
		out = append(out, append(json.RawMessage(nil), line...))
		last = head.Seq
	}
	return out, last, sc.Err()
}
