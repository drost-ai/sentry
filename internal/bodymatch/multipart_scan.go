package bodymatch

import (
	"bufio"
	"bytes"
	"io"
	"mime"
	"net/textproto"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
)

// A multipart/form-data body is read here and not by mime/multipart, for two
// reasons.
//
// It is read as every upstream would read it, or not at all. Frameworks
// disagree about what delimits a part: one takes a boundary after a bare LF
// for a delimiter where another takes it for content, so a field can be
// shown to the application and hidden from a reader that follows only one of
// them. A sender chooses a boundary that does not occur in what it sends.
// So every occurrence of the boundary must be a delimiter beyond doubt (at
// the start of a line that CRLF began, followed by CRLF or by the closing
// dashes), and a body in which one is not is malformed: undecided, never
// read one way.
//
// It is read as it arrives. A body longer than what is held for inspection
// can still be decided where a condition names a small part of it: the
// scanner keeps the content of the parts that were asked for, lets the rest
// go by, and says at every moment how much of the body holds nothing
// undecided (safe).

const (
	// maxPartHeaderBytes bounds the header block of one part.
	maxPartHeaderBytes = 4 << 10
	// maxEpilogueBytes bounds what may follow the closing delimiter, which
	// may be white space only.
	maxEpilogueBytes = 64
	// maxDelimiterPadding bounds the spaces and tabs between a delimiter
	// and its CRLF.
	maxDelimiterPadding = 16
)

type scanState int

const (
	scanPreamble scanState = iota
	scanHeaders
	scanContent
	scanEpilogue
)

const (
	delimMore = iota // more of the body is needed to tell
	delimBad
	delimPart
	delimClose
)

// scanHalted is the stop reason of a scanner its reader stopped.
const scanHalted = "halted"

// partScanner reads a multipart body given to it in pieces.
type partScanner struct {
	delim []byte // "--" and the boundary
	limit int    // the most bytes kept of one wanted part's content

	// header is called with each part's headers and says whether the
	// part's content is wanted. part is called when a part has ended, with
	// the content of a wanted one. long is called when a wanted part's
	// content is longer than limit; scanning then fails as over budget
	// unless the reader halts it. Any of them may call fail or halt.
	header func(h textproto.MIMEHeader) bool
	part   func(value []byte)
	long   func()

	state    scanState
	buf      []byte // given and not yet read past
	base     int64  // the offset in the body of buf[0]
	safe     int64  // every byte before this offset holds nothing undecided
	parts    int
	want     bool
	value    []byte
	epilogue int
	closed   bool   // the closing delimiter was read
	stop     string // why scanning stopped: scanHalted, or the reason the body is undecided
}

func (s *partScanner) fail(reason string) {
	if s.stop == "" {
		s.stop = reason
	}
}

func (s *partScanner) halt() { s.fail(scanHalted) }

// failed is the reason the body cannot be decided, "" if there is none.
func (s *partScanner) failed() string {
	if s.stop == scanHalted {
		return ""
	}
	return s.stop
}

// write gives the scanner the next bytes of the body. final says that the
// body ends with them.
func (s *partScanner) write(p []byte, final bool) {
	if s.stop != "" {
		return
	}
	s.buf = append(s.buf, p...)
	for s.stop == "" && s.step(final) {
	}
	if final && s.stop == "" && !s.closed {
		s.fail(contract.InspectMalformedMultipart) // the body ended before its closing delimiter
	}
}

// read moves past n bytes of buf. With release, nothing before the new
// position is undecided.
func (s *partScanner) read(n int, release bool) {
	s.buf = s.buf[n:]
	s.base += int64(n)
	if release {
		s.safe = s.base
	}
}

// keep adds content to the wanted part's value.
func (s *partScanner) keep(p []byte) {
	if !s.want || len(p) == 0 {
		return
	}
	if room := s.limit - len(s.value); len(p) > room {
		s.value = append(s.value, p[:max(room, 0)]...)
		if s.long != nil {
			s.long()
		}
		s.fail(contract.InspectOverBudget)
		return
	}
	s.value = append(s.value, p...)
}

// delimiterAt says what the boundary found at buf[i] is, and for a
// delimiter how long it is from there: through the CRLF that ends a part
// delimiter, through the dashes of the closing one.
func (s *partScanner) delimiterAt(i int, final bool) (kind, n int) {
	rest := s.buf[i+len(s.delim):]
	if len(rest) >= 2 && rest[0] == '-' && rest[1] == '-' {
		return delimClose, len(s.delim) + 2
	}
	j := 0
	for j < len(rest) && j <= maxDelimiterPadding && (rest[j] == ' ' || rest[j] == '\t') {
		j++
	}
	switch {
	case j > maxDelimiterPadding:
		return delimBad, 0
	case len(rest) >= j+2:
		if rest[j] == '\r' && rest[j+1] == '\n' {
			return delimPart, len(s.delim) + j + 2
		}
		return delimBad, 0
	case final:
		return delimBad, 0
	case len(rest) == j+1 && rest[j] != '\r' && !(j == 0 && rest[0] == '-'):
		return delimBad, 0
	}
	return delimMore, 0
}

// step reads what it can of buf and reports whether it got anywhere.
func (s *partScanner) step(final bool) bool {
	// What may be the start of a delimiter, with the CRLF before it, is not read past.
	tail := len(s.delim) + 1
	switch s.state {
	case scanPreamble:
		i := bytes.Index(s.buf, s.delim)
		if i < 0 {
			if final {
				s.fail(contract.InspectMalformedMultipart)
				return false
			}
			if n := len(s.buf) - tail; n > 0 {
				s.read(n, true)
			}
			return false
		}
		if s.base+int64(i) != 0 && (i < 2 || s.buf[i-2] != '\r' || s.buf[i-1] != '\n') {
			s.fail(contract.InspectMalformedMultipart)
			return false
		}
		switch kind, n := s.delimiterAt(i, final); kind {
		case delimMore:
			return false
		case delimPart:
			s.read(i+n, true)
			s.state = scanHeaders
		case delimClose: // a form with no parts
			s.read(i, true)
			s.read(n, false)
			s.closed, s.state = true, scanEpilogue
		default:
			s.fail(contract.InspectMalformedMultipart)
			return false
		}
		return true

	case scanHeaders:
		var block []byte
		n := 0
		if len(s.buf) >= 2 && s.buf[0] == '\r' && s.buf[1] == '\n' {
			n = 2
		} else if i := bytes.Index(s.buf, []byte("\r\n\r\n")); i >= 0 {
			block, n = s.buf[:i+2], i+4
		} else {
			if final || len(s.buf) > maxPartHeaderBytes {
				s.fail(contract.InspectMalformedMultipart)
			}
			return false
		}
		if len(block) > maxPartHeaderBytes || !strictLines(block) || bytes.Contains(block, s.delim) {
			s.fail(contract.InspectMalformedMultipart)
			return false
		}
		h, err := textproto.NewReader(bufio.NewReader(io.MultiReader(bytes.NewReader(block), strings.NewReader("\r\n")))).ReadMIMEHeader()
		if err != nil {
			s.fail(contract.InspectMalformedMultipart)
			return false
		}
		if s.parts++; s.parts > maxMultipartParts {
			s.fail(contract.InspectOverBudget)
			return false
		}
		s.want, s.value = s.header(h), s.value[:0]
		if s.stop != "" {
			return false // the part's headers are not read past: nothing of the part is released
		}
		s.read(n, true)
		s.state = scanContent
		return true

	case scanContent:
		i := bytes.Index(s.buf, s.delim)
		if i < 0 {
			if final {
				s.fail(contract.InspectMalformedMultipart)
				return false
			}
			if n := len(s.buf) - tail; n > 0 {
				s.keep(s.buf[:n])
				if s.stop == "" {
					s.read(n, !s.want)
				}
			}
			return false
		}
		// The boundary inside a part is the end of the part or it is not to be trusted:
		// after a bare LF, in the middle of a line, or first in the content.
		if i < 2 || s.buf[i-2] != '\r' || s.buf[i-1] != '\n' {
			s.fail(contract.InspectMalformedMultipart)
			return false
		}
		kind, n := s.delimiterAt(i, final)
		switch kind {
		case delimMore:
			return false
		case delimBad:
			s.fail(contract.InspectMalformedMultipart)
			return false
		}
		s.keep(s.buf[:i-2])
		if s.stop != "" {
			return false
		}
		s.read(i-2, !s.want)
		s.part(s.value)
		if s.stop != "" {
			return false // the part is not released
		}
		if kind == delimPart {
			s.read(2+n, true)
			s.state = scanHeaders
		} else {
			// The closing delimiter is what completes the request: it is held to the end.
			s.safe = s.base
			s.read(2+n, false)
			s.closed, s.state = true, scanEpilogue
		}
		return true

	default: // scanEpilogue
		for _, c := range s.buf {
			if c != '\r' && c != '\n' && c != ' ' && c != '\t' {
				s.fail(contract.InspectMalformedMultipart)
				return false
			}
		}
		if s.epilogue += len(s.buf); s.epilogue > maxEpilogueBytes {
			s.fail(contract.InspectMalformedMultipart)
			return false
		}
		s.read(len(s.buf), false)
		return false
	}
}

// strictLines reports whether every line of a header block ends in CRLF and
// nothing else in it is a CR, an LF or a NUL.
func strictLines(block []byte) bool {
	for i, c := range block {
		switch c {
		case 0:
			return false
		case '\n':
			if i == 0 || block[i-1] != '\r' {
				return false
			}
		case '\r':
			if i+1 >= len(block) || block[i+1] != '\n' {
				return false
			}
		}
	}
	return true
}

// multipartBoundary is the boundary of a multipart body, from its content
// type. ok is false when the body is not multipart, and then reason says
// whether that leaves the group undecided.
func multipartBoundary(b *Body, w []byte) (boundary string, ok bool, reason string) {
	rawCT, multiCT := b.effectiveContentType()
	if multiCT {
		return "", false, contract.InspectMalformedMultipart
	}
	mt, params, err := mediaTypeOf(rawCT)
	if strings.TrimSpace(rawCT) != "" && err != nil {
		return "", false, contract.InspectMalformedMultipart
	}
	if !strings.HasPrefix(mt, "multipart/") {
		if mt == "" && bytes.HasPrefix(bytes.TrimSpace(w), []byte("--")) {
			return "", false, contract.InspectMalformedMultipart
		}
		return "", false, ""
	}
	if params == nil || strings.TrimSpace(params["boundary"]) == "" {
		return "", false, contract.InspectMalformedMultipart
	}
	for k, v := range params {
		switch strings.ToLower(k) {
		case "boundary":
		case "charset":
			if !isUTF8Charset(v) {
				return "", false, contract.InspectMalformedMultipart
			}
		default:
			return "", false, contract.InspectMalformedMultipart
		}
	}
	return params["boundary"], true, ""
}

// Stream decides a clause's multipart conditions over a body as it arrives.
//
// A condition is decided by the part that settles it: an allowlist by the
// first value that does not conform, a positive condition by the first value
// that matches. When the conditions all hold the stream has matched, at the
// end of the part that completed them and before a byte of that part is
// safe. Only a condition that a part be absent waits for the end of the
// body, and the closing delimiter is never safe before then.
type Stream struct {
	conds []multipartCond
	sc    partScanner
	count []int    // parts seen that each condition names
	hit   []bool   // the condition matched on one of them
	indet []string // why the condition could not be decided on one of them
	cur   []int    // the conditions on the content of the part being read
	// charset: the part being read is the form's _charset_ field.
	charset bool
	total   int64
	ended   bool
	matched bool
}

func (m *Matcher) newStream(boundary string, limit int) *Stream {
	st := &Stream{conds: m.multipart, count: make([]int, len(m.multipart)), hit: make([]bool, len(m.multipart)), indet: make([]string, len(m.multipart))}
	st.sc = partScanner{delim: []byte("--" + boundary), limit: limit, header: st.header, part: st.part, long: st.long}
	return st
}

// header takes a part's headers: they are checked, the conditions on the
// part's file name and content type are decided, and its content is wanted
// if a condition is on it.
func (st *Stream) header(h textproto.MIMEHeader) bool {
	name, filename, ok := parseFormDataDisposition(h)
	if !ok {
		st.sc.fail(contract.InspectMalformedMultipart)
		return false
	}
	cts := h[textproto.CanonicalMIMEHeaderKey("Content-Type")]
	if len(cts) > 1 {
		st.sc.fail(contract.InspectMalformedMultipart)
		return false
	}
	partCT := ""
	if len(cts) == 1 && strings.TrimSpace(cts[0]) != "" {
		partCT = cts[0]
		if _, params, err := mediaTypeOf(partCT); err != nil || (params != nil && !isUTF8Charset(params["charset"])) {
			st.sc.fail(contract.InspectMalformedMultipart)
			return false
		}
	}
	if ctes := h[textproto.CanonicalMIMEHeaderKey("Content-Transfer-Encoding")]; len(ctes) > 1 || (len(ctes) == 1 && !isIdentityTransferEncoding(ctes[0])) {
		st.sc.fail(contract.InspectMalformedMultipart)
		return false
	}
	st.cur, st.charset = st.cur[:0], name == "_charset_"
	for i := range st.conds {
		c := &st.conds[i]
		if c.name != name {
			continue
		}
		st.count[i]++
		switch c.field {
		case "filename":
			st.judge(i, []byte(filename))
		case "content_type":
			st.judge(i, []byte(partCT))
		default:
			st.cur = append(st.cur, i)
		}
	}
	st.settle()
	return len(st.cur) > 0 || st.charset
}

func (st *Stream) part(value []byte) {
	if st.charset && !isUTF8Charset(string(value)) {
		st.sc.fail(contract.InspectMalformedMultipart)
		return
	}
	for _, i := range st.cur {
		st.judge(i, value)
	}
	st.settle()
}

// long: the content of the part being read is longer than is kept. That
// decides a condition on its length, and no other.
func (st *Stream) long() {
	for _, i := range st.cur {
		if c := &st.conds[i]; c.op == "longer_than" && c.bound <= st.sc.limit {
			st.hit[i] = true
		}
	}
	st.settle()
}

// judge decides condition i on one value of its part.
func (st *Stream) judge(i int, value []byte) {
	switch out, reason := st.conds[i].evalPartBytes([][]byte{value}, true, ""); out {
	case condMatch:
		st.hit[i] = true
	case condIndeterminate:
		st.indet[i] = reason
	}
}

// settle stops the scan when the conditions all hold: nothing that arrives
// later can undo that.
func (st *Stream) settle() {
	for i := range st.conds {
		if st.conds[i].op == "absent" || !st.hit[i] {
			return
		}
	}
	st.matched = true
	st.sc.halt()
}

// outcome is condition i's, over the parts read so far.
func (st *Stream) outcome(i int, complete bool, truncReason string) (condOutcome, string) {
	switch c := &st.conds[i]; {
	case c.op == "absent" && st.count[i] > 0:
		return condNoMatch, ""
	case c.op == "absent" && complete, c.op != "absent" && st.hit[i]:
		return condMatch, ""
	case c.op != "absent" && st.indet[i] != "":
		return condIndeterminate, st.indet[i]
	case !complete:
		return condIndeterminate, truncReason
	}
	return condNoMatch, ""
}

// verdict is the group's over what has been read: whether it matched, and
// if it did not, why it is undecided ("" when it is decided that it does
// not match). complete says that the whole body has been read.
func (st *Stream) verdict(complete bool, truncReason string) (bool, string) {
	if st.matched {
		return true, ""
	}
	if reason := st.sc.failed(); reason != "" {
		return false, reason
	}
	firstIndet := ""
	for i := range st.conds {
		switch out, reason := st.outcome(i, complete, truncReason); out {
		case condNoMatch:
			return false, ""
		case condIndeterminate:
			if firstIndet == "" {
				firstIndet = reason
			}
		}
	}
	if firstIndet != "" {
		return false, firstIndet
	}
	return true, ""
}

// Stream returns the clause's decision over a body longer than its
// inspected prefix, to be continued with the rest of the body as it
// arrives; nil if the clause cannot be decided that way. It can when the
// body is multipart, the clause has conditions on its parts, and nothing in
// the clause searches the body's bytes: a literal or a pattern may match
// anywhere in what has not been read.
//
// The stream has read b's prefix when it is returned, and may already be
// decided.
func (m *Matcher) Stream(b *Body) *Stream {
	if len(m.multipart) == 0 || len(m.literals) > 0 || m.re != nil || b.Complete || b.Stop != contract.InspectStopLimit || !b.Identity() {
		return nil
	}
	boundary, ok, _ := multipartBoundary(b, b.Prefix)
	if !ok {
		return nil
	}
	st := m.newStream(boundary, int(m.max))
	st.Write(b.Prefix)
	return st
}

// Write gives the stream the next bytes of the body.
func (st *Stream) Write(p []byte) {
	st.total += int64(len(p))
	st.sc.write(p, false)
}

// End tells the stream that the body has ended.
func (st *Stream) End() {
	st.ended = true
	st.sc.write(nil, true)
}

// Result is the clause's outcome, and whether it is decided. It is decided
// when the conditions all hold, when the body cannot be decided, and at the
// end of the body.
func (st *Stream) Result() (Result, bool) {
	matched, reason := st.verdict(st.ended, contract.InspectOverBudget)
	switch {
	case matched:
		return Result{Outcome: contract.InspectMatch}, true
	case st.sc.failed() != "":
		return indeterminate(reason), true
	case !st.ended:
		return Result{}, false
	case reason != "":
		return indeterminate(reason), true
	}
	return Result{Outcome: contract.InspectNoMatch}, true
}

// Safe is how many bytes of the body, from its start, hold nothing the
// stream has yet to decide. A stream that has decided the clause does not
// match holds nothing back.
func (st *Stream) Safe() int64 {
	if res, decided := st.Result(); decided && res.Outcome == contract.InspectNoMatch {
		return st.total
	}
	return st.sc.safe
}

func parseFormDataDisposition(hdr textproto.MIMEHeader) (name string, filename string, ok bool) {
	cds := hdr[textproto.CanonicalMIMEHeaderKey("Content-Disposition")]
	if len(cds) != 1 {
		return "", "", false
	}
	rawCD := strings.TrimSpace(cds[0])
	if rawCD == "" || strings.Contains(strings.ToLower(rawCD), "name*=") || strings.Contains(strings.ToLower(rawCD), "filename*=") {
		return "", "", false
	}
	disp, params, err := mime.ParseMediaType(rawCD)
	if err != nil || strings.ToLower(disp) != "form-data" || params == nil {
		return "", "", false
	}
	name = params["name"]
	if name == "" {
		return "", "", false
	}
	return name, params["filename"], true
}
