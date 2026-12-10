package capture

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

// Character-class flags recorded per observed parameter/field occurrence.
// No raw values or substrings are ever retained.
const (
	ShapeFlagEmpty uint16 = 1 << iota
	ShapeFlagAlphaNumOnly
	ShapeFlagIdentifier
	ShapeFlagPathLike
	ShapeFlagUUIDLike
	ShapeFlagNumeric
	ShapeFlagHasSpace
	ShapeFlagHasQuotesMeta
	ShapeFlagNonUTF8
)

const (
	maxShapePeekBytes   = 8192
	maxShapeClassifyLen = 4096
	maxBodyFieldSamples = 24
)

// FieldSample records the sanitized byte-length and character-class bitmask of
// one parameter or field value observed in a request.
type FieldSample struct {
	Location string `json:"location"`
	Name     string `json:"name"`
	Len      int    `json:"len"`
	Flags    uint16 `json:"flags"`
}

var excludedShapeHeaders = map[string]bool{
	"accept":              true,
	"accept-encoding":     true,
	"accept-language":     true,
	"authorization":       true,
	"cache-control":       true,
	"connection":          true,
	"content-length":      true,
	"content-type":        true,
	"cookie":              true,
	"host":                true,
	"origin":              true,
	"pragma":              true,
	"proxy-authorization": true,
	"referer":             true,
	"set-cookie":          true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"user-agent":          true,
	"x-api-key":           true,
	"x-auth-token":        true,
	"x-forwarded-for":     true,
	"x-forwarded-host":    true,
	"x-forwarded-proto":   true,
	"x-real-ip":           true,
}

// ClassifyFieldBytes computes sanitized shape flags for one value in linear time.
func ClassifyFieldBytes(location, name string, raw []byte) FieldSample {
	fs := FieldSample{
		Location: location,
		Name:     truncate(name, 128),
		Len:      len(raw),
	}
	if len(raw) == 0 {
		fs.Flags = ShapeFlagEmpty
		return fs
	}
	sample := raw
	if len(sample) > maxShapeClassifyLen {
		sample = sample[:maxShapeClassifyLen]
	}
	if !utf8.Valid(sample) {
		fs.Flags |= ShapeFlagNonUTF8
		return fs
	}
	allAlphaNum := true
	allIdent := true
	allPath := true
	for i := 0; i < len(sample); i++ {
		c := sample[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit {
			allAlphaNum = false
			if c != '_' && c != '-' && c != '.' {
				allIdent = false
				if c != '/' && c != ':' && c != '@' {
					allPath = false
				}
			}
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			fs.Flags |= ShapeFlagHasSpace
		}
		switch c {
		case '\'', '"', '`', ';', '<', '>', '(', ')', '{', '}', '$', '\\':
			fs.Flags |= ShapeFlagHasQuotesMeta
		}
	}
	if allAlphaNum {
		fs.Flags |= ShapeFlagAlphaNumOnly
	}
	if allIdent {
		fs.Flags |= ShapeFlagIdentifier
	}
	if allPath {
		fs.Flags |= ShapeFlagPathLike
	}
	if len(raw) == 36 && isUUIDBytes(raw) {
		fs.Flags |= ShapeFlagUUIDLike
	}
	if isNumericBytes(sample) {
		fs.Flags |= ShapeFlagNumeric
	}
	return fs
}

func isUUIDBytes(b []byte) bool {
	for i, c := range b {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
			if !isHex {
				return false
			}
		}
	}
	return true
}

func isNumericBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	i := 0
	if b[0] == '-' {
		if len(b) == 1 {
			return false
		}
		i = 1
	}
	sawDigit := false
	sawDot := false
	for ; i < len(b); i++ {
		c := b[i]
		if c >= '0' && c <= '9' {
			sawDigit = true
			continue
		}
		if c == '.' && !sawDot {
			sawDot = true
			continue
		}
		return false
	}
	return sawDigit
}

func isStructuredShapeContentType(rawCT string) bool {
	ct := strings.ToLower(strings.TrimSpace(rawCT))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	return ct == "application/json" ||
		strings.HasSuffix(ct, "+json") ||
		strings.HasPrefix(ct, "multipart/") ||
		ct == "application/x-www-form-urlencoded"
}

type replayBody struct {
	io.Reader
	closer io.Closer
}

func (r *replayBody) Close() error {
	if r.closer != nil {
		return r.closer.Close()
	}
	return nil
}

// peekBodyForShape reads up to maxShapePeekBytes from r.Body without consuming
// bytes seen by downstream handlers (re-wrapping r.Body with MultiReader).
func peekBodyForShape(r *http.Request) []byte {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	if r.Header.Get("Expect") != "" || r.Header.Get("Content-Encoding") != "" {
		return nil
	}
	if !isStructuredShapeContentType(r.Header.Get("Content-Type")) {
		return nil
	}
	orig := r.Body
	buf := make([]byte, maxShapePeekBytes)
	n := 0
	for n < len(buf) {
		k, err := orig.Read(buf[n:])
		n += k
		if err != nil {
			if err == io.EOF {
				r.Body = &replayBody{Reader: bytes.NewReader(buf[:n]), closer: orig}
			} else {
				// Preserve whatever bytes were read; downstream Read will hit the transport error on orig.
				r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(buf[:n]), orig), closer: orig}
			}
			return buf[:n]
		}
	}
	r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(buf[:n]), orig), closer: orig}
	return buf[:n]
}

func collectHeaderFieldSamples(h http.Header) []FieldSample {
	var out []FieldSample
	for rawName, vals := range h {
		lower := strings.ToLower(strings.TrimSpace(rawName))
		if lower == "" || excludedShapeHeaders[lower] || strings.HasPrefix(lower, "sentry-") || strings.HasPrefix(lower, "sec-") {
			continue
		}
		for _, v := range vals {
			if len(out) >= 16 {
				return out
			}
			out = append(out, ClassifyFieldBytes("header", lower, []byte(v)))
		}
	}
	return out
}

func collectBodyFieldSamples(rawCT string, prefix []byte) []FieldSample {
	if len(prefix) == 0 {
		return nil
	}
	if len(prefix) > maxShapePeekBytes*2 {
		prefix = prefix[:maxShapePeekBytes*2]
	}
	mt, params, err := mime.ParseMediaType(strings.TrimSpace(rawCT))
	mt = strings.ToLower(mt)
	switch {
	case strings.HasPrefix(mt, "multipart/"):
		if err != nil || params == nil || params["boundary"] == "" {
			return nil
		}
		mr := multipart.NewReader(bytes.NewReader(prefix), params["boundary"])
		var out []FieldSample
		for len(out) < maxBodyFieldSamples {
			part, nextErr := mr.NextPart()
			if nextErr != nil {
				break
			}
			name := part.FormName()
			val, readErr := io.ReadAll(io.LimitReader(part, int64(len(prefix))+1))
			_ = part.Close()
			if readErr != nil {
				break
			}
			if name != "" {
				out = append(out, ClassifyFieldBytes("multipart", name, val))
			}
		}
		return out
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		var raw map[string]any
		dec := json.NewDecoder(bytes.NewReader(prefix))
		dec.UseNumber()
		if err := dec.Decode(&raw); err != nil {
			return nil
		}
		var out []FieldSample
		collectJSONObjectSamples("", raw, 0, &out)
		return out
	case mt == "application/x-www-form-urlencoded":
		vals, err := url.ParseQuery(string(prefix))
		if err != nil {
			return nil
		}
		var out []FieldSample
		for k, list := range vals {
			if k == "" {
				continue
			}
			for _, v := range list {
				if len(out) >= maxBodyFieldSamples {
					return out
				}
				out = append(out, ClassifyFieldBytes("form", k, []byte(v)))
			}
		}
		return out
	}
	return nil
}

func collectJSONObjectSamples(prefix string, obj map[string]any, depth int, out *[]FieldSample) {
	if depth > 2 || len(*out) >= maxBodyFieldSamples {
		return
	}
	for k, v := range obj {
		if len(*out) >= maxBodyFieldSamples {
			return
		}
		if k == "" || strings.Contains(k, ".") {
			continue
		}
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		switch tv := v.(type) {
		case string:
			*out = append(*out, ClassifyFieldBytes("json", path, []byte(tv)))
		case json.Number:
			*out = append(*out, ClassifyFieldBytes("json", path, []byte(tv.String())))
		case bool:
			if tv {
				*out = append(*out, ClassifyFieldBytes("json", path, []byte("true")))
			} else {
				*out = append(*out, ClassifyFieldBytes("json", path, []byte("false")))
			}
		case map[string]any:
			collectJSONObjectSamples(path, tv, depth+1, out)
		}
	}
}
