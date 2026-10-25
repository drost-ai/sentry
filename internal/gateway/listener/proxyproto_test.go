package listener

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
)

func header(cmd, famProto byte, body []byte) []byte {
	out := append([]byte{}, proxyV2Signature...)
	out = append(out, cmd, famProto)
	out = binary.BigEndian.AppendUint16(out, uint16(len(body)))
	return append(out, body...)
}

func inet4(src, dst string, sp, dp uint16) []byte {
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	b := append(append([]byte{}, s[:]...), d[:]...)
	b = binary.BigEndian.AppendUint16(b, sp)
	return binary.BigEndian.AppendUint16(b, dp)
}

func inet6(src, dst string, sp, dp uint16) []byte {
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	b := append(append([]byte{}, s[:]...), d[:]...)
	b = binary.BigEndian.AppendUint16(b, sp)
	return binary.BigEndian.AppendUint16(b, dp)
}

func TestReadProxyV2Valid(t *testing.T) {
	for name, tc := range map[string]struct {
		data    []byte
		outcome string
		source  string
		notes   string
	}{
		"tcp4": {header(0x21, 0x11, inet4("192.0.2.10", "192.0.2.20", 40000, 443)), "accepted", "192.0.2.10:40000", ""},
		"tcp6": {header(0x21, 0x21, inet6("2001:db8::7", "2001:db8::1", 40001, 443)), "accepted", "[2001:db8::7]:40001", ""},
		"tcp6 mapped v4": {header(0x21, 0x21, inet6("::ffff:198.51.100.4", "::ffff:198.51.100.1", 40002, 443)), "accepted", "198.51.100.4:40002",
			"ipv4_mapped_source_normalized"},
		"tcp4 with tlvs":               {header(0x21, 0x11, append(inet4("192.0.2.10", "192.0.2.20", 1, 2), 0x01, 0x00, 0x02, 'h', '2', 0x04, 0x00, 0x00)), "accepted", "192.0.2.10:1", ""},
		"local":                        {header(0x20, 0x00, nil), "local_command", "", ""},
		"local with addresses ignored": {header(0x20, 0x11, inet4("192.0.2.10", "192.0.2.20", 1, 2)), "local_command", "", ""},
		"unspec":                       {header(0x21, 0x00, nil), "unsupported_family", "", ""},
		"unix":                         {header(0x21, 0x31, make([]byte, 216)), "unsupported_family", "", ""},
		"udp4":                         {header(0x21, 0x12, inet4("192.0.2.10", "192.0.2.20", 1, 2)), "unsupported_family", "", ""},
	} {
		payload := []byte("GET / HTTP/1.1\r\n\r\n")
		r := bytes.NewReader(append(append([]byte{}, tc.data...), payload...))
		res, err := ReadProxyV2(r, 512)
		if err != nil {
			t.Errorf("%s: %v (%+v)", name, err, res.Header)
			continue
		}
		if res.Header.Outcome != tc.outcome || (tc.source != "" && res.Source.String() != tc.source) || (tc.source == "" && res.Source.IsValid()) {
			t.Errorf("%s: outcome %s source %s (%+v)", name, res.Header.Outcome, res.Source, res.Header)
		}
		if tc.notes != "" && !strings.Contains(strings.Join(res.Header.Notes, ","), tc.notes) {
			t.Errorf("%s: notes %v", name, res.Header.Notes)
		}
		rest, _ := io.ReadAll(r)
		if !bytes.Equal(rest, payload) || res.Header.HeaderBytes != len(tc.data) {
			t.Errorf("%s: consumed %d bytes, left %q", name, res.Header.HeaderBytes, rest)
		}
	}
}

func TestReadProxyV2Rejects(t *testing.T) {
	big := header(0x21, 0x11, append(inet4("192.0.2.10", "192.0.2.20", 1, 2), make([]byte, 600)...))
	for name, tc := range map[string]struct {
		data []byte
		err  error
	}{
		"empty":                        {nil, ErrProxyInvalid},
		"short signature":              {proxyV2Signature[:7], ErrProxyInvalid},
		"v1 text":                      {[]byte("PROXY TCP4 192.0.2.10 192.0.2.20 1 2\r\nGET / HTTP/1.1\r\n\r\n"), ErrProxyInvalid},
		"plain http":                   {[]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), ErrProxyInvalid},
		"version 1 binary":             {header(0x11, 0x11, inet4("192.0.2.10", "192.0.2.20", 1, 2)), ErrProxyInvalid},
		"unknown command":              {header(0x2f, 0x11, inet4("192.0.2.10", "192.0.2.20", 1, 2)), ErrProxyInvalid},
		"unknown family":               {header(0x21, 0x41, nil), ErrProxyInvalid},
		"unknown transport":            {header(0x21, 0x13, inet4("192.0.2.10", "192.0.2.20", 1, 2)), ErrProxyInvalid},
		"truncated body":               {header(0x21, 0x11, inet4("192.0.2.10", "192.0.2.20", 1, 2))[:20], ErrProxyInvalid},
		"short addresses":              {header(0x21, 0x21, inet4("192.0.2.10", "192.0.2.20", 1, 2)), ErrProxyInvalid},
		"truncated tlv":                {header(0x21, 0x11, append(inet4("192.0.2.10", "192.0.2.20", 1, 2), 0x01, 0x00, 0x09, 'h')), ErrProxyInvalid},
		"unspecified source":           {header(0x21, 0x11, inet4("0.0.0.0", "192.0.2.20", 1, 2)), ErrProxyInvalid},
		"multicast source":             {header(0x21, 0x11, inet4("224.0.0.1", "192.0.2.20", 1, 2)), ErrProxyInvalid},
		"broadcast source":             {header(0x21, 0x11, inet4("255.255.255.255", "192.0.2.20", 1, 2)), ErrProxyInvalid},
		"oversized":                    {big, ErrProxyOversized},
		"unspec transport with family": {header(0x21, 0x10, inet4("192.0.2.10", "192.0.2.20", 1, 2)), ErrProxyInvalid},
	} {
		r := bytes.NewReader(tc.data)
		res, err := ReadProxyV2(r, 512)
		if !errors.Is(err, tc.err) {
			t.Errorf("%s: err %v want %v", name, err, tc.err)
		}
		if res.Source.IsValid() {
			t.Errorf("%s: produced a source %s", name, res.Source)
		}
		if name == "oversized" && r.Len() != len(big)-16 {
			t.Errorf("oversized: read %d bytes beyond the fixed header", len(big)-16-r.Len())
		}
	}
}

func TestEncodeProxyV2RoundTrip(t *testing.T) {
	for _, pair := range [][2]string{{"192.0.2.10:1000", "192.0.2.20:443"}, {"[2001:db8::5]:1000", "[2001:db8::1]:443"}} {
		src, dst := netip.MustParseAddrPort(pair[0]), netip.MustParseAddrPort(pair[1])
		res, err := ReadProxyV2(bytes.NewReader(EncodeProxyV2(src, dst)), 512)
		if err != nil || res.Source != src || res.Header.DestIP != dst.Addr().String() {
			t.Fatalf("%v: %v %+v", pair, err, res)
		}
	}
}

func FuzzReadProxyV2(f *testing.F) {
	f.Add(header(0x21, 0x11, inet4("192.0.2.10", "192.0.2.20", 1, 2)))
	f.Add(header(0x21, 0x21, inet6("::ffff:198.51.100.4", "2001:db8::1", 1, 2)))
	f.Add(header(0x20, 0x00, nil))
	f.Add(header(0x21, 0x11, append(inet4("192.0.2.10", "192.0.2.20", 1, 2), 0x01, 0x00, 0x02, 'h', '2')))
	f.Add([]byte("PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		res, err := ReadProxyV2(r, 512)
		consumed := len(data) - r.Len()
		if consumed > 512 {
			t.Fatalf("consumed %d bytes past the bound", consumed)
		}
		if err == nil && consumed != res.Header.HeaderBytes {
			t.Fatalf("consumed %d, header says %d", consumed, res.Header.HeaderBytes)
		}
		if res.Source.IsValid() != (err == nil && res.Header.Outcome == "accepted") {
			t.Fatalf("source %s with outcome %q err %v", res.Source, res.Header.Outcome, err)
		}
		if res.Source.IsValid() && !usableClient(res.Source.Addr()) {
			t.Fatalf("unusable source %s accepted", res.Source)
		}
	})
}
