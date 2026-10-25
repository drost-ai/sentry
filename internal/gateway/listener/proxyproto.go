package listener

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/drost-ai/sentry/internal/contract"
)

// PROXY protocol version 2 (haproxy.org proxy-protocol.txt section 2.2).
// Only the binary v2 header is accepted; the v1 text form is refused.

// proxyV2Signature is the fixed 12-byte prefix of every v2 header.
var proxyV2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

const proxyV2Fixed = 16 // signature + ver/cmd + fam/proto + length

// Parse errors. Each maps to a PROXY outcome.
var (
	ErrProxyInvalid   = errors.New("proxy v2 header is malformed")
	ErrProxyOversized = errors.New("proxy v2 header exceeds the configured bound")
)

// ProxyResult is a parsed PROXY v2 header.
type ProxyResult struct {
	Header contract.ProxyHeader
	// Source is the asserted client address when the header is a PROXY
	// command for a TCP stream; otherwise invalid.
	Source netip.AddrPort
}

// ReadProxyV2 reads exactly one v2 header from r: the 16 fixed bytes, then
// the declared remainder, never more, so no application byte is consumed.
// A declared length above maxBytes-16 is refused before it is read. The
// caller bounds the time with a read deadline.
func ReadProxyV2(r io.Reader, maxBytes int) (ProxyResult, error) {
	var res ProxyResult
	res.Header = contract.ProxyHeader{Version: 2}
	var fixed [proxyV2Fixed]byte
	n, err := io.ReadFull(r, fixed[:])
	res.Header.HeaderBytes = n
	if err != nil {
		return res, readErr(err)
	}
	if !bytes.Equal(fixed[:12], proxyV2Signature) {
		res.Header.Notes = []string{"not_a_proxy_v2_signature"}
		return res, ErrProxyInvalid
	}
	if fixed[12]>>4 != 2 {
		res.Header.Notes = []string{"unsupported_version"}
		return res, ErrProxyInvalid
	}
	length := int(binary.BigEndian.Uint16(fixed[14:16]))
	if proxyV2Fixed+length > maxBytes {
		res.Header.HeaderBytes = proxyV2Fixed
		res.Header.Notes = []string{fmt.Sprintf("declared_length_%d", length)}
		return res, ErrProxyOversized
	}
	body := make([]byte, length)
	m, err := io.ReadFull(r, body)
	res.Header.HeaderBytes = proxyV2Fixed + m
	if err != nil {
		return res, readErr(err)
	}
	return parseProxyV2(fixed, body)
}

// readErr reports a failed header read as invalid, keeping the cause (for
// example a deadline timeout) inspectable.
func readErr(err error) error {
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: truncated", ErrProxyInvalid)
	}
	return fmt.Errorf("%w (%w)", ErrProxyInvalid, err)
}

// parseProxyV2 interprets a complete header.
func parseProxyV2(fixed [proxyV2Fixed]byte, body []byte) (ProxyResult, error) {
	res := ProxyResult{Header: contract.ProxyHeader{Version: 2, HeaderBytes: proxyV2Fixed + len(body)}}
	h := &res.Header
	switch fixed[12] & 0x0F {
	case 0x0:
		h.Command = "local"
	case 0x1:
		h.Command = "proxy"
	default:
		h.Notes = []string{"unknown_command"}
		return res, ErrProxyInvalid
	}
	family, transport := fixed[13]>>4, fixed[13]&0x0F
	var addrLen int
	switch family {
	case 0x0:
		h.Family = "unspec"
	case 0x1:
		h.Family, addrLen = "tcp4", 12
	case 0x2:
		h.Family, addrLen = "tcp6", 36
	case 0x3:
		h.Family, addrLen = "unix", 216
	default:
		h.Notes = []string{"unknown_family"}
		return res, ErrProxyInvalid
	}
	switch transport {
	case 0x0:
		if family != 0x0 {
			h.Notes = []string{"unspecified_transport"}
			return res, ErrProxyInvalid
		}
	case 0x1:
	case 0x2:
		if family == 0x1 {
			h.Family = "udp4"
		} else if family == 0x2 {
			h.Family = "udp6"
		}
	default:
		h.Notes = []string{"unknown_transport"}
		return res, ErrProxyInvalid
	}
	if len(body) < addrLen {
		h.Notes = []string{"address_block_truncated"}
		return res, ErrProxyInvalid
	}
	addrs, tlvs := body[:addrLen], body[addrLen:]
	if err := parseTLVs(h, tlvs); err != nil {
		return res, err
	}
	if h.Command == "local" {
		h.Outcome = contract.ProxyLocal
		return res, nil
	}
	switch h.Family {
	case "tcp4":
		src := netip.AddrFrom4([4]byte(addrs[0:4]))
		dst := netip.AddrFrom4([4]byte(addrs[4:8]))
		res.Source = netip.AddrPortFrom(src, binary.BigEndian.Uint16(addrs[8:10]))
		h.DestIP, h.DestPort = dst.String(), int(binary.BigEndian.Uint16(addrs[10:12]))
	case "tcp6":
		src := netip.AddrFrom16([16]byte(addrs[0:16])).Unmap()
		dst := netip.AddrFrom16([16]byte(addrs[16:32])).Unmap()
		res.Source = netip.AddrPortFrom(src, binary.BigEndian.Uint16(addrs[32:34]))
		h.DestIP, h.DestPort = dst.String(), int(binary.BigEndian.Uint16(addrs[34:36]))
		if src.Is4() {
			h.Notes = append(h.Notes, "ipv4_mapped_source_normalized")
		}
	default:
		h.Outcome = contract.ProxyUnsupportedFamily
		return res, nil
	}
	if !usableClient(res.Source.Addr()) {
		h.Notes = append(h.Notes, "unusable_source_address")
		res.Source = netip.AddrPort{}
		return res, ErrProxyInvalid
	}
	h.SourceIP, h.SourcePort = res.Source.Addr().String(), int(res.Source.Port())
	h.Outcome = contract.ProxyAccepted
	return res, nil
}

// parseTLVs validates the TLV structure and records the types present. The
// values are not interpreted (and not recorded): they are the sender's
// claims.
func parseTLVs(h *contract.ProxyHeader, b []byte) error {
	for len(b) > 0 {
		if len(b) < 3 {
			h.Notes = append(h.Notes, "tlv_truncated")
			return ErrProxyInvalid
		}
		typ, l := b[0], int(binary.BigEndian.Uint16(b[1:3]))
		if len(b) < 3+l {
			h.Notes = append(h.Notes, "tlv_truncated")
			return ErrProxyInvalid
		}
		if len(h.TLVTypes) < 64 {
			h.TLVTypes = append(h.TLVTypes, int(typ))
		}
		b = b[3+l:]
	}
	return nil
}

// usableClient rejects addresses that cannot be a client: unspecified,
// multicast and the IPv4 broadcast address.
func usableClient(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" {
		return false
	}
	return a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// EncodeProxyV2 builds a PROXY v2 header for a TCP stream from src to dst
// (used by the local sender fixture and tests). IPv4 pairs use the INET
// family, anything else INET6.
func EncodeProxyV2(src, dst netip.AddrPort, tlvs ...[]byte) []byte {
	var buf bytes.Buffer
	buf.Write(proxyV2Signature)
	buf.WriteByte(0x21) // version 2, PROXY
	var addrs []byte
	if src.Addr().Is4() && dst.Addr().Is4() {
		buf.WriteByte(0x11) // INET, STREAM
		s, d := src.Addr().As4(), dst.Addr().As4()
		addrs = append(append(addrs, s[:]...), d[:]...)
	} else {
		buf.WriteByte(0x21) // INET6, STREAM
		s, d := src.Addr().As16(), dst.Addr().As16()
		addrs = append(append(addrs, s[:]...), d[:]...)
	}
	addrs = binary.BigEndian.AppendUint16(addrs, src.Port())
	addrs = binary.BigEndian.AppendUint16(addrs, dst.Port())
	for _, t := range tlvs {
		addrs = append(addrs, t...)
	}
	buf.Write(binary.BigEndian.AppendUint16(nil, uint16(len(addrs))))
	buf.Write(addrs)
	return buf.Bytes()
}
