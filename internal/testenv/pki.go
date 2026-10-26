package testenv

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// PKI is a throwaway test certificate authority with a server certificate
// for 127.0.0.1/localhost and a client certificate, written as PEM files
// into a test directory. It exists only for tests.
type PKI struct {
	Pool                  *x509.CertPool
	CAFile                string
	ServerCert, ServerKey string
	ClientCert, ClientKey string
	Client                tls.Certificate
	caKey                 *ecdsa.PrivateKey
	ca                    *x509.Certificate
	dir                   string
}

// NewPKI writes a test CA and certificates into dir.
func NewPKI(t testing.TB, dir string) *PKI {
	t.Helper()
	os.MkdirAll(dir, 0o700)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sentry test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &PKI{Pool: x509.NewCertPool(), caKey: caKey, ca: ca, dir: dir, CAFile: filepath.Join(dir, "ca.pem")}
	p.Pool.AddCert(ca)
	writePEM(t, p.CAFile, "CERTIFICATE", der)
	p.ServerCert, p.ServerKey = p.Issue(t, "server", true, time.Now().Add(48*time.Hour))
	p.ClientCert, p.ClientKey = p.Issue(t, "client", false, time.Now().Add(48*time.Hour))
	p.Client, err = tls.LoadX509KeyPair(p.ClientCert, p.ClientKey)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Issue writes a new leaf certificate signed by the CA and returns the
// certificate and key file paths.
func (p *PKI) Issue(t testing.TB, name string, server bool, notAfter time.Time) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "sentry test " + name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.DNSNames = []string{"localhost"}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile := filepath.Join(p.dir, name+".crt.pem"), filepath.Join(p.dir, name+".key.pem")
	writePEM(t, certFile, "CERTIFICATE", der)
	writePEM(t, keyFile, "EC PRIVATE KEY", keyDER)
	return certFile, keyFile
}

// ClientConfig returns a TLS client configuration trusting the CA.
func (p *PKI) ClientConfig(alpn ...string) *tls.Config {
	return &tls.Config{RootCAs: p.Pool, ServerName: "localhost", NextProtos: alpn}
}

func writePEM(t testing.TB, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// SecondSourceIP returns a non-loopback IPv4 address of this host that a
// client can bind as its source when connecting to a loopback listener, so
// tests can use two actual source addresses without changing host
// networking. It returns "" when the host has none (tests then skip the
// two-source part and say so; the Linux Compose fixture covers it).
func SecondSourceIP() string {
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			ip := ipn.IP.String()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				continue
			}
			c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: ipn.IP}, Timeout: time.Second}).Dial("tcp", ln.Addr().String())
			ln.Close()
			if err == nil {
				c.Close()
				return ip
			}
		}
	}
	return ""
}

// DialFrom dials addr with the given local source IP ("" for default).
func DialFrom(source, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	if source != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
	}
	return d.Dial("tcp", addr)
}
