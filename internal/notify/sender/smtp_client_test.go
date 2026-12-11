// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/boundary/internal/netguard"
)

const smtpTestHost = "smtp.example.com"

func smtpTestCert(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

type fakeSMTP struct {
	ln        net.Listener
	cert      tls.Certificate
	implicit  bool
	startTLS  bool // advertise STARTTLS
	bigReply  bool
	mu        sync.Mutex
	cmds      []string
	data      string
	sawAuth   bool
	sawMail   bool
	plaintext bool // a command arrived before TLS
}

func startFakeSMTP(t *testing.T, f *fakeSMTP) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.ln = ln
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
}

func (f *fakeSMTP) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	tcfg := &tls.Config{Certificates: []tls.Certificate{f.cert}}
	secure := false
	if f.implicit {
		c = tls.Server(c, tcfg)
		secure = true
	}
	r := bufio.NewReader(c)
	w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
	if f.bigReply {
		w("220 " + strings.Repeat("x", 200*1024))
		return
	}
	w("220 ready")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f.mu.Lock()
		f.cmds = append(f.cmds, line)
		if !secure {
			f.plaintext = true
		}
		f.mu.Unlock()
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO"):
			w("250-hello")
			if f.startTLS && !secure {
				w("250-STARTTLS")
			}
			w("250 AUTH PLAIN")
		case up == "STARTTLS":
			w("220 go ahead")
			c = tls.Server(c, tcfg)
			r = bufio.NewReader(c)
			w = func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
			secure = true
		case strings.HasPrefix(up, "AUTH"):
			f.mu.Lock()
			f.sawAuth = true
			f.mu.Unlock()
			w("235 ok")
		case strings.HasPrefix(up, "MAIL"):
			f.mu.Lock()
			f.sawMail = true
			f.mu.Unlock()
			w("250 ok")
		case strings.HasPrefix(up, "RCPT"):
			w("250 ok")
		case up == "DATA":
			w("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = b.String()
			f.mu.Unlock()
			w("250 queued")
		case up == "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

type loopResolver struct{}

func (loopResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// testDialer allows loopback only because the fake server listens there.
func testDialer() *netguard.Dialer {
	return &netguard.Dialer{Resolver: loopResolver{}, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Timeout: 2 * time.Second}
}

func smtpTestSettings(f *fakeSMTP, mode string) SMTPSettings {
	return SMTPSettings{Host: smtpTestHost, Port: f.port(), TLSMode: mode, From: "boundary@example.com",
		To: []string{"ops@example.com", "sec@example.com"}, Username: "mailer", Password: "CANARY-smtp-password"}
}

const smtpTestMsg = "Subject: t\r\n\r\nhello\r\n.leading dot\r\n"

func newTestSMTP(t *testing.T, f *fakeSMTP, mode string, roots *x509.CertPool) *SMTPClient {
	t.Helper()
	c, err := newSMTPClient(smtpTestSettings(f, mode), testDialer().DialContext, roots)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSMTPClientSendsOverTLS(t *testing.T) {
	for _, mode := range []string{"implicit", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			cert, pool := smtpTestCert(t, smtpTestHost)
			f := &fakeSMTP{cert: cert, implicit: mode == "implicit", startTLS: mode == "starttls"}
			startFakeSMTP(t, f)
			if err := newTestSMTP(t, f, mode, pool).Send(context.Background(), []byte(smtpTestMsg)); err != nil {
				t.Fatalf("send: %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if !f.sawAuth || !f.sawMail {
				t.Fatal("expected AUTH and MAIL")
			}
			if mode == "implicit" && f.plaintext {
				t.Fatal("plaintext command seen")
			}
			if !strings.Contains(f.data, "hello\r\n") || !strings.Contains(f.data, "..leading dot") {
				t.Fatalf("data not dot-stuffed: %q", f.data)
			}
			rc := 0
			for _, c := range f.cmds {
				if strings.HasPrefix(strings.ToUpper(c), "RCPT") {
					rc++
				}
			}
			if rc != 2 {
				t.Fatalf("want 2 RCPT, got %d", rc)
			}
		})
	}
}

func TestSMTPClientStartTLSNotOfferedAbortsBeforeAuth(t *testing.T) {
	cert, pool := smtpTestCert(t, smtpTestHost)
	f := &fakeSMTP{cert: cert, startTLS: false}
	startFakeSMTP(t, f)
	err := newTestSMTP(t, f, "starttls", pool).Send(context.Background(), []byte(smtpTestMsg))
	if !errors.Is(err, ErrSMTPTLSRequired) {
		t.Fatalf("want tls required, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sawAuth || f.sawMail {
		t.Fatal("AUTH or MAIL sent without TLS")
	}
}

func TestSMTPClientRefusesPlaintextServerOnImplicit(t *testing.T) {
	cert, pool := smtpTestCert(t, smtpTestHost)
	f := &fakeSMTP{cert: cert, implicit: false}
	startFakeSMTP(t, f)
	if err := newTestSMTP(t, f, "implicit", pool).Send(context.Background(), []byte(smtpTestMsg)); err == nil {
		t.Fatal("plaintext server accepted")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sawAuth || f.sawMail {
		t.Fatal("AUTH or MAIL sent in plaintext")
	}
}

func TestSMTPClientCertificateFailures(t *testing.T) {
	cert, pool := smtpTestCert(t, smtpTestHost)
	wrongCert, _ := smtpTestCert(t, "other.example.net")
	_, otherPool := smtpTestCert(t, smtpTestHost)
	for name, tc := range map[string]struct {
		cert  tls.Certificate
		roots *x509.CertPool
	}{
		"untrusted":     {cert, otherPool},
		"wrong host":    {wrongCert, pool},
		"no trust pool": {cert, nil}, // system roots do not trust the test cert
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeSMTP{cert: tc.cert, implicit: true}
			startFakeSMTP(t, f)
			if err := newTestSMTP(t, f, "implicit", tc.roots).Send(context.Background(), []byte(smtpTestMsg)); err == nil {
				t.Fatal("bad certificate accepted")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.sawAuth || f.sawMail {
				t.Fatal("AUTH or MAIL sent after a failed handshake")
			}
		})
	}
}

func TestSMTPClientGuardedDestinationsRefused(t *testing.T) {
	cert, _ := smtpTestCert(t, smtpTestHost)
	f := &fakeSMTP{cert: cert, implicit: true}
	startFakeSMTP(t, f)
	// The default guarded dialer (no allow-list) refuses loopback.
	d := &netguard.Dialer{Resolver: loopResolver{}, Timeout: time.Second}
	c, err := NewSMTPClient(smtpTestSettings(f, "implicit"), d)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Send(context.Background(), []byte(smtpTestMsg)); err == nil {
		t.Fatal("loopback destination accepted")
	}
	for _, ip := range []string{"10.0.0.1", "169.254.169.254", "192.168.1.1"} {
		s := smtpTestSettings(f, "implicit")
		s.Host = ip
		c, err := NewSMTPClient(s, &netguard.Dialer{Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Send(context.Background(), []byte(smtpTestMsg)); err == nil {
			t.Fatalf("%s accepted", ip)
		}
	}
	if _, err := NewSMTPClient(smtpTestSettings(f, "implicit"), nil); err == nil {
		t.Fatal("nil dialer accepted")
	}
}

func TestSMTPClientRefusesPlaintextModeAndBadSettings(t *testing.T) {
	f := &fakeSMTP{}
	startFakeSMTP(t, f)
	for _, mode := range []string{"", "none", "plain"} {
		if _, err := NewSMTPClient(smtpTestSettings(f, mode), testDialer()); !errors.Is(err, ErrSMTPTLSRequired) {
			t.Fatalf("mode %q: %v", mode, err)
		}
	}
	s := smtpTestSettings(f, "implicit")
	s.To = []string{"a@example.com\r\nRCPT TO:<x@example.net>"}
	if _, err := NewSMTPClient(s, testDialer()); err == nil {
		t.Fatal("CRLF recipient accepted")
	}
}

func TestSMTPClientRefusesBareCRLFMessages(t *testing.T) {
	cert, pool := smtpTestCert(t, smtpTestHost)
	f := &fakeSMTP{cert: cert, implicit: true}
	startFakeSMTP(t, f)
	c := newTestSMTP(t, f, "implicit", pool)
	for name, m := range map[string]string{
		"bare lf": "Subject: a\nBcc: x@example.net\r\n\r\nbody\r\n",
		"bare cr": "Subject: a\rBcc: x@example.net\r\n\r\nbody\r\n",
		"nul":     "Subject: a\x00\r\n\r\nbody\r\n",
		"empty":   "",
		"trailcr": "Subject: a\r\n\r\nbody\r",
		"leading": "\nSubject: a\r\n\r\nbody\r\n",
	} {
		if err := c.Send(context.Background(), []byte(m)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cmds) != 0 {
		t.Fatal("refused messages must not even connect")
	}
}

func TestSMTPClientOversizedServerReplyRefused(t *testing.T) {
	cert, pool := smtpTestCert(t, smtpTestHost)
	f := &fakeSMTP{cert: cert, implicit: true, bigReply: true}
	startFakeSMTP(t, f)
	if err := newTestSMTP(t, f, "implicit", pool).Send(context.Background(), []byte(smtpTestMsg)); err == nil {
		t.Fatal("oversized reply accepted")
	}
}

func TestSMTPClientNeverLeaksPassword(t *testing.T) {
	cert, pool := smtpTestCert(t, smtpTestHost)
	f := &fakeSMTP{cert: cert, startTLS: false}
	startFakeSMTP(t, f)
	s := smtpTestSettings(f, "starttls")
	c, err := newSMTPClient(s, testDialer().DialContext, pool)
	if err != nil {
		t.Fatal(err)
	}
	sendErr := c.Send(context.Background(), []byte(smtpTestMsg))
	all := fmt.Sprint(sendErr)
	for _, v := range []any{s, &s, c} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			all += fmt.Sprintf(verb, v)
		}
	}
	for _, leak := range []string{"CANARY", "mailer", smtpTestHost, "example.com", "ops@"} {
		if strings.Contains(all, leak) {
			t.Fatalf("output leaks %q: %s", leak, all)
		}
	}
}
