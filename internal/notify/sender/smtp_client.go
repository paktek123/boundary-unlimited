// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/boundary/internal/netguard"
)

// Errors returned by SMTPClient. Their text is fixed: it never contains an
// address, host, server reply or credential.
var (
	ErrSMTPTLSRequired = errors.New("email: tls required")
	ErrSMTPSendFailed  = errors.New("email: send failed")
)

const (
	smtpTLSImplicit = "implicit"
	smtpTLSStartTLS = "starttls"

	// SMTPSendTimeout bounds one whole send, including connect and TLS.
	SMTPSendTimeout = 15 * time.Second
	// maxSMTPServerBytes bounds everything read from the server in one send,
	// which bounds the reply line length and the reply count.
	maxSMTPServerBytes = 64 * 1024
)

// SMTPSettings are the already validated settings of one destination.
// Password is the resolved secret. The formatting methods print nothing.
type SMTPSettings struct {
	Host     string
	Port     int
	TLSMode  string // "implicit" or "starttls"
	From     string
	To       []string
	Username string
	Password string
}

func (SMTPSettings) String() string   { return "sender.SMTPSettings{redacted}" }
func (SMTPSettings) GoString() string { return "sender.SMTPSettings{redacted}" }
func (s SMTPSettings) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, s.String())
}

// SMTPClient sends one message over TLS through the guarded dialer. It has no
// plaintext mode, no certificate-verification switch and no custom CA option.
type SMTPClient struct {
	s    SMTPSettings
	dial func(ctx context.Context, network, address string) (net.Conn, error)
	// roots is nil (system roots) except in tests.
	roots *x509.CertPool
}

func (*SMTPClient) String() string   { return "sender.SMTPClient{redacted}" }
func (*SMTPClient) GoString() string { return "sender.SMTPClient{redacted}" }

// NewSMTPClient returns a client that dials only through d. A nil d, an
// unknown tls mode, a bad port or an empty host, from or recipient list is
// refused (fail closed).
func NewSMTPClient(s SMTPSettings, d *netguard.Dialer) (*SMTPClient, error) {
	if d == nil {
		return nil, ErrSMTPSendFailed
	}
	return newSMTPClient(s, d.DialContext, nil)
}

func newSMTPClient(s SMTPSettings, dial func(context.Context, string, string) (net.Conn, error), roots *x509.CertPool) (*SMTPClient, error) {
	if s.TLSMode != smtpTLSImplicit && s.TLSMode != smtpTLSStartTLS {
		return nil, ErrSMTPTLSRequired
	}
	if s.Host == "" || s.Port < 1 || s.Port > 65535 || s.From == "" || len(s.To) == 0 || dial == nil {
		return nil, ErrSMTPSendFailed
	}
	if s.Username != "" && s.Password == "" {
		return nil, ErrSMTPSendFailed
	}
	for _, v := range append([]string{s.From, s.Username}, s.To...) {
		if strings.ContainsAny(v, "\r\n\x00") {
			return nil, ErrSMTPSendFailed
		}
	}
	return &SMTPClient{s: s, dial: dial, roots: roots}, nil
}

// limitedConn fails reads once the server has sent too many bytes.
type limitedConn struct {
	net.Conn
	left int
}

func (c *limitedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, ErrSMTPSendFailed
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= n
	return n, err
}

// validSMTPMessage requires CRLF line endings only (no bare CR or LF) and no
// NUL, so a header value cannot smuggle extra headers or commands.
func validSMTPMessage(m []byte) bool {
	if len(m) == 0 || bytes.IndexByte(m, 0) >= 0 {
		return false
	}
	for i, b := range m {
		if b == '\r' && (i+1 >= len(m) || m[i+1] != '\n') {
			return false
		}
		if b == '\n' && (i == 0 || m[i-1] != '\r') {
			return false
		}
	}
	return true
}

// Send delivers msg (a complete RFC 5322 message with CRLF line endings) to
// every configured recipient. Dot-stuffing is done by net/smtp.
func (c *SMTPClient) Send(ctx context.Context, msg []byte) error {
	if !validSMTPMessage(msg) {
		return ErrSMTPSendFailed
	}
	ctx, cancel := context.WithTimeout(ctx, SMTPSendTimeout)
	defer cancel()
	if err := c.send(ctx, msg); err != nil {
		if errors.Is(err, ErrSMTPTLSRequired) {
			return ErrSMTPTLSRequired
		}
		return ErrSMTPSendFailed
	}
	return nil
}

func (c *SMTPClient) send(ctx context.Context, msg []byte) error {
	raw, err := c.dial(ctx, "tcp", net.JoinHostPort(c.s.Host, strconv.Itoa(c.s.Port)))
	if err != nil {
		return err
	}
	defer raw.Close()
	// Cancelling the context closes the connection so a blocked read returns
	// promptly instead of waiting for the deadline.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	tcfg := &tls.Config{ServerName: c.s.Host, MinVersion: tls.VersionTLS12, RootCAs: c.roots}
	var conn net.Conn = &limitedConn{Conn: raw, left: maxSMTPServerBytes}
	if c.s.TLSMode == smtpTLSImplicit {
		tc := tls.Client(conn, tcfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return ErrSMTPTLSRequired
		}
		conn = tc
	}
	cl, err := smtp.NewClient(conn, c.s.Host)
	if err != nil {
		return err
	}
	defer cl.Close()
	if err := cl.Hello("localhost"); err != nil {
		return err
	}
	if c.s.TLSMode == smtpTLSStartTLS {
		// Abort before AUTH or MAIL when STARTTLS is not offered or fails.
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return ErrSMTPTLSRequired
		}
		if err := cl.StartTLS(tcfg); err != nil {
			return ErrSMTPTLSRequired
		}
	}
	if _, ok := cl.TLSConnectionState(); !ok {
		return ErrSMTPTLSRequired
	}
	if c.s.Username != "" {
		// PLAIN only, and only after TLS (checked above).
		if err := cl.Auth(smtp.PlainAuth("", c.s.Username, c.s.Password, c.s.Host)); err != nil {
			return err
		}
	}
	if err := cl.Mail(c.s.From); err != nil {
		return err
	}
	for _, t := range c.s.To {
		if err := cl.Rcpt(t); err != nil {
			return err
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, bytes.NewReader(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The server has accepted the message; a failing QUIT is not a send failure.
	_ = cl.Quit()
	return nil
}
