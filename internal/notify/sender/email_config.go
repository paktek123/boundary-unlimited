// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

// ErrInvalidEmailConfig is returned for a rejected email destination
// setting. Its text never names an address, host, URL or secret reference.
var ErrInvalidEmailConfig = errors.New("sender: invalid email destination")

// Email TLS modes. There is no default and no plaintext mode.
const (
	EmailTLSImplicit = "implicit"
	EmailTLSStartTLS = "starttls"
)

const (
	maxEmailAddrLen   = 254
	maxEmailRecipient = 10
	maxEmailHostLen   = 253
)

var hostLabelRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// EmailConfig holds the operator settings of one email destination. It is
// validated here and sent by the email destination built from the notifier stanza.
// PasswordRef is a reference (env://NAME or
// file:///abs/path), never the password. The formatting methods never print
// any field.
type EmailConfig struct {
	Host        string
	Port        int
	TLSMode     string
	From        string
	To          []string
	Username    string
	PasswordRef string
	// ControllerAddr is the https URL used for links in messages.
	ControllerAddr string
}

func (EmailConfig) String() string   { return "sender.EmailConfig{redacted}" }
func (EmailConfig) GoString() string { return "sender.EmailConfig{redacted}" }
func (c EmailConfig) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, c.String())
}

func badEmail(why string) error {
	return fmt.Errorf("%w: %s", ErrInvalidEmailConfig, why)
}

// Validate checks the settings without reading any secret or touching the
// network. It fails closed; error text is fixed per rule.
func (c EmailConfig) Validate() error {
	if err := validateEmailHost(c.Host); err != nil {
		return err
	}
	if c.Port < 1 || c.Port > 65535 {
		return badEmail("port must be between 1 and 65535")
	}
	switch c.TLSMode {
	case EmailTLSImplicit, EmailTLSStartTLS:
	default:
		return badEmail("tls_mode must be implicit or starttls")
	}
	if _, err := parseEmailAddr(c.From); err != nil {
		return badEmail("from is not a valid bare address")
	}
	if len(c.To) == 0 {
		return badEmail("to must list at least one recipient")
	}
	if len(c.To) > maxEmailRecipient {
		return badEmail("to lists too many recipients")
	}
	seen := make(map[string]bool, len(c.To))
	for _, t := range c.To {
		a, err := parseEmailAddr(t)
		if err != nil {
			return badEmail("to contains an invalid bare address")
		}
		k := strings.ToLower(a)
		if seen[k] {
			return badEmail("to contains a duplicate recipient")
		}
		seen[k] = true
	}
	if strings.ContainsAny(c.Username, "\x00\r\n") || strings.TrimSpace(c.Username) != c.Username {
		return badEmail("username contains forbidden characters")
	}
	if c.Username != "" && c.PasswordRef == "" {
		return badEmail("password reference is required with a username")
	}
	if c.PasswordRef != "" && c.Username == "" {
		// A password with no username would never be sent: refuse it rather
		// than accept a setting that nothing enforces.
		return badEmail("username is required with a password reference")
	}
	if c.PasswordRef != "" {
		if err := validateEmailPasswordRef(c.PasswordRef); err != nil {
			return err
		}
	}
	u, err := url.Parse(c.ControllerAddr)
	switch {
	case err != nil || u.Hostname() == "":
		return badEmail("controller address is not a valid absolute url")
	case u.Scheme != "https":
		return badEmail("controller address must use https")
	case u.User != nil:
		return badEmail("controller address must not contain userinfo")
	}
	return nil
}

func validateEmailPasswordRef(ref string) error {
	switch {
	case strings.HasPrefix(ref, envPrefix):
		if !envNamRe.MatchString(strings.TrimPrefix(ref, envPrefix)) {
			return badEmail("password env reference is malformed")
		}
	case strings.HasPrefix(ref, filePrefix):
		if !filepath.IsAbs(strings.TrimPrefix(ref, filePrefix)) {
			return badEmail("password file reference must be an absolute path")
		}
	default:
		return badEmail("password must be an env:// or file:// reference, inline passwords are not allowed")
	}
	return nil
}

// validateEmailHost accepts a DNS name or a public IP literal, with no
// userinfo, port, path or scheme.
func validateEmailHost(h string) error {
	if h == "" || len(h) > maxEmailHostLen {
		return badEmail("host is not a valid dns name or public ip")
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsMulticast() || ip.IsUnspecified() || ip.Zone() != "" {
			return badEmail("host must not be a private or special ip")
		}
		return nil
	}
	for _, l := range strings.Split(h, ".") {
		if !hostLabelRe.MatchString(l) {
			return badEmail("host is not a valid dns name or public ip")
		}
	}
	return nil
}

// parseEmailAddr accepts a bare addr-spec only and returns it.
func parseEmailAddr(s string) (string, error) {
	if s == "" || len(s) > maxEmailAddrLen {
		return "", ErrInvalidEmailConfig
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || r > 0x7e {
			return "", ErrInvalidEmailConfig
		}
	}
	if strings.ContainsAny(s, "<>\"(),;:\\[]") {
		return "", ErrInvalidEmailConfig
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return "", ErrInvalidEmailConfig
	}
	return s, nil
}
