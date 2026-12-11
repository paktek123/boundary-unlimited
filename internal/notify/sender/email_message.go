// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/boundary/internal/notify"
)

// ErrInvalidEmailMessage is returned when a message cannot be built. Its text
// never contains an address, id, link or any event text.
var ErrInvalidEmailMessage = errors.New("sender: cannot build email message")

// MaxEmailMessageLen is the largest message BuildEmailMessage returns.
const MaxEmailMessageLen = 4096

// emailRequestIDRe is the only id shape accepted in a message.
var emailRequestIDRe = regexp.MustCompile(`^[a-z0-9]{1,8}_[A-Za-z0-9]{6,64}$`)

// emailKinds holds the fixed subject and sentence per kind. Nothing from the
// event other than the kind and the validated id is ever used.
var emailKinds = map[notify.Kind]struct{ subject, text string }{
	notify.KindRequested: {"Boundary access request: review needed", "An access request was created and is waiting for review."},
	notify.KindApproved:  {"Boundary access request: approved", "An access request was approved."},
	notify.KindDenied:    {"Boundary access request: denied", "An access request was denied."},
	notify.KindExpired:   {"Boundary access request: expired", "An access request expired."},
	notify.KindCancelled: {"Boundary access request: cancelled", "An access request was cancelled."},
}

// EmailMessageParams are the operator-configured values of a message.
// ControllerAddr is the only source of the link host; nothing is taken from a
// request or an event.
type EmailMessageParams struct {
	From           string
	To             []string
	ControllerAddr string
}

// BuildEmailMessage renders the message for one access request notification
// from the compiled-in templates. at is used for the Date header and the
// Message-ID so the output is deterministic. It refuses (and builds nothing)
// for an unknown kind, an id that does not match the id pattern, any CR, LF
// or NUL in a value, invalid params, or a message over MaxEmailMessageLen.
func BuildEmailMessage(p EmailMessageParams, kind notify.Kind, requestID string, at time.Time) ([]byte, error) {
	tmpl, ok := emailKinds[kind]
	if !ok || at.IsZero() || !emailRequestIDRe.MatchString(requestID) {
		return nil, ErrInvalidEmailMessage
	}
	if _, err := msgBareAddr(p.From); err != nil || len(p.To) == 0 || len(p.To) > msgMaxRecipients {
		return nil, ErrInvalidEmailMessage
	}
	for _, t := range p.To {
		if _, err := msgBareAddr(t); err != nil {
			return nil, ErrInvalidEmailMessage
		}
	}
	u, err := url.Parse(p.ControllerAddr)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(p.ControllerAddr, "\r\n\x00 ") {
		return nil, ErrInvalidEmailMessage
	}
	base := strings.TrimRight(u.String(), "/")
	link := base + "/access-requests/" + requestID
	at = at.UTC()
	msgID := fmt.Sprintf("<%s.%s.%d@%s>", kind, requestID, at.Unix(), u.Hostname())

	var b strings.Builder
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", p.From)
	h("To", strings.Join(p.To, ", "))
	h("Subject", tmpl.subject)
	h("Date", at.Format(time.RFC1123Z))
	h("Message-ID", msgID)
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "7bit")
	b.WriteString("\r\n")
	b.WriteString(tmpl.text + "\r\n\r\n")
	b.WriteString("Kind: " + string(kind) + "\r\n")
	b.WriteString("Request: " + requestID + "\r\n")
	b.WriteString("Link: " + link + "\r\n")

	out := b.String()
	if len(out) > MaxEmailMessageLen {
		return nil, ErrInvalidEmailMessage
	}
	// Defence in depth: the only CRLF pairs are the fixed line endings.
	if strings.Count(out, "\n") != strings.Count(out, "\r\n") || strings.ContainsRune(out, 0) {
		return nil, ErrInvalidEmailMessage
	}
	return []byte(out), nil
}

const (
	msgMaxRecipients = 10
	msgMaxAddrLen    = 254
)

// msgBareAddr accepts a bare addr-spec only: printable ASCII, no whitespace,
// control characters, display names, groups or comments.
func msgBareAddr(s string) (string, error) {
	if s == "" || len(s) > msgMaxAddrLen {
		return "", ErrInvalidEmailMessage
	}
	for _, r := range s {
		if r <= 0x20 || r >= 0x7f {
			return "", ErrInvalidEmailMessage
		}
	}
	if strings.ContainsAny(s, "<>\"(),;:\\[]") {
		return "", ErrInvalidEmailMessage
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return "", ErrInvalidEmailMessage
	}
	return s, nil
}
