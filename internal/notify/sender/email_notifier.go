// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/netguard"
	"github.com/paktek123/hadd/internal/notify"
)

// emailSendTimeout bounds one connection attempt of the email dialer.
const emailSendTimeout = 15 * time.Second

// ErrEmailEventType is returned for an event that is not an access request
// notification. Its text is fixed.
var ErrEmailEventType = errors.New("sender: email destination only sends access request notifications")

// emailNotifier renders the fixed template for an event and hands the bytes
// to the (rate limited) sender. Nothing from the event except its kind and
// request id reaches the message.
type emailNotifier struct {
	params EmailMessageParams
	send   EmailSender
	now    func() time.Time
}

// Notify implements notify.Notifier.
func (n *emailNotifier) Notify(ctx context.Context, e notify.Event) error {
	const prefix = "access_request."
	if !strings.HasPrefix(e.Type, prefix) {
		return ErrEmailEventType
	}
	at := e.Timestamp
	if at.IsZero() {
		at = n.now()
	}
	msg, err := BuildEmailMessage(n.params, notify.Kind(strings.TrimPrefix(e.Type, prefix)), e.RequestID, at)
	if err != nil {
		return err
	}
	return n.send.Send(ctx, msg)
}

// newEmailNotifier wires the message builder, the limiter and the sender.
func newEmailNotifier(params EmailMessageParams, send EmailSender, idx int, onFail func(EmailFailureEvent), cap *EmailCap) (notify.Notifier, error) {
	lim, err := NewEmailLimiter(send, EmailLimiterConfig{
		DestinationIndex: idx,
		RecipientCount:   len(params.To),
		OnFailure:        onFail,
		Cap:              cap,
	})
	if err != nil {
		return nil, err
	}
	return &emailNotifier{params: params, send: lim, now: time.Now}, nil
}

// buildEmailDestination resolves the password reference, builds the guarded
// SMTP client and returns the kind-filtered notifier. Every failure is fixed
// text without host, address, reference or secret.
func buildEmailDestination(d Destination, idx int, deps Deps, resolve SecretResolver, cap *EmailCap) (notify.Notifier, error) {
	c := d.Email
	var password string
	if c.PasswordRef != "" {
		b, err := resolve(c.PasswordRef)
		if err != nil || len(b) == 0 {
			return nil, fmt.Errorf("%w for destination %q", ErrSecretUnavailable, d.Name)
		}
		password = string(b)
	}
	dialer := newEmailDialer(deps)
	client, err := NewSMTPClient(SMTPSettings{
		Host: c.Host, Port: c.Port, TLSMode: c.TLSMode, From: c.From, To: c.To,
		Username: c.Username, Password: password,
	}, dialer)
	if err != nil {
		return nil, invalid(d.Name, "email sender rejected")
	}
	n, err := newEmailNotifier(EmailMessageParams{From: c.From, To: c.To, ControllerAddr: c.ControllerAddr}, client, idx, deps.OnEmailFailure, cap)
	if err != nil {
		return nil, invalid(d.Name, "email sender rejected")
	}
	ks, err := d.kinds()
	if err != nil {
		return nil, invalid(d.Name, "kinds must be known and unique")
	}
	n, err = notify.NewKindFilter(n, ks...)
	if err != nil {
		return nil, invalid(d.Name, "kinds must be known and unique")
	}
	return n, nil
}

// newEmailDialer builds the guarded dialer for the SMTP client. A nil
// Deps.Resolver means the system resolver (see Deps.Resolver); the guarded
// dialer refuses every host name when its own resolver is nil, so the
// fallback must be set here.
func newEmailDialer(deps Deps) *netguard.Dialer {
	res := deps.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	return &netguard.Dialer{
		Resolver: res,
		Allow:    append([]netip.Prefix(nil), deps.AllowedCIDRs...),
		Timeout:  emailSendTimeout,
	}
}
