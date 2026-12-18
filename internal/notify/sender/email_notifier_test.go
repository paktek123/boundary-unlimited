// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/notify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validEmailDest() Destination {
	return Destination{Name: "mail", Type: TypeEmail, Email: &EmailConfig{
		Host: "smtp.example.com", Port: 465, TLSMode: EmailTLSImplicit,
		From: "boundary@example.com", To: []string{"ops@example.com"},
		Username: "mailer", PasswordRef: "env://SMTP_PASSWORD", ControllerAddr: "https://boundary.example.com",
	}}
}

func TestEmailDestinationValidate(t *testing.T) {
	require.NoError(t, validEmailDest().Validate())

	cases := map[string]func(*Destination){
		"no email settings": func(d *Destination) { d.Email = nil },
		"url set":           func(d *Destination) { d.URL = "https://hooks.example.com/x" },
		"secret set":        func(d *Destination) { d.SecretRef = "env://X" },
		"no tls mode":       func(d *Destination) { d.Email.TLSMode = "" },
		"plaintext":         func(d *Destination) { d.Email.TLSMode = "none" },
		"inline password":   func(d *Destination) { d.Email.PasswordRef = "CANARYPASSWORD" },
		"password no user":  func(d *Destination) { d.Email.Username = "" },
		"bad kind":          func(d *Destination) { d.Kinds = []string{"bogus"} },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			d := validEmailDest()
			mut(&d)
			err := d.Validate()
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "CANARYPASSWORD")
			assert.NotContains(t, err.Error(), "smtp.example.com")
		})
	}

	// Email settings on a non-email destination are refused.
	d := Destination{Name: "w", Type: TypeWebhook, URL: "https://hooks.example.com/x", SecretRef: "env://X", Email: validEmailDest().Email}
	require.Error(t, d.Validate())
}

func TestBuildFanOutEmailFailsClosed(t *testing.T) {
	// Unreadable password reference: the build fails with the fixed error.
	resolve := func(string) ([]byte, error) { return nil, ErrSecretUnavailable }
	_, err := BuildFanOut([]Destination{validEmailDest()}, Deps{}, time.Second, resolve)
	require.ErrorIs(t, err, ErrSecretUnavailable)
	assert.NotContains(t, err.Error(), "SMTP_PASSWORD")
	assert.NotContains(t, err.Error(), "smtp.example.com")

	// Invalid settings fail the whole build.
	d := validEmailDest()
	d.Email.TLSMode = ""
	_, err = BuildFanOut([]Destination{d}, Deps{}, time.Second, nil)
	require.Error(t, err)

	// Valid destination builds; the password is read through the resolver.
	var asked string
	fo, err := BuildFanOut([]Destination{validEmailDest()}, Deps{}, time.Second, func(ref string) ([]byte, error) {
		asked = ref
		return []byte("CANARY-smtp-password"), nil
	})
	require.NoError(t, err)
	require.NotNil(t, fo)
	assert.Equal(t, "env://SMTP_PASSWORD", asked)
}

// An access request event becomes one fixed-content message at the fake
// server, and nothing from the event except kind and request id reaches it.
func TestEmailNotifierDeliversFixedMessage(t *testing.T) {
	cert, pool := smtpTestCert(t, smtpTestHost)
	f := &fakeSMTP{cert: cert, implicit: true}
	startFakeSMTP(t, f)
	client := newTestSMTP(t, f, "implicit", pool)

	var events []EmailFailureEvent
	n, err := newEmailNotifier(EmailMessageParams{From: "boundary@example.com", To: []string{"ops@example.com", "sec@example.com"}, ControllerAddr: "https://boundary.example.com"},
		client, 0, func(e EmailFailureEvent) { events = append(events, e) }, nil)
	require.NoError(t, err)

	err = n.Notify(context.Background(), notify.Event{
		Type: "access_request.requested", RequestID: "ar_1234567890", ScopeID: "p_1",
		Timestamp: time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC),
		Summary:   "CANARY-justification-text user CANARY-target",
	})
	require.NoError(t, err)
	assert.Empty(t, events)

	f.mu.Lock()
	defer f.mu.Unlock()
	assert.Contains(t, f.data, "Subject: Boundary access request: review needed")
	assert.Contains(t, f.data, "ar_1234567890")
	assert.NotContains(t, f.data, "CANARY")

	// Non access request events are refused with a fixed error.
	err = n.Notify(context.Background(), notify.Event{Type: "other.thing", RequestID: "ar_1234567890"})
	require.True(t, errors.Is(err, ErrEmailEventType))
}

func TestEmailNotifierErrorsNeverLeak(t *testing.T) {
	n, err := newEmailNotifier(EmailMessageParams{From: "boundary@example.com", To: []string{"ops@example.com"}, ControllerAddr: "https://boundary.example.com"},
		failingEmailSender{}, 0, nil, nil)
	require.NoError(t, err)
	err = n.Notify(context.Background(), notify.Event{Type: "access_request.approved", RequestID: "ar_1234567890"})
	require.Error(t, err)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		out := fmt.Sprintf(verb, err)
		assert.False(t, strings.Contains(out, "CANARY"), out)
	}
}

type failingEmailSender struct{}

func (failingEmailSender) Send(context.Context, []byte) error { return errors.New("send failed") }

func TestNewEmailDialerDefaultsResolver(t *testing.T) {
	d := newEmailDialer(Deps{})
	require.NotNil(t, d.Resolver, "a nil Deps.Resolver must fall back to the system resolver")
	assert.Equal(t, emailSendTimeout, d.Timeout)
}

type loopbackResolver struct{ calls int }

func (r *loopbackResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.calls++
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// A destination built through BuildFanOut with a host name reaches the
// resolver stage of the guarded dialer, which then refuses the loopback
// address: delivery fails closed, and the failure text carries no host.
func TestBuildFanOutEmailGuardedDialerReachesResolver(t *testing.T) {
	res := &loopbackResolver{}
	fo, err := BuildFanOut([]Destination{validEmailDest()}, Deps{Resolver: res}, 0,
		func(string) ([]byte, error) { return []byte("canary-smtp-password"), nil })
	require.NoError(t, err)
	require.NotNil(t, fo)
	err = fo.Notify(context.Background(), notify.Event{Type: "access_request.approved", RequestID: "ar_1234567890", ScopeID: "p_1234567890", Summary: "approved", Timestamp: time.Now()})
	require.Error(t, err)
	assert.Equal(t, 1, res.calls, "the guarded dialer must call the configured resolver")
	assert.NotContains(t, err.Error(), "smtp.example.com")
	assert.NotContains(t, err.Error(), "canary-smtp-password")
}

// EmailFailureEvent, the only value handed to the failure sink, holds counts
// and nothing else, so no address, host or credential can reach the event.
func TestEmailFailureEventHoldsOnlyCounts(t *testing.T) {
	typ := reflect.TypeOf(EmailFailureEvent{})
	require.Equal(t, 3, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		assert.Equal(t, reflect.Int, typ.Field(i).Type.Kind(), typ.Field(i).Name)
	}
}
