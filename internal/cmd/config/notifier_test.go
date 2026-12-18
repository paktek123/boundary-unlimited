// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/paktek123/hadd/internal/notify"
	"github.com/paktek123/hadd/internal/notify/sender"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const canaryURL = "https://hooks.example.com/CANARYPATH"

func notifierHCL(body string) string {
	return fmt.Sprintf("notifier \"ops\" {\n%s\n}\n", body)
}

// parseNotifiersFrom parses the stanza without the Parse-level guard.
func parseNotifiersFrom(t *testing.T, src string) ([]sender.Destination, error) {
	t.Helper()
	obj, err := hcl.Parse(src)
	require.NoError(t, err)
	return parseNotifiers(obj.Node.(*ast.ObjectList))
}

func TestParseNotifier_Valid(t *testing.T) {
	dests, err := parseNotifiersFrom(t, notifierHCL(`type = "slack"
url = "`+canaryURL+`"
secret = "env://NOTIFY_SECRET"`))
	require.NoError(t, err)
	require.Len(t, dests, 1)
	assert.Equal(t, "ops", dests[0].Name)
	assert.NotContains(t, fmt.Sprintf("%v %+v %#v", dests[0], dests, dests[0]), "CANARYPATH")
	assert.NotContains(t, fmt.Sprintf("%v", dests[0]), "NOTIFY_SECRET")

	dests, err = parseNotifiersFrom(t, `controller { name = "c" }`)
	require.NoError(t, err)
	assert.Empty(t, dests)
}

// A valid notifier stanza is accepted and kept for the controller, which hands
// the fan-out to the access-request service at startup. Errors never print the
// URL or the secret reference.
func TestParse_NotifierRequiresAccessRequests(t *testing.T) {
	body := `type = "slack"
url = "` + canaryURL + `"
secret = "env://NOTIFY_SECRET"`
	for name, extra := range map[string]string{
		"absent":   "",
		"disabled": "\naccess_requests { enabled = false max_ttl = \"1h\" }\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(notifierHCL(body) + extra)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "requires an enabled access_requests stanza")
			assert.NotContains(t, err.Error(), "CANARYPATH")
			assert.NotContains(t, err.Error(), "NOTIFY_SECRET")
		})
	}
}

func TestParse_NotifierAccepted(t *testing.T) {
	c, err := Parse(notifierHCL(`type = "slack"
url = "`+canaryURL+`"
secret = "env://NOTIFY_SECRET"`) + "\naccess_requests { enabled = true max_ttl = \"30m\" }\n")
	require.NoError(t, err)
	require.Len(t, c.Notifiers, 1)
	assert.NotContains(t, fmt.Sprintf("%v", c.Notifiers[0]), "NOTIFY_SECRET")

	c, err = Parse(`controller { name = "c" }`)
	require.NoError(t, err, "no stanza: unchanged behaviour")
	assert.Empty(t, c.Notifiers)

	_, err = Parse(notifierHCL(`type = "slack"
url = "` + canaryURL + `"
secret = "NOTIFY_SECRET"`))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "CANARYPATH")
}

func TestParseNotifier_Rejected(t *testing.T) {
	cases := map[string]string{
		"http url":        `type = "webhook"` + "\n" + `url = "http://hooks.example.com/CANARYPATH"` + "\n" + `secret = "env://X"`,
		"userinfo":        `type = "webhook"` + "\n" + `url = "https://user:pw@hooks.example.com/CANARYPATH"` + "\n" + `secret = "env://X"`,
		"inline secret":   `type = "webhook"` + "\n" + `url = "` + canaryURL + `"` + "\n" + `secret = "CANARYSECRETVALUE123456"`,
		"relative file":   `type = "webhook"` + "\n" + `url = "` + canaryURL + `"` + "\n" + `secret = "file://rel/path"`,
		"bad env name":    `type = "webhook"` + "\n" + `url = "` + canaryURL + `"` + "\n" + `secret = "env://a b"`,
		"skip_verify":     `type = "webhook"` + "\n" + `url = "` + canaryURL + `"` + "\n" + `secret = "env://X"` + "\n" + `skip_verify = true`,
		"tls min version": `type = "webhook"` + "\n" + `url = "` + canaryURL + `"` + "\n" + `secret = "env://X"` + "\n" + `tls_min_version = "1.0"`,
		"unknown key":     `type = "webhook"` + "\n" + `url = "` + canaryURL + `"` + "\n" + `secret = "env://X"` + "\n" + `bogus = 1`,
		"unknown type":    `type = "pagerduty"` + "\n" + `url = "` + canaryURL + `"` + "\n" + `secret = "env://X"`,
		"missing url":     `type = "webhook"` + "\n" + `secret = "env://X"`,
		"missing type":    `url = "` + canaryURL + `"` + "\n" + `secret = "env://X"`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parseNotifiersFrom(t, notifierHCL(body))
			require.Error(t, err)
			for _, leak := range []string{"CANARYPATH", "CANARYSECRETVALUE", "user:pw"} {
				assert.NotContains(t, err.Error(), leak)
			}
		})
	}
	_, err := parseNotifiersFrom(t, `notifier { type = "webhook" }`)
	require.Error(t, err, "unlabelled block")
	_, err = parseNotifiersFrom(t, notifierHCL(`type = "slack"`+"\n"+`url = "`+canaryURL+`"`+"\n"+`secret = "env://X"`)+notifierHCL(`type = "slack"`+"\n"+`url = "`+canaryURL+`"`+"\n"+`secret = "env://X"`))
	require.Error(t, err, "duplicate name")
}

func TestParseNotifier_Events(t *testing.T) {
	base := `type = "slack"
url = "` + canaryURL + `"
secret = "env://NOTIFY_SECRET"
`
	dests, err := parseNotifiersFrom(t, notifierHCL(base+`events = ["requested", "approved"]`))
	require.NoError(t, err)
	require.Len(t, dests, 1)
	assert.Equal(t, []string{"requested", "approved"}, dests[0].Kinds)

	dests, err = parseNotifiersFrom(t, notifierHCL(base))
	require.NoError(t, err)
	assert.Empty(t, dests[0].Kinds, "no list means all kinds")

	for name, ev := range map[string]string{
		"unknown":    `events = ["bogus"]`,
		"duplicate":  `events = ["denied", "denied"]`,
		"empty str":  `events = [""]`,
		"empty":      `events = []`,
		"not list":   `events = "approved"`,
		"number":     `events = 5`,
		"wrong elem": `events = [1]`,
		"mixed":      `events = ["approved", 1]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseNotifiersFrom(t, notifierHCL(base+ev))
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "CANARYPATH")
			assert.NotContains(t, err.Error(), "NOTIFY_SECRET")
		})
	}
}

// A repeated key never reaches parseNotifiers: the HCL parser itself refuses it.
func TestParseNotifier_RepeatedKeyRefusedByParser(t *testing.T) {
	_, err := hcl.Parse(notifierHCL(`events = ["approved"]
events = ["requested"]`))
	require.Error(t, err)
}

type countingResolver struct{ calls atomic.Int32 }

func (r *countingResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.calls.Add(1)
	// A blocked address: the guarded dialer refuses it, nothing leaves the host.
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// The parsed events list reaches the built fan-out: a destination only
// attempts delivery (consults the guarded dialer's resolver) for allowed kinds.
func TestParseNotifier_EventsEnforcedByFanOut(t *testing.T) {
	ev := func(kind string) notify.Event {
		return notify.Event{Type: "access_request." + kind, RequestID: "arq_1234567890", ScopeID: "global", Timestamp: time.Unix(1700000000, 0).UTC(), Summary: "x"}
	}
	secret := func(string) ([]byte, error) { return []byte("0123456789abcdef-fake-secret"), nil }
	tests := []struct {
		name      string
		events    string
		wantCalls map[string]bool
	}{
		{"only approved", "\nevents = [\"approved\"]", map[string]bool{"requested": false, "approved": true}},
		{"no events means all kinds", "", map[string]bool{"requested": true, "approved": true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for kind, want := range tt.wantCalls {
				dests, err := parseNotifiersFrom(t, notifierHCL(`type = "webhook"
url = "`+canaryURL+`"
secret = "env://NOTIFY_SECRET"`+tt.events))
				require.NoError(t, err)
				res := &countingResolver{}
				f, err := sender.BuildFanOut(dests, sender.Deps{Resolver: res}, time.Second, secret)
				require.NoError(t, err)
				_ = f.Notify(context.Background(), ev(kind))
				assert.Equal(t, want, res.calls.Load() > 0, "kind %s", kind)
			}
		})
	}
}

const emailBase = `type = "email"
host = "smtp.example.com"
port = 465
tls_mode = "implicit"
from = "boundary@example.com"
to = ["ops@example.com"]
controller_address = "https://boundary.example.com"
`

func TestParseNotifier_Email(t *testing.T) {
	dests, err := parseNotifiersFrom(t, notifierHCL(emailBase+`username = "mailer"
password = "env://SMTP_PASSWORD"
events = ["requested"]`))
	require.NoError(t, err)
	require.Len(t, dests, 1)
	assert.Equal(t, sender.TypeEmail, dests[0].Type)
	require.NotNil(t, dests[0].Email)
	assert.Equal(t, "env://SMTP_PASSWORD", dests[0].Email.PasswordRef)
	assert.Equal(t, []string{"requested"}, dests[0].Kinds)
	assert.NotContains(t, fmt.Sprintf("%v %+v %#v", dests[0], dests, dests[0]), "smtp.example.com")

	// Without credentials (no username, no password) is valid.
	_, err = parseNotifiersFrom(t, notifierHCL(emailBase))
	require.NoError(t, err)
}

func TestParseNotifier_EmailRejected(t *testing.T) {
	cases := map[string]string{
		"no tls_mode":      strings.Replace(emailBase, `tls_mode = "implicit"`, "", 1),
		"plaintext":        strings.Replace(emailBase, `"implicit"`, `"none"`, 1),
		"inline password":  emailBase + "username = \"u\"\npassword = \"CANARYPASSWORD\"",
		"skip_verify":      emailBase + "skip_verify = true",
		"insecure":         emailBase + "insecure = true",
		"url key":          emailBase + `url = "https://hooks.example.com/x"`,
		"unknown key":      emailBase + "bogus = 1",
		"http controller":  strings.Replace(emailBase, "https://boundary", "http://boundary", 1),
		"no recipients":    strings.Replace(emailBase, `to = ["ops@example.com"]`, "to = []", 1),
		"display name":     strings.Replace(emailBase, `"boundary@example.com"`, `"Boundary <boundary@example.com>"`, 1),
		"empty events":     emailBase + "events = []",
		"events not list":  emailBase + `events = "requested"`,
		"port too high":    strings.Replace(emailBase, "port = 465", "port = 70000", 1),
		"no controller":    strings.Replace(emailBase, `controller_address = "https://boundary.example.com"`, "", 1),
		"webhook key mail": `type = "email"` + "\n" + `secret = "env://X"`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parseNotifiersFrom(t, notifierHCL(body))
			require.Error(t, err)
			for _, leak := range []string{"CANARYPASSWORD", "smtp.example.com", "ops@example.com"} {
				assert.NotContains(t, err.Error(), leak)
			}
		})
	}
}
