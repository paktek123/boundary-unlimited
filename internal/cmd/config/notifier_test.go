// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"testing"

	"github.com/hashicorp/boundary/internal/notify/sender"
	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"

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
	base := `type = "slack"` + "\n" + `url = "` + canaryURL + `"` + "\n" + `secret = "env://X"` + "\n"

	t.Run("valid list is passed to the destination", func(t *testing.T) {
		dests, err := parseNotifiersFrom(t, notifierHCL(base+`events = ["requested", "approved"]`))
		require.NoError(t, err)
		require.Len(t, dests, 1)
		assert.Equal(t, []string{"requested", "approved"}, dests[0].Kinds)
	})
	t.Run("omitted means all kinds", func(t *testing.T) {
		dests, err := parseNotifiersFrom(t, notifierHCL(base))
		require.NoError(t, err)
		assert.Empty(t, dests[0].Kinds)
	})
	for name, ev := range map[string]string{
		"unknown kind":  `events = ["requested", "bogus"]`,
		"duplicate":     `events = ["approved", "approved"]`,
		"empty string":  `events = [""]`,
		"empty list":    `events = []`,
		"not a list":    `events = 5`,
		"wrong element": `events = [1]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseNotifiersFrom(t, notifierHCL(base+ev))
			require.Error(t, err)
			for _, leak := range []string{"CANARYPATH", "env://X"} {
				assert.NotContains(t, err.Error(), leak)
			}
		})
	}
}
