// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package event

import (
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validOTLPConfig() *OTLPSinkTypeConfig {
	return &OTLPSinkTypeConfig{
		URL:     "https://collector.example.com:4318",
		Headers: map[string]string{"Authorization": "env://FAKE_OTLP_TOKEN"},
	}
}

func TestOTLPSinkTypeConfig_Validate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		mutate  func(c *OTLPSinkTypeConfig)
		wantErr bool
	}{
		{name: "valid", mutate: func(*OTLPSinkTypeConfig) {}},
		{name: "valid with file ref, batch and timeout", mutate: func(c *OTLPSinkTypeConfig) {
			c.Headers["X-Key"] = "file://" + filepath.Join(string(filepath.Separator), "etc", "fake", "otlp.key")
			c.BatchSize = 100
			c.Timeout = "10s"
			c.DeliveryGuarantee = string(BestEffort)
		}},
		{name: "plain http refused", mutate: func(c *OTLPSinkTypeConfig) { c.URL = "http://collector.example.com" }, wantErr: true},
		{name: "userinfo refused", mutate: func(c *OTLPSinkTypeConfig) { c.URL = "https://user:pass@collector.example.com" }, wantErr: true},
		{name: "empty url refused", mutate: func(c *OTLPSinkTypeConfig) { c.URL = "" }, wantErr: true},
		{name: "fragment refused", mutate: func(c *OTLPSinkTypeConfig) { c.URL = "https://collector.example.com#x" }, wantErr: true},
		{name: "inline header value refused", mutate: func(c *OTLPSinkTypeConfig) { c.Headers["Authorization"] = "Bearer fakevalue" }, wantErr: true},
		{name: "bad header name refused", mutate: func(c *OTLPSinkTypeConfig) { c.Headers["Bad Name"] = "env://FAKE_OTLP_TOKEN" }, wantErr: true},
		{name: "too many headers refused", mutate: func(c *OTLPSinkTypeConfig) {
			for i := 0; i < otlpMaxHeaders; i++ {
				c.Headers["X-H"+strings.Repeat("a", i)] = "env://FAKE_OTLP_TOKEN"
			}
		}, wantErr: true},
		{name: "oversized header reference refused", mutate: func(c *OTLPSinkTypeConfig) {
			c.Headers["X-Big"] = "env://" + strings.Repeat("A", otlpMaxSecretRefLen)
		}, wantErr: true},
		{name: "batch size too large refused", mutate: func(c *OTLPSinkTypeConfig) { c.BatchSize = otlpMaxBatchSize + 1 }, wantErr: true},
		{name: "negative batch size refused", mutate: func(c *OTLPSinkTypeConfig) { c.BatchSize = -1 }, wantErr: true},
		{name: "timeout out of range refused", mutate: func(c *OTLPSinkTypeConfig) { c.Timeout = "1ms" }, wantErr: true},
		{name: "unparseable timeout refused", mutate: func(c *OTLPSinkTypeConfig) { c.Timeout = "soon" }, wantErr: true},
		{name: "enforced delivery refused", mutate: func(c *OTLPSinkTypeConfig) { c.DeliveryGuarantee = string(Enforced) }, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := validOTLPConfig()
			tc.mutate(c)
			err := c.Validate()
			if tc.wantErr {
				require.Error(t, err)
				assert.ErrorIs(t, err, ErrInvalidParameter)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestOTLPSinkTypeConfig_NilRefused(t *testing.T) {
	t.Parallel()
	var c *OTLPSinkTypeConfig
	assert.ErrorIs(t, c.Validate(), ErrInvalidParameter)
}

func TestSinkConfig_OTLPRequiresDeliveryFactory(t *testing.T) {
	valid := &SinkConfig{
		Name:       "otlp-sink",
		EventTypes: []Type{AuditType},
		Format:     JSONSinkFormat,
		Type:       OTLPSink,
		OTLPConfig: validOTLPConfig(),
	}

	// Without a registered delivery factory a valid otlp sink is refused.
	RegisterNetworkSinkFactory(nil)
	err := valid.Validate()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNetworkSinkNotSupported)

	// With a factory registered it is accepted.
	RegisterNetworkSinkFactory(func(*SinkConfig) (io.Writer, error) { return io.Discard, nil })
	t.Cleanup(func() { RegisterNetworkSinkFactory(nil) })
	require.NoError(t, valid.Validate())

	// A broken otlp block is reported as invalid.
	broken := *valid
	broken.OTLPConfig = validOTLPConfig()
	broken.OTLPConfig.URL = "http://collector.example.com"
	err = broken.Validate()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidParameter)
	assert.NotErrorIs(t, err, ErrNetworkSinkNotSupported)

	missing := *valid
	missing.OTLPConfig = nil
	assert.ErrorIs(t, missing.Validate(), ErrInvalidParameter)

	twoBlocks := *valid
	twoBlocks.HTTPConfig = &HTTPSinkTypeConfig{}
	assert.ErrorIs(t, twoBlocks.Validate(), ErrInvalidParameter)
}

func TestOTLPSinkType_Valid(t *testing.T) {
	t.Parallel()
	assert.NoError(t, OTLPSink.Validate())
}

func TestOTLPSinkTypeConfig_Redacts(t *testing.T) {
	t.Parallel()
	c := validOTLPConfig()
	for _, out := range []string{c.String(), c.GoString()} {
		assert.NotContains(t, out, "collector.example.com")
		assert.NotContains(t, out, "FAKE_OTLP_TOKEN")
		assert.Contains(t, out, "redacted")
	}
}

// TestOTLPSinkTypeConfig_NoLeak checks that neither the URL path nor an inline
// header value reaches an error message, even when validation fails.
func TestOTLPSinkTypeConfig_NoLeak(t *testing.T) {
	t.Parallel()
	const pathCanary = "CANARYPATH"
	const secretCanary = "CANARYSECRET0123456789"
	tests := []struct {
		name   string
		mutate func(c *OTLPSinkTypeConfig)
	}{
		{"userinfo with path", func(c *OTLPSinkTypeConfig) {
			c.URL = "https://user@collector.example.com/" + pathCanary
		}},
		{"fragment with path", func(c *OTLPSinkTypeConfig) {
			c.URL = "https://collector.example.com/x#" + pathCanary
		}},
		{"inline header value", func(c *OTLPSinkTypeConfig) {
			c.URL = "https://collector.example.com/" + pathCanary
			c.Headers = map[string]string{"Authorization": secretCanary}
		}},
		{"header reference too long", func(c *OTLPSinkTypeConfig) {
			c.URL = "https://collector.example.com/" + pathCanary
			c.Headers = map[string]string{"Authorization": "env://" + strings.Repeat("A", otlpMaxSecretRefLen+1) + secretCanary}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := validOTLPConfig()
			tc.mutate(c)
			err := c.Validate()
			require.Error(t, err)
			assert.NotContains(t, err.Error(), pathCanary)
			assert.NotContains(t, err.Error(), secretCanary)
		})
	}
}
