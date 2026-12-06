// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"
	"time"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseAccessRequests(t *testing.T) {
	cases := []struct {
		name    string
		hcl     string
		want    *AccessRequestsConfig
		wantErr bool
	}{
		{name: "absent", hcl: `listener "tcp" {}`, want: nil},
		{name: "empty block is disabled", hcl: `access_requests {}`, want: &AccessRequestsConfig{}},
		{name: "disabled with ttl", hcl: `access_requests { enabled = false max_ttl = "1h" }`, want: &AccessRequestsConfig{MaxTTL: time.Hour}},
		{name: "enabled valid", hcl: `access_requests { enabled = true max_ttl = "30m" }`, want: &AccessRequestsConfig{Enabled: true, MaxTTL: 30 * time.Minute}},
		{name: "enabled without max_ttl", hcl: `access_requests { enabled = true }`, wantErr: true},
		{name: "zero max_ttl", hcl: `access_requests { enabled = true max_ttl = "0s" }`, wantErr: true},
		{name: "negative max_ttl", hcl: `access_requests { max_ttl = "-1s" }`, wantErr: true},
		{name: "max_ttl at the 7 day ceiling", hcl: `access_requests { enabled = true max_ttl = "168h" }`, want: &AccessRequestsConfig{Enabled: true, MaxTTL: 168 * time.Hour}},
		{name: "max_ttl just over the 7 day ceiling", hcl: `access_requests { enabled = true max_ttl = "168h1s" }`, wantErr: true},
		{name: "max_ttl one year is refused, not clamped", hcl: `access_requests { enabled = true max_ttl = "8760h" }`, wantErr: true},
		{name: "bad duration", hcl: `access_requests { enabled = true max_ttl = "soon" }`, wantErr: true},
		{name: "unknown key", hcl: `access_requests { enabled = true max_ttl = "1h" bogus = 1 }`, wantErr: true},
		{name: "default_ttl not yet supported", hcl: `access_requests { enabled = true max_ttl = "1h" default_ttl = "10m" }`, wantErr: true},
		{name: "require_justification not yet supported", hcl: `access_requests { enabled = true max_ttl = "1h" require_justification = true }`, wantErr: true},
		{name: "two blocks", hcl: `access_requests {}
access_requests {}`, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj, err := hcl.Parse(tc.hcl)
			require.NoError(t, err)
			list, ok := obj.Node.(*ast.ObjectList)
			require.True(t, ok)
			got, err := parseAccessRequests(list)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
