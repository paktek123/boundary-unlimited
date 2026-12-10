// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"testing"
	"time"

	"github.com/paktek123/boundary-unlimited/internal/accessrequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewAccessRequestPolicy(t *testing.T) {
	cases := []struct {
		name    string
		enabled bool
		maxTTL  time.Duration
		want    accessrequest.ApprovalPolicy
		wantOK  bool
		wantErr bool
	}{
		{name: "disabled builds nothing", enabled: false, maxTTL: time.Hour, wantOK: false},
		{name: "enabled valid", enabled: true, maxTTL: time.Hour, want: accessrequest.ApprovalPolicy{MaxTTL: time.Hour}, wantOK: true},
		{name: "enabled zero ttl", enabled: true, maxTTL: 0, wantErr: true},
		{name: "enabled negative ttl", enabled: true, maxTTL: -time.Second, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, err := newAccessRequestPolicy(tc.enabled, tc.maxTTL)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}
