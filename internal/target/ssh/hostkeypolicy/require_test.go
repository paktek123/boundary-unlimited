// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package hostkeypolicy

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRequireForFeatures(t *testing.T) {
	t.Parallel()
	key := edKey(t)
	ca := edKey(t)
	const canary = "ssh-ed25519 CANARYKEYMATERIAL"
	tooMany := make([]string, MaxHostKeys)
	for i := range tooMany {
		tooMany[i] = edKey(t)
	}
	tests := []struct {
		name     string
		features bool
		keys     []string
		cas      []string
		wantErr  bool
	}{
		{"features on, key only", true, []string{key}, nil, false},
		{"features on, ca only", true, nil, []string{ca}, false},
		{"features on, key and ca", true, []string{key}, []string{ca}, false},
		{"features on, empty policy", true, nil, nil, true},
		{"features on, empty slices", true, []string{}, []string{}, true},
		{"features on, invalid key", true, []string{canary}, nil, true},
		{"features on, invalid ca", true, []string{key}, []string{canary}, true},
		{"features on, duplicate keys", true, []string{key, key}, nil, true},
		{"features on, duplicate cas", true, nil, []string{ca, ca}, true},
		{"features on, keys plus ca exceed the bound", true, tooMany, []string{ca}, true},
		{"features off, empty policy is optional", false, nil, nil, false},
		{"features off, valid policy accepted", false, []string{key}, nil, false},
		{"features off, invalid policy still refused", false, []string{canary}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := RequireForFeatures(tt.features, tt.keys, tt.cas)
			if !tt.wantErr {
				assert.NoError(t, err)
				return
			}
			assert.Error(t, err)
			assert.NotContains(t, fmt.Sprint(err), "CANARYKEYMATERIAL")
		})
	}
}
