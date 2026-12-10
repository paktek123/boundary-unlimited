// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"testing"
	"time"

	"github.com/paktek123/boundary-unlimited/internal/cmd/config"
	"github.com/stretchr/testify/assert"
)

// TestBuildAccessRequestServerFailsClosed checks that the access-request API
// stays unregistered (nil) unless the stanza is present, enabled and valid.
func TestBuildAccessRequestServerFailsClosed(t *testing.T) {
	cases := map[string]*config.AccessRequestsConfig{
		"stanza absent":     nil,
		"stanza disabled":   {Enabled: false, MaxTTL: time.Hour},
		"enabled, zero ttl": {Enabled: true, MaxTTL: 0},
		"enabled, negative": {Enabled: true, MaxTTL: -time.Second},
	}
	for name, ar := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Nil(t, buildAccessRequestServer(context.Background(), nil, nil, ar, nil))
		})
	}
}
