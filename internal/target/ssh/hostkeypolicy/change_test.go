// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package hostkeypolicy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewChange(t *testing.T) {
	a, b, ca := edKey(t), edKey(t), edKey(t)

	t.Run("create emits fingerprints", func(t *testing.T) {
		c, changed, err := NewChange("tssh_1234567890", nil, nil, []string{a}, nil)
		require.NoError(t, err)
		require.True(t, changed)
		assert.Equal(t, "tssh_1234567890", c.TargetID)
		assert.Empty(t, c.PreviousKeys)
		require.Len(t, c.NewKeys, 1)
		assert.True(t, strings.HasPrefix(c.NewKeys[0], "SHA256:"))
	})
	t.Run("update emits previous and new", func(t *testing.T) {
		c, changed, err := NewChange("tssh_1234567890", []string{a}, nil, []string{b}, []string{ca})
		require.NoError(t, err)
		require.True(t, changed)
		assert.Len(t, c.PreviousKeys, 1)
		assert.Len(t, c.NewKeys, 1)
		assert.NotEqual(t, c.PreviousKeys, c.NewKeys)
		assert.Len(t, c.NewCAs, 1)
	})
	t.Run("clear emits", func(t *testing.T) {
		c, changed, err := NewChange("tssh_1234567890", []string{a}, []string{ca}, nil, nil)
		require.NoError(t, err)
		require.True(t, changed)
		assert.Empty(t, c.NewKeys)
		assert.Empty(t, c.NewCAs)
	})
	t.Run("unchanged emits nothing, order and comments ignored", func(t *testing.T) {
		c, changed, err := NewChange("tssh_1234567890", []string{a, b}, nil, []string{b + " other-comment", a}, nil)
		require.NoError(t, err)
		assert.False(t, changed)
		assert.Nil(t, c)
	})
	t.Run("missing target id refused", func(t *testing.T) {
		_, _, err := NewChange("", nil, nil, []string{a}, nil)
		require.Error(t, err)
	})
	t.Run("invalid entry refused without echoing it", func(t *testing.T) {
		_, _, err := NewChange("tssh_1234567890", nil, nil, []string{"ssh-ed25519 SECRETBODYCANARY"}, nil)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "SECRETBODYCANARY")
	})
}

func TestChange_CarriesNoKeyMaterialOrComment(t *testing.T) {
	a := edKey(t)
	body := strings.Fields(a)[1]
	c, changed, err := NewChange("tssh_1234567890", nil, nil, []string{a + " CANARYCOMMENT"}, nil)
	require.NoError(t, err)
	require.True(t, changed)
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), body)
	assert.NotContains(t, string(raw), "CANARYCOMMENT")
	// The guarantee rests on the value being a fingerprint, not on redaction.
	require.Len(t, c.NewKeys, 1)
	assert.True(t, strings.HasPrefix(c.NewKeys[0], "SHA256:"), c.NewKeys[0])
	assert.NotContains(t, c.NewKeys[0], "CANARYCOMMENT")
}
