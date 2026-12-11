// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"errors"
	"strings"
	"testing"

	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const kindMask = services.SessionRuleSet_Kind(1)

// fakeCompiler accepts any non-empty source that does not contain "bad" and
// returns the source as the compiled form with a fixed fake hash.
func fakeCompiler(kind services.SessionRuleSet_Kind, source []byte) ([]byte, string, error) {
	if strings.Contains(string(source), "bad") {
		return nil, "", errors.New("does not compile: " + string(source))
	}
	return append([]byte("c:"), source...), "h_fake_" + string(rune('0'+kind)), nil
}

func TestGetWithoutSnapshotFailsClosed(t *testing.T) {
	h, err := NewHolder(fakeCompiler)
	require.NoError(t, err)
	_, err = h.Get(kindMask)
	assert.ErrorIs(t, err, ErrNoSnapshot)
}

func TestNewHolderRequiresCompiler(t *testing.T) {
	_, err := NewHolder(nil)
	assert.ErrorIs(t, err, ErrNoCompiler)
}

func TestReloadThenGet(t *testing.T) {
	h, err := NewHolder(fakeCompiler)
	require.NoError(t, err)
	require.NoError(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{kindMask: []byte("mask-rules")}))
	s, err := h.Get(kindMask)
	require.NoError(t, err)
	assert.Equal(t, "c:mask-rules", string(s.Compiled))
	assert.Equal(t, kindMask, s.Kind)
	assert.NotEmpty(t, s.Hash)

	// An absent kind still fails closed.
	_, err = h.Get(services.SessionRuleSet_Kind(2))
	assert.ErrorIs(t, err, ErrNoSnapshot)
}

func TestInvalidReloadKeepsPreviousSnapshot(t *testing.T) {
	h, err := NewHolder(fakeCompiler)
	require.NoError(t, err)
	require.NoError(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{kindMask: []byte("good")}))

	err = h.Reload(map[services.SessionRuleSet_Kind][]byte{kindMask: []byte("bad-source")})
	assert.ErrorIs(t, err, ErrReloadRefused)
	assert.NotContains(t, err.Error(), "bad-source", "reload errors must not echo sources")

	s, err := h.Get(kindMask)
	require.NoError(t, err)
	assert.Equal(t, "c:good", string(s.Compiled))
}

func TestEmptySourceRefusedAndKeepsPrevious(t *testing.T) {
	h, err := NewHolder(fakeCompiler)
	require.NoError(t, err)
	require.NoError(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{kindMask: []byte("good")}))
	assert.ErrorIs(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{kindMask: nil}), ErrReloadRefused)
	_, err = h.Get(kindMask)
	assert.NoError(t, err)
}

func TestEmptyReloadRefusedAndKeepsPrevious(t *testing.T) {
	h, err := NewHolder(fakeCompiler)
	require.NoError(t, err)
	require.NoError(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{kindMask: []byte("good")}))
	assert.ErrorIs(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{}), ErrReloadRefused)
	_, err = h.Get(kindMask)
	require.NoError(t, err, "previous snapshot must still be served")
}

func TestGetReturnsCopies(t *testing.T) {
	h, err := NewHolder(fakeCompiler)
	require.NoError(t, err)
	require.NoError(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{kindMask: []byte("good")}))
	s, err := h.Get(kindMask)
	require.NoError(t, err)
	s.Compiled[0] = 'X'
	again, err := h.Get(kindMask)
	require.NoError(t, err)
	assert.Equal(t, "c:good", string(again.Compiled))
}
