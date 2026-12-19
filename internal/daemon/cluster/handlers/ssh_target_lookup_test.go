// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	stderrors "errors"
	"testing"
	"time"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh"
	sshStore "github.com/paktek123/hadd/internal/target/ssh/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type lookupSource struct{ p credential.Purpose }

func (s lookupSource) CredentialStoreId() string             { return "cs_1" }
func (s lookupSource) Id() string                            { return "cl_1" }
func (s lookupSource) CredentialPurpose() credential.Purpose { return s.p }
func (s lookupSource) TargetId() string                      { return "tssh_1234567890" }
func (s lookupSource) Type() target.CredentialSourceType     { return target.LibraryCredentialSourceType }

func lookupTarget(recording bool, keys string) *ssh.Target {
	tg := &ssh.Target{Target: &sshStore.Target{}}
	tg.PublicId = "tssh_1234567890"
	tg.EnableSessionRecording = recording
	tg.SetStoredHostKeyPolicy(keys, "")
	return tg
}

func TestNewSshTargetLookup(t *testing.T) {
	ctx := context.Background()
	exp := time.Now().Add(time.Hour)
	key := fakeHostKey(t)
	src := func(tg target.Target, srcs []target.CredentialSource, err error) SshTargetSource {
		return func(context.Context, string) (target.Target, []target.CredentialSource, string, time.Time, error) {
			return tg, srcs, "10.0.0.1:22", exp, err
		}
	}

	t.Run("typed nil ssh target is refused", func(t *testing.T) {
		var tg *ssh.Target
		_, err := NewSshTargetLookup(src(tg, nil, nil)).LookupSshTarget(ctx, "s_1")
		require.Error(t, err)
	})
	t.Run("empty upstream address is refused", func(t *testing.T) {
		empty := func(context.Context, string) (target.Target, []target.CredentialSource, string, time.Time, error) {
			return lookupTarget(true, key), nil, "", exp, nil
		}
		_, err := NewSshTargetLookup(empty).LookupSshTarget(ctx, "s_1")
		require.Error(t, err)
	})
	t.Run("recording target reports state from the stored target", func(t *testing.T) {
		info, err := NewSshTargetLookup(src(lookupTarget(true, key), nil, nil)).LookupSshTarget(ctx, "s_1")
		require.NoError(t, err)
		assert.Equal(t, "tssh_1234567890", info.TargetId)
		assert.Equal(t, "10.0.0.1:22", info.UpstreamAddress)
		assert.Equal(t, SshFeaturesEnabled, info.Features)
		assert.True(t, info.RecordingEnabled)
		assert.Equal(t, []string{key}, info.PinnedHostKeys)
		assert.True(t, info.Expiration.Equal(exp))
	})
	t.Run("brokered only is features disabled", func(t *testing.T) {
		info, err := NewSshTargetLookup(src(lookupTarget(false, ""), []target.CredentialSource{lookupSource{credential.BrokeredPurpose}}, nil)).LookupSshTarget(ctx, "s_1")
		require.NoError(t, err)
		assert.Equal(t, SshFeaturesDisabled, info.Features)
		assert.False(t, info.RecordingEnabled)
	})
	t.Run("injection with no stored policy is enabled with an empty policy", func(t *testing.T) {
		info, err := NewSshTargetLookup(src(lookupTarget(false, ""), []target.CredentialSource{lookupSource{credential.InjectedApplicationPurpose}}, nil)).LookupSshTarget(ctx, "s_1")
		require.NoError(t, err)
		assert.Equal(t, SshFeaturesEnabled, info.Features)
		assert.Empty(t, info.PinnedHostKeys)
	})
	t.Run("refusals use a fixed text", func(t *testing.T) {
		cases := map[string]SshTargetLookup{
			"nil source":   NewSshTargetLookup(nil),
			"source error": NewSshTargetLookup(src(nil, nil, stderrors.New("db down "+key))),
			"nil target":   NewSshTargetLookup(src(nil, nil, nil)),
			"not ssh":      NewSshTargetLookup(src(nonSshTarget{}, nil, nil)),
		}
		for name, l := range cases {
			_, err := l.LookupSshTarget(ctx, "s_1")
			require.Error(t, err, name)
			assert.NotContains(t, err.Error(), "db down", name)
			assert.NotContains(t, err.Error(), key, name)
		}
		_, err := NewSshTargetLookup(src(lookupTarget(true, key), nil, nil)).LookupSshTarget(ctx, "")
		assert.Error(t, err)
	})
}

// nonSshTarget is a target of another type.
type nonSshTarget struct{ target.Target }

func (nonSshTarget) GetType() globals.Subtype { return globals.Subtype("tcp") }
func (nonSshTarget) GetPublicId() string      { return "ttcp_1234567890" }
