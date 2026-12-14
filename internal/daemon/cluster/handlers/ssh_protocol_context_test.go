// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	stderrors "errors"
	"strings"
	"testing"
	"time"

	pbs "github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

type fakeSshLookup struct {
	info SshTargetInfo
	err  error
	got  string
}

func (f *fakeSshLookup) LookupSshTarget(_ context.Context, sid string) (SshTargetInfo, error) {
	f.got = sid
	return f.info, f.err
}

func fakeHostKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	spk, err := gossh.NewPublicKey(pub)
	require.NoError(t, err)
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(spk)))
}

func validSshInfo(t *testing.T) SshTargetInfo {
	return SshTargetInfo{
		TargetId: "tssh_1234567890", UpstreamAddress: "10.0.0.1:22",
		Features: SshFeaturesEnabled, RecordingEnabled: true,
		PinnedHostKeys: []string{fakeHostKey(t)}, Expiration: time.Now().Add(time.Hour),
	}
}

func callSshHook(t *testing.T, l SshTargetLookup, req *pbs.AuthorizeConnectionRequest) (*pbs.SshSessionInput, error) {
	t.Helper()
	pc, err := NewSshProtocolContext(l)(context.Background(), nil, nil, nil, req, nil, "sc_1234567890", nil)
	if err != nil || pc == nil {
		return nil, err
	}
	in := &pbs.SshSessionInput{}
	require.NoError(t, pc.UnmarshalTo(in))
	return in, nil
}

func TestNewSshProtocolContext(t *testing.T) {
	req := &pbs.AuthorizeConnectionRequest{SessionId: "s_1234567890"}

	t.Run("stored policy is encoded and the connection id is the one just created", func(t *testing.T) {
		l := &fakeSshLookup{info: validSshInfo(t)}
		in, err := callSshHook(t, l, req)
		require.NoError(t, err)
		require.NotNil(t, in)
		assert.Equal(t, "s_1234567890", l.got)
		assert.Equal(t, "s_1234567890", in.GetSessionId())
		assert.Equal(t, "sc_1234567890", in.GetConnectionId())
		assert.Equal(t, l.info.PinnedHostKeys, in.GetPinnedHostKeys())
		assert.True(t, in.GetRecordingEnabled())
	})
	t.Run("policy comes from the lookup, not the request", func(t *testing.T) {
		l := &fakeSshLookup{info: validSshInfo(t)}
		in, err := callSshHook(t, l, &pbs.AuthorizeConnectionRequest{SessionId: "s_1234567890"})
		require.NoError(t, err)
		assert.Equal(t, l.info.PinnedHostKeys, in.GetPinnedHostKeys())
	})
	t.Run("features explicitly off leave the response unchanged", func(t *testing.T) {
		info := validSshInfo(t)
		info.Features = SshFeaturesDisabled
		info.RecordingEnabled = false
		info.PinnedHostKeys = nil
		in, err := callSshHook(t, &fakeSshLookup{info: info}, req)
		require.NoError(t, err)
		assert.Nil(t, in)
	})
	const canary = "ssh-ed25519 CANARYKEYMATERIAL"
	for name, mod := range map[string]func(*SshTargetInfo){
		"empty policy":                  func(i *SshTargetInfo) { i.PinnedHostKeys = nil },
		"invalid policy":                func(i *SshTargetInfo) { i.PinnedHostKeys = []string{canary} },
		"unknown features":              func(i *SshTargetInfo) { i.Features = SshFeaturesUnknown; i.PinnedHostKeys = nil },
		"missing target id":             func(i *SshTargetInfo) { i.TargetId = "" },
		"features off but recording on": func(i *SshTargetInfo) { i.Features = SshFeaturesDisabled; i.PinnedHostKeys = nil },
	} {
		t.Run("refuses: "+name, func(t *testing.T) {
			info := validSshInfo(t)
			mod(&info)
			_, err := callSshHook(t, &fakeSshLookup{info: info}, req)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "CANARY")
			assert.NotContains(t, err.Error(), "ssh-ed25519")
		})
	}
	t.Run("refuses on lookup error, nil lookup, missing session id", func(t *testing.T) {
		_, err := callSshHook(t, &fakeSshLookup{err: stderrors.New("boom ssh-ed25519 SECRET")}, req)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "SECRET")
		_, err = callSshHook(t, nil, req)
		require.Error(t, err)
		_, err = callSshHook(t, &fakeSshLookup{info: validSshInfo(t)}, &pbs.AuthorizeConnectionRequest{})
		require.Error(t, err)
	})
}
