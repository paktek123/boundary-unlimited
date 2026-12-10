// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/paktek123/boundary-unlimited/internal/daemon/worker/proxy"
	"github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// fakeDecrypt stands in for the worker DecryptFn in tests. The "ciphertext" is
// the plain proto encoding, which is test-only and never used in production.
func fakeDecrypt(_ context.Context, from []byte, to proto.Message) error {
	return proto.Unmarshal(from, to)
}

const (
	testInjectedUser = "svc-test-user"
	testInjectedPass = "test-only-password-1234"
)

func injectedPayload(t *testing.T, u, p string) []byte {
	t.Helper()
	b, err := proto.Marshal(&services.SshInjectedCredential{Username: u, Password: p})
	require.NoError(t, err)
	return b
}

func TestDecodeSessionInput_InjectedCredential(t *testing.T) {
	ctx := context.Background()
	t.Run("absent credential leaves the session without injection", func(t *testing.T) {
		cfg, _, err := DecodeSessionInput(ctx, fakeDecrypt, mustAny(t, validInput(t)))
		require.NoError(t, err)
		assert.Empty(t, cfg.Credential.Username)
		assert.Empty(t, cfg.Credential.Password)
	})
	t.Run("decryptable credential is installed", func(t *testing.T) {
		in := validInput(t)
		in.InjectedCredential = injectedPayload(t, testInjectedUser, testInjectedPass)
		cfg, _, err := DecodeSessionInput(ctx, fakeDecrypt, mustAny(t, in))
		require.NoError(t, err)
		assert.Equal(t, testInjectedUser, cfg.Credential.Username)
		assert.Equal(t, testInjectedPass, cfg.Credential.Password)
	})
	for _, tc := range []struct {
		name    string
		payload func(t *testing.T) []byte
		df      proxy.DecryptFn
	}{
		{"no decrypt function", func(t *testing.T) []byte { return injectedPayload(t, testInjectedUser, testInjectedPass) }, nil},
		{"decrypt fails", func(t *testing.T) []byte { return []byte("not-a-proto") }, fakeDecrypt},
		{"decrypt returns an error", func(t *testing.T) []byte { return []byte("x") }, func(context.Context, []byte, proto.Message) error {
			return errors.New("boom " + testInjectedPass)
		}},
		{"empty username", func(t *testing.T) []byte { return injectedPayload(t, "", testInjectedPass) }, fakeDecrypt},
		{"empty password", func(t *testing.T) []byte { return injectedPayload(t, testInjectedUser, "") }, fakeDecrypt},
		{"oversized payload", func(t *testing.T) []byte { return make([]byte, maxInjectedCredentialLength+1) }, fakeDecrypt},
		{"oversized field", func(t *testing.T) []byte {
			return injectedPayload(t, strings.Repeat("u", maxInjectedCredentialFieldLength+1), testInjectedPass)
		}, fakeDecrypt},
	} {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			in := validInput(t)
			in.InjectedCredential = tc.payload(t)
			cfg, _, err := DecodeSessionInput(ctx, tc.df, mustAny(t, in))
			require.Error(t, err)
			assert.Empty(t, cfg.Credential.Password)
			// Errors are fixed reasons and never echo the secret values.
			assert.NotContains(t, err.Error(), testInjectedPass)
			assert.NotContains(t, err.Error(), testInjectedUser)
		})
	}
}
