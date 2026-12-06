// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/hashicorp/boundary/internal/daemon/worker/proxy"
	"github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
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

// testRSAPrivateKeyPEM returns a throwaway RSA private key generated at test
// time. It is never used outside tests.
func testRSAPrivateKeyPEM(t *testing.T, bits int) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	return pem.EncodeToMemory(block)
}

// testPrivateKeyPEM returns a throwaway ed25519 private key generated at test
// time, optionally encrypted with passphrase. It is never used outside tests.
func testPrivateKeyPEM(t *testing.T, passphrase string) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	require.NoError(t, err)
	return pem.EncodeToMemory(block)
}

func TestDecodeSessionInput_InjectedPrivateKey(t *testing.T) {
	ctx := context.Background()
	const passphrase = "test-only-passphrase"
	marshal := func(t *testing.T, c *services.SshInjectedCredential) []byte {
		t.Helper()
		b, err := proto.Marshal(c)
		require.NoError(t, err)
		return b
	}
	t.Run("unencrypted private key is installed", func(t *testing.T) {
		key := testPrivateKeyPEM(t, "")
		in := validInput(t)
		in.InjectedCredential = marshal(t, &services.SshInjectedCredential{Username: testInjectedUser, PrivateKey: key})
		cfg, _, err := DecodeSessionInput(ctx, fakeDecrypt, mustAny(t, in))
		require.NoError(t, err)
		assert.Equal(t, testInjectedUser, cfg.Credential.Username)
		assert.Equal(t, key, cfg.Credential.PrivateKey)
		assert.Empty(t, cfg.Credential.Password)
	})
	t.Run("rsa 2048 private key is installed", func(t *testing.T) {
		key := testRSAPrivateKeyPEM(t, 2048)
		in := validInput(t)
		in.InjectedCredential = marshal(t, &services.SshInjectedCredential{Username: testInjectedUser, PrivateKey: key})
		cfg, _, err := DecodeSessionInput(ctx, fakeDecrypt, mustAny(t, in))
		require.NoError(t, err)
		assert.Equal(t, key, cfg.Credential.PrivateKey)
	})
	t.Run("passphrase protected key with passphrase is installed", func(t *testing.T) {
		key := testPrivateKeyPEM(t, passphrase)
		in := validInput(t)
		in.InjectedCredential = marshal(t, &services.SshInjectedCredential{Username: testInjectedUser, PrivateKey: key, Passphrase: []byte(passphrase)})
		cfg, _, err := DecodeSessionInput(ctx, fakeDecrypt, mustAny(t, in))
		require.NoError(t, err)
		assert.Equal(t, []byte(passphrase), cfg.Credential.Passphrase)
	})
	for _, tc := range []struct {
		name     string
		c        *services.SshInjectedCredential
		unusable bool
	}{
		{"passphrase without key", &services.SshInjectedCredential{Username: testInjectedUser, Passphrase: []byte(passphrase)}, false},
		{"wrong passphrase for encrypted key", &services.SshInjectedCredential{Username: testInjectedUser, PrivateKey: testPrivateKeyPEM(t, passphrase), Passphrase: []byte("wrong-passphrase")}, true},
		{"unparseable private key", &services.SshInjectedCredential{Username: testInjectedUser, PrivateKey: []byte("not a key " + testInjectedPass)}, true},
		{"no password and no key", &services.SshInjectedCredential{Username: testInjectedUser}, false},
		{"private key over the key bound", &services.SshInjectedCredential{Username: testInjectedUser, PrivateKey: make([]byte, maxInjectedPrivateKeyLength+1)}, false},
	} {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			in := validInput(t)
			in.InjectedCredential = marshal(t, tc.c)
			_, _, err := DecodeSessionInput(ctx, fakeDecrypt, mustAny(t, in))
			require.Error(t, err)
			assert.NotContains(t, err.Error(), testInjectedPass)
			assert.NotContains(t, err.Error(), passphrase)
			if tc.unusable {
				// The key or passphrase was rejected by the auth method parse, not
				// by an earlier size or shape check.
				assert.Contains(t, err.Error(), "injected credential is unusable")
			}
		})
	}
}
