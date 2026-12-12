// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"testing"

	"github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
)

func testKeyPEM(t *testing.T) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	blk, err := gossh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	return pem.EncodeToMemory(blk)
}

func credPayload(t *testing.T, c *services.SshInjectedCredential) []byte {
	t.Helper()
	b, err := proto.Marshal(c)
	require.NoError(t, err)
	return b
}

func TestDecodeSessionInput_InjectedPrivateKey(t *testing.T) {
	ctx := context.Background()
	key := testKeyPEM(t)

	t.Run("private key with passphrase is installed as a copy", func(t *testing.T) {
		in := validInput(t)
		in.InjectedCredential = credPayload(t, &services.SshInjectedCredential{Username: testInjectedUser, PrivateKey: key, Passphrase: []byte("test-pass")})
		cfg, _, err := DecodeSessionInput(ctx, fakeDecrypt, mustAny(t, in))
		require.NoError(t, err)
		assert.Equal(t, testInjectedUser, cfg.Credential.Username)
		assert.Empty(t, cfg.Credential.Password)
		assert.Equal(t, key, cfg.Credential.PrivateKey)
		assert.Equal(t, []byte("test-pass"), cfg.Credential.Passphrase)
	})
	t.Run("private key alone is installed", func(t *testing.T) {
		in := validInput(t)
		in.InjectedCredential = credPayload(t, &services.SshInjectedCredential{Username: testInjectedUser, PrivateKey: key})
		cfg, _, err := DecodeSessionInput(ctx, fakeDecrypt, mustAny(t, in))
		require.NoError(t, err)
		assert.Equal(t, key, cfg.Credential.PrivateKey)
		assert.Empty(t, cfg.Credential.Passphrase)
	})
	for name, c := range map[string]*services.SshInjectedCredential{
		"password and key":         {Username: testInjectedUser, Password: testInjectedPass, PrivateKey: key},
		"passphrase without key":   {Username: testInjectedUser, Password: testInjectedPass, Passphrase: []byte("test-pass")},
		"key without username":     {PrivateKey: key},
		"oversized key":            {Username: testInjectedUser, PrivateKey: make([]byte, maxInjectedPrivateKeyLength+1)},
		"oversized passphrase":     {Username: testInjectedUser, PrivateKey: key, Passphrase: make([]byte, maxInjectedCredentialFieldLength+1)},
		"neither password nor key": {Username: testInjectedUser},
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			in := validInput(t)
			in.InjectedCredential = credPayload(t, c)
			cfg, _, err := DecodeSessionInput(ctx, fakeDecrypt, mustAny(t, in))
			require.Error(t, err)
			assert.Empty(t, cfg.Credential.PrivateKey)
			assert.NotContains(t, err.Error(), testInjectedPass)
			assert.NotContains(t, err.Error(), "OPENSSH PRIVATE KEY")
		})
	}
}
