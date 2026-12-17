// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"testing"

	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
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

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// TestDecodeInjectedCredential_ClearsKeyMaterial checks that the decoded
// message does not keep the private key or passphrase, whether the credential
// is accepted or refused. The decrypt function keeps a reference to the message
// it fills so the test can look at it afterwards.
func TestDecodeInjectedCredential_ClearsKeyMaterial(t *testing.T) {
	ctx := context.Background()
	key := testKeyPEM(t)

	for name, tc := range map[string]struct {
		cred    *services.SshInjectedCredential
		wantErr bool
	}{
		"accepted key and passphrase": {cred: &services.SshInjectedCredential{Username: testInjectedUser, PrivateKey: key, Passphrase: []byte("test-pass")}},
		"refused password and key":    {cred: &services.SshInjectedCredential{Username: testInjectedUser, Password: testInjectedPass, PrivateKey: key, Passphrase: []byte("test-pass")}, wantErr: true},
		"refused no username":         {cred: &services.SshInjectedCredential{PrivateKey: key, Passphrase: []byte("test-pass")}, wantErr: true},
		"refused oversized key":       {cred: &services.SshInjectedCredential{Username: testInjectedUser, PrivateKey: make([]byte, maxInjectedPrivateKeyLength+1)}, wantErr: true},
		"refused passphrase only":     {cred: &services.SshInjectedCredential{Username: testInjectedUser, Password: testInjectedPass, Passphrase: []byte("test-pass")}, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			var decoded *services.SshInjectedCredential
			df := func(ctx context.Context, from []byte, to proto.Message) error {
				if err := fakeDecrypt(ctx, from, to); err != nil {
					return err
				}
				decoded = to.(*services.SshInjectedCredential)
				return nil
			}
			in, err := decodeInjectedCredential(ctx, df, credPayload(t, tc.cred))
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, key, in.PrivateKey, "the returned input keeps its own copy")
			}
			require.NotNil(t, decoded)
			assert.True(t, allZero(decoded.PrivateKey), "private key in the decoded message must be zeroed")
			assert.True(t, allZero(decoded.Passphrase), "passphrase in the decoded message must be zeroed")
		})
	}
}
