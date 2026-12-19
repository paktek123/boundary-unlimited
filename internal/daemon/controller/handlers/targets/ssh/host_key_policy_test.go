// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

func testKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	k, err := gossh.NewPublicKey(pub)
	require.NoError(t, err)
	return string(gossh.MarshalAuthorizedKey(k))
}

func TestPolicyFieldErrors(t *testing.T) {
	good := testKey(t)
	tests := []struct {
		name     string
		attrs    *pb.SshTargetAttributes
		features bool
		wantKeys bool
		wantCas  bool
	}{
		{"none, features off", &pb.SshTargetAttributes{}, false, false, false},
		{"none, features on", &pb.SshTargetAttributes{}, true, true, false},
		{"valid key, features on", &pb.SshTargetAttributes{HostKeyPolicyKeys: []string{good}}, true, false, false},
		{"valid ca, features on", &pb.SshTargetAttributes{HostKeyPolicyCas: []string{good}}, true, false, false},
		{"malformed key, features off", &pb.SshTargetAttributes{HostKeyPolicyKeys: []string{"not a key"}}, false, true, false},
		{"malformed key, features on", &pb.SshTargetAttributes{HostKeyPolicyKeys: []string{"not a key"}}, true, true, false},
		{"malformed ca", &pb.SshTargetAttributes{HostKeyPolicyCas: []string{"not a key"}}, true, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bad := policyFieldErrors(tc.attrs, tc.features)
			assert.Equal(t, tc.wantKeys, bad[hostKeyPolicyKeysField] != "")
			assert.Equal(t, tc.wantCas, bad[hostKeyPolicyCasField] != "")
			for _, m := range bad {
				assert.NotContains(t, m, "not a key")
			}
		})
	}
}
