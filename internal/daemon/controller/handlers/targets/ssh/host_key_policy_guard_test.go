// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// The host key policy attributes are refused with a fixed error until the API
// validates and stores them (issue #364).
func TestHostKeyPolicyAttributesRefused(t *testing.T) {
	keys := &pb.SshTargetAttributes{HostKeyPolicyKeys: []string{"ssh-ed25519 AAAA-test-only"}}
	cas := &pb.SshTargetAttributes{HostKeyPolicyCas: []string{"ssh-ed25519 AAAA-test-only"}}
	none := &pb.SshTargetAttributes{}

	t.Run("create", func(t *testing.T) {
		bad := (&attribute{keys}).Vet()
		assert.Equal(t, hostKeyPolicyNotSupported, bad[hostKeyPolicyKeysField])
		bad = (&attribute{cas}).Vet()
		assert.Equal(t, hostKeyPolicyNotSupported, bad[hostKeyPolicyCasField])
		assert.Empty(t, (&attribute{none}).Vet())
	})
	t.Run("update", func(t *testing.T) {
		bad := (&attribute{keys}).VetForUpdate([]string{hostKeyPolicyKeysField})
		assert.Equal(t, hostKeyPolicyNotSupported, bad[hostKeyPolicyKeysField])
		bad = (&attribute{cas}).VetForUpdate([]string{hostKeyPolicyCasField})
		assert.Equal(t, hostKeyPolicyNotSupported, bad[hostKeyPolicyCasField])
		// Clearing through the mask is refused too: nothing stores the policy.
		bad = (&attribute{none}).VetForUpdate([]string{hostKeyPolicyKeysField})
		assert.Contains(t, bad, hostKeyPolicyKeysField)
		assert.Empty(t, (&attribute{&pb.SshTargetAttributes{DefaultPort: wrapperspb.UInt32(22)}}).VetForUpdate([]string{defaultPortField}))
	})
}
