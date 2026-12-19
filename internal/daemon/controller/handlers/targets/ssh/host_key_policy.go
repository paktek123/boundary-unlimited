// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/paktek123/hadd/internal/target/ssh/hostkeypolicy"
)

// policyFieldErrors validates the host key policy attributes with the rules of
// the hostkeypolicy package: when featuresEnabled (credential injection or
// session recording) a missing policy is refused; otherwise the policy is
// optional but, when present, must be valid. It returns bad fields keyed by
// API field name with fixed messages that never echo key text.
//
// Nothing calls it from Vet or VetForUpdate yet. The API keeps refusing the
// host key policy attributes (hostKeyPolicyNotSupported) because the policy
// is not enforced end to end: the controller does not hand the stored policy
// to the worker (getProtocolContext is still noProtocolContext and
// NewSshProtocolContext is not installed). Once it is, Vet and VetForUpdate
// switch from the refusal to this function (issue #445).
func policyFieldErrors(a *pb.SshTargetAttributes, featuresEnabled bool) map[string]string {
	bad := map[string]string{}
	keys, cas := a.GetHostKeyPolicyKeys(), a.GetHostKeyPolicyCas()
	if err := hostkeypolicy.RequireForFeatures(featuresEnabled, keys, cas); err != nil {
		switch {
		case len(keys)+len(cas) == 0:
			bad[hostKeyPolicyKeysField] = "A host key policy (pinned keys or host CAs) is required."
		case len(keys) > 0 && hostkeypolicy.ValidateHostKeys(keys) != nil:
			bad[hostKeyPolicyKeysField] = "Invalid pinned host keys."
		case len(cas) > 0:
			bad[hostKeyPolicyCasField] = "Invalid host CAs."
		default:
			bad[hostKeyPolicyKeysField] = "Invalid host key policy."
		}
	}
	return bad
}
