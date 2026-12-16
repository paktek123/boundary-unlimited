// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"

	"github.com/hashicorp/boundary/internal/errors"
	"github.com/hashicorp/boundary/internal/target"
)

// SshPolicyState is what the controller knows about an ssh target when it
// builds the worker session input: whether injection or recording is on and
// the stored host key policy.
type SshPolicyState struct {
	// FeaturesEnabled is true when credential injection or recording is on, or
	// when that cannot be told (fail closed).
	FeaturesEnabled bool
	// RecordingEnabled is the target's own recording flag.
	RecordingEnabled bool
	PinnedHostKeys   []string
	HostCAs          []string
}

// SshPolicyFromTarget reads the host key policy state from a looked-up target,
// never from a request. It uses the same rules as requireSshHostKeyPolicy: a
// credential purpose other than brokered, or one it does not know, counts as
// injection. A target that is not an ssh target is an error. A target that
// cannot report its policy, or whose stored policy cannot be read, yields an
// empty policy (and no error), so a caller that requires a policy refuses it;
// an empty policy is never treated as "skip verification". The error carries
// no key material.
//
// Nothing calls it yet; it is groundwork for #347 so the session input is built
// from the stored target only.
func SshPolicyFromTarget(ctx context.Context, t target.Target, sources []target.CredentialSource) (SshPolicyState, error) {
	const op = "targets.SshPolicyFromTarget"
	if t == nil || t.GetType() != sshSubtype {
		return SshPolicyState{}, errors.New(ctx, errors.InvalidParameter, op, "target is not an ssh target")
	}
	st := SshPolicyState{
		FeaturesEnabled:  sshFeaturesEnabled(t, sources),
		RecordingEnabled: t.GetEnableSessionRecording(),
	}
	if r, ok := t.(hostKeyPolicyReader); ok {
		if keys, cas, err := r.HostKeyPolicy(ctx); err == nil {
			st.PinnedHostKeys, st.HostCAs = keys, cas
		}
	}
	return st, nil
}
