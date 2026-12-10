// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"

	"github.com/paktek123/boundary-unlimited/globals"
	"github.com/paktek123/boundary-unlimited/internal/credential"
	"github.com/paktek123/boundary-unlimited/internal/errors"
	"github.com/paktek123/boundary-unlimited/internal/target"
)

const sshSubtype = globals.Subtype("ssh")

// hostKeyPolicyReader is implemented by the ssh target. It is an interface so
// the gate treats a target that cannot report its policy as having none.
type hostKeyPolicyReader interface {
	HostKeyPolicy(ctx context.Context) (keys, cas []string, err error)
}

// sshFeaturesEnabled reports whether an ssh target has credential injection or
// session recording turned on. Anything that is not clearly off counts as on.
func sshFeaturesEnabled(t target.Target, sources []target.CredentialSource) bool {
	if t.GetEnableSessionRecording() {
		return true
	}
	for _, s := range sources {
		switch s.CredentialPurpose() {
		case credential.BrokeredPurpose:
		default:
			// injected_application, and any purpose this gate does not know.
			return true
		}
	}
	return false
}

// requireSshHostKeyPolicy implements the binding security decision on #347: an
// ssh target with injection or recording enabled must carry a valid host key
// policy (pinned keys or host CAs, read only from the looked-up target) or the
// authorization is refused before any session exists. Targets of other types,
// and ssh targets with neither feature, are not affected. The error is fixed
// text and carries no key material.
func requireSshHostKeyPolicy(ctx context.Context, t target.Target, sources []target.CredentialSource) error {
	const op = "targets.requireSshHostKeyPolicy"
	if t.GetType() != sshSubtype || !sshFeaturesEnabled(t, sources) {
		return nil
	}
	r, ok := t.(hostKeyPolicyReader)
	if !ok {
		return errors.New(ctx, errors.InvalidParameter, op, "ssh target has no host key policy")
	}
	keys, cas, err := r.HostKeyPolicy(ctx)
	if err != nil || len(keys)+len(cas) == 0 {
		return errors.New(ctx, errors.InvalidParameter, op, "ssh target has no valid host key policy")
	}
	return nil
}
