// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"time"

	"github.com/paktek123/hadd/internal/daemon/controller/handlers/targets"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh"
)

// SshTargetSource fetches the stored target of a session, its credential
// sources, the upstream address (host:port) and the session expiration. It is
// the seam where a target repository factory is installed later.
type SshTargetSource func(ctx context.Context, sessionId string) (t target.Target, sources []target.CredentialSource, upstreamAddress string, expiration time.Time, err error)

type sshTargetLookup struct{ src SshTargetSource }

// NewSshTargetLookup returns an SshTargetLookup that reads everything from the
// stored target returned by src: the injection and recording state and the
// host key policy come from the target (via targets.SshPolicyFromTarget),
// never from a request. Any source error or a target that is not an ssh target
// yields an error with a fixed text. Nothing installs it yet, so nothing is
// enabled by it.
func NewSshTargetLookup(src SshTargetSource) SshTargetLookup {
	return &sshTargetLookup{src: src}
}

func (l *sshTargetLookup) LookupSshTarget(ctx context.Context, sessionId string) (SshTargetInfo, error) {
	const op = "handlers.sshTargetLookup.LookupSshTarget"
	fail := func() (SshTargetInfo, error) {
		// The source error is deliberately not wrapped: it could carry ids
		// or key text.
		return SshTargetInfo{}, errors.New(ctx, errors.Internal, op, "ssh target could not be read")
	}
	if l == nil || l.src == nil || sessionId == "" {
		return fail()
	}
	t, sources, addr, exp, err := l.src(ctx, sessionId)
	if err != nil || t == nil {
		return fail()
	}
	if st, ok := t.(*ssh.Target); ok && st == nil {
		// A typed nil in the interface is not a target.
		return fail()
	}
	if addr == "" {
		// Fail closed: a session without an upstream address is never relayed.
		return fail()
	}
	pol, err := targets.SshPolicyFromTarget(ctx, t, sources)
	if err != nil {
		return fail()
	}
	features := SshFeaturesDisabled
	if pol.FeaturesEnabled {
		features = SshFeaturesEnabled
	}
	return SshTargetInfo{
		TargetId:         t.GetPublicId(),
		UpstreamAddress:  addr,
		Features:         features,
		RecordingEnabled: pol.RecordingEnabled,
		PinnedHostKeys:   pol.PinnedHostKeys,
		HostCAs:          pol.HostCAs,
		Expiration:       exp,
	}, nil
}
