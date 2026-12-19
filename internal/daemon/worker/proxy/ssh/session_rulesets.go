// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/masking"
)

// applySessionRuleSets sets cfg.Masking and cfg.Guardrails from the rule sets
// the controller delivered for the session. A decoder-provided input is never
// overwritten. Whether a set is required is not carried by the session input
// yet, so required is false: an absent set means no masking or guardrails, but
// every delivered set is verified and a bad one refuses the session before
// anything is dialed. principalId is the user the controller reported for the
// session (never client supplied); empty means unknown, and guardrails then
// refuse a delivered guardrails set, as before. Errors are fixed reasons (no
// rule text, no hashes). The rules are snapshotted into cfg, so a later
// delivery never affects a running session.
func applySessionRuleSets(ctx context.Context, cfg *SessionConfig, sets *services.SessionRuleSets, principalId string) error {
	const op = "ssh.applySessionRuleSets"
	if sets == nil {
		return nil
	}
	if cfg.Masking == nil {
		in, err := MaskingInputFromRuleSets(ctx, sets, false, MaskingInput{
			Session: masking.SessionInfo{TargetID: cfg.TargetId},
		})
		if err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("masking rule set refused"), errors.WithCode(errors.InvalidParameter))
		}
		cfg.Masking = in
	}
	if cfg.Guardrails == nil {
		in, err := GuardrailsInputFromRuleSets(ctx, sets, false, GuardrailsInput{
			PrincipalID: principalId,
			Session:     guardrails.SessionInfo{TargetID: cfg.TargetId},
		})
		if err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("guardrails rule set refused"), errors.WithCode(errors.InvalidParameter))
		}
		cfg.Guardrails = in
	}
	return nil
}
