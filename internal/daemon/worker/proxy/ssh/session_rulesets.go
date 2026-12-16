// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"

	"github.com/hashicorp/boundary/internal/errors"
	"github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"github.com/hashicorp/boundary/internal/guardrails"
	"github.com/hashicorp/boundary/internal/masking"
)

// applySessionRuleSets sets cfg.Masking and cfg.Guardrails from the rule sets
// the controller delivered for the session. A decoder-provided input is never
// overwritten. Whether a set is required is not carried by the session input
// yet, so required is false: an absent set means no masking or guardrails, but
// every delivered set is verified and a bad one refuses the session before
// anything is dialed. Errors are fixed reasons (no rule text, no hashes). The
// rules are snapshotted into cfg, so a later delivery never affects a running
// session.
func applySessionRuleSets(ctx context.Context, cfg *SessionConfig, sets *services.SessionRuleSets) error {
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
			Session: guardrails.SessionInfo{TargetID: cfg.TargetId},
		})
		if err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("guardrails rule set refused"), errors.WithCode(errors.InvalidParameter))
		}
		cfg.Guardrails = in
	}
	return nil
}
