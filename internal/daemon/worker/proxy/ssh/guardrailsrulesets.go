// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"

	"github.com/hashicorp/boundary/internal/daemon/worker/proxy/rulesets"
	"github.com/hashicorp/boundary/internal/errors"
	services "github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"github.com/hashicorp/boundary/internal/guardrails"
)

// recomputeGuardrailsHash recomputes the hash of a delivered guardrails set
// from its bounded wire decode. Errors carry no rule text.
func recomputeGuardrailsHash(kind services.SessionRuleSet_Kind, compiled []byte) (string, error) {
	if kind != services.SessionRuleSet_KIND_GUARDRAILS {
		return "", errors.E(context.Background(), errors.WithMsg("unexpected rule set kind"))
	}
	rules, err := guardrails.DecodeRules(compiled, guardrails.Limits{})
	if err != nil {
		return "", errors.E(context.Background(), errors.WithMsg("undecodable guardrails rule set"))
	}
	return guardrails.HashRules(rules), nil
}

// GuardrailsInputFromRuleSets builds the guardrails configuration of a session
// from the rule sets the controller delivered after AuthorizeSession.
//
// It fails closed: when required is true, a missing, oversized, undecodable or
// hash-mismatched guardrails set refuses the session. When required is false
// and no guardrails set was delivered it returns nil, nil. A delivered set is
// always verified. base supplies the non-rule fields (principal, session info,
// limits); its Rules are ignored. Only the guardrails set is considered here;
// a masking set in the same message is left to the masking path. Errors are
// fixed reasons and never carry rule text or hashes.
//
// Nothing calls this yet: the controller does not deliver rule sets, so every
// session that requires guardrails stays refused.
func GuardrailsInputFromRuleSets(ctx context.Context, sets *services.SessionRuleSets, required bool, base GuardrailsInput) (*GuardrailsInput, error) {
	const op = "ssh.GuardrailsInputFromRuleSets"
	var only *services.SessionRuleSets
	if sets != nil {
		only = &services.SessionRuleSets{}
		for _, s := range sets.GetRuleSets() {
			if s.GetKind() == services.SessionRuleSet_KIND_GUARDRAILS {
				only.RuleSets = append(only.RuleSets, s)
			}
		}
	}
	if len(only.GetRuleSets()) == 0 {
		if required {
			return nil, errors.New(ctx, errors.InvalidParameter, op, "required guardrails rule set is missing")
		}
		return nil, nil
	}
	verified, err := rulesets.Verify(ctx, only, map[services.SessionRuleSet_Kind]bool{services.SessionRuleSet_KIND_GUARDRAILS: required}, recomputeGuardrailsHash)
	if err != nil || len(verified) != 1 {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "session rule sets refused")
	}
	rules, err := guardrails.DecodeRules(verified[0].Compiled, base.Limits)
	if err != nil {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "guardrails rule set refused")
	}
	out := base
	out.Rules = rules
	return &out, nil
}
