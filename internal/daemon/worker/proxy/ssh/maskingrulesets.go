// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"

	"github.com/paktek123/boundary-unlimited/internal/errors"
	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
	"github.com/paktek123/boundary-unlimited/internal/guardrails"
	"github.com/paktek123/boundary-unlimited/internal/masking"

	"github.com/paktek123/boundary-unlimited/internal/daemon/worker/proxy/rulesets"
)

// recomputeRuleSetHash recomputes the hash of a delivered set from its wire
// encoding using the bounded decoders. Errors carry no rule text.
func recomputeRuleSetHash(kind services.SessionRuleSet_Kind, compiled []byte) (string, error) {
	switch kind {
	case services.SessionRuleSet_KIND_MASKING:
		rules, err := masking.DecodeRules(compiled, masking.DefaultLimits())
		if err != nil {
			return "", errors.E(context.Background(), errors.WithMsg("undecodable masking rule set"))
		}
		return masking.HashRules(rules), nil
	case services.SessionRuleSet_KIND_GUARDRAILS:
		rules, err := guardrails.DecodeRules(compiled, guardrails.Limits{})
		if err != nil {
			return "", errors.E(context.Background(), errors.WithMsg("undecodable guardrails rule set"))
		}
		return guardrails.HashRules(rules), nil
	}
	return "", errors.E(context.Background(), errors.WithMsg("unknown rule set kind"))
}

// MaskingInputFromRuleSets builds the masking configuration of a session from
// the rule sets the controller delivered after AuthorizeSession.
//
// It fails closed: when required is true, a missing, oversized, undecodable or
// hash-mismatched masking set refuses the session. When required is false and
// no masking set was delivered it returns nil, nil (no masking). A delivered
// set is always verified, even when not required. base supplies the non-rule
// fields (principal, session info, limits); its Rules are ignored. Delivered
// rules are treated as parent-scope rules, so a child scope cannot disable
// them. Errors are fixed reasons and never carry rule text or hashes.
//
// Nothing calls this yet: the controller does not deliver rule sets, so every
// session that requires masking stays refused.
func MaskingInputFromRuleSets(ctx context.Context, sets *services.SessionRuleSets, required bool, base MaskingInput) (*MaskingInput, error) {
	const op = "ssh.MaskingInputFromRuleSets"
	if sets == nil && !required {
		return nil, nil
	}
	req := map[services.SessionRuleSet_Kind]bool{services.SessionRuleSet_KIND_MASKING: required}
	verified, err := rulesets.Verify(ctx, sets, req, recomputeRuleSetHash)
	if err != nil {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "session rule sets refused")
	}
	for _, v := range verified {
		if v.Kind != services.SessionRuleSet_KIND_MASKING {
			continue
		}
		rules, err := masking.DecodeRules(v.Compiled, masking.DefaultLimits())
		if err != nil {
			return nil, errors.New(ctx, errors.InvalidParameter, op, "masking rule set refused")
		}
		out := base
		out.Rules = make([]masking.PolicyRule, 0, len(rules))
		for _, r := range rules {
			out.Rules = append(out.Rules, masking.PolicyRule{Rule: r, Origin: masking.OriginParent})
		}
		return &out, nil
	}
	if required {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "required masking rule set is missing")
	}
	return nil, nil
}
