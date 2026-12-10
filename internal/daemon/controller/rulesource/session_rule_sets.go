// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"errors"

	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
)

// ErrInvalidRequirement is returned by SessionRuleSets when the required kinds
// contain an unknown or duplicate kind. It carries no rule data.
var ErrInvalidRequirement = errors.New("rulesource: invalid required rule set kinds")

// SessionRuleSets builds the SessionRuleSets payload for one session from the
// current snapshot. required is derived by the caller from the target's own
// masking and guardrails requirements, never from the request. It fails closed:
//
//   - an empty required list returns an empty (non-nil) payload,
//   - an unknown or duplicate kind returns ErrInvalidRequirement,
//   - a required kind with no loaded set returns ErrNoSnapshot, and no partial
//     payload is returned.
//
// The returned payload holds copies of the compiled bytes. Errors never carry
// compiled bytes, hashes or rule sources. Nothing calls this yet:
// AuthorizeSession does not fill the field (enforcement-first, #443).
func (h *Holder) SessionRuleSets(required []services.SessionRuleSet_Kind) (*services.SessionRuleSets, error) {
	out := &services.SessionRuleSets{}
	seen := make(map[services.SessionRuleSet_Kind]bool, len(required))
	for _, kind := range required {
		switch kind {
		case services.SessionRuleSet_KIND_MASKING, services.SessionRuleSet_KIND_GUARDRAILS:
		default:
			return nil, ErrInvalidRequirement
		}
		if seen[kind] {
			return nil, ErrInvalidRequirement
		}
		seen[kind] = true
	}
	for _, kind := range required {
		set, err := h.Get(kind)
		if err != nil {
			return nil, err
		}
		out.RuleSets = append(out.RuleSets, &services.SessionRuleSet{
			Kind:        kind,
			CompiledSet: set.Compiled,
			SetHash:     set.Hash,
		})
	}
	return out, nil
}
