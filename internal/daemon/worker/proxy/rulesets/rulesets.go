// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

// Package rulesets is the fail-closed worker side of the session rule sets: it
// checks a SessionRuleSets message from the controller before any set is used.
// It is pure Go and not wired into a session yet.
package rulesets

import (
	"context"
	"regexp"

	"github.com/paktek123/boundary-unlimited/internal/errors"
	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
)

const (
	// MaxSets is the most rule sets one session may carry (one per kind).
	MaxSets = 2
	// MaxSetBytes caps one compiled rule set (64 KiB).
	MaxSetBytes = 64 * 1024
	// MaxRuleIDs caps the rule ids carried for one set.
	MaxRuleIDs = 256
	// MaxRuleIDBytes caps one rule id; ids flow into events.
	MaxRuleIDBytes = 128
)

var hashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Recompute returns the hash of a compiled set as the worker computes it. The
// caller supplies it so the same compiler that built the set performs the
// check; a mismatch refuses the session.
type Recompute func(kind services.SessionRuleSet_Kind, compiled []byte) (string, error)

// Verified is one rule set that passed every check.
type Verified struct {
	Kind     services.SessionRuleSet_Kind
	Compiled []byte
	Hash     string
	RuleIDs  []string
}

// Verify checks in against the caps, the required kinds and the recomputed
// hashes. The required map must be derived by the caller from the target's
// masking and guardrails requirements, never from the message itself: a nil or
// empty map accepts a session that carries no rule sets. It returns one Verified per set, or an error with a fixed message.
// The error never carries set contents, rule ids, hashes or patterns. A nil
// input, a required kind that is missing, an unknown or duplicate kind, an
// oversized set, a malformed hash and a hash mismatch each refuse the session.
func Verify(ctx context.Context, in *services.SessionRuleSets, required map[services.SessionRuleSet_Kind]bool, recompute Recompute) ([]Verified, error) {
	const op = "rulesets.Verify"
	fail := func(msg string) error {
		return errors.New(ctx, errors.InvalidParameter, op, msg)
	}
	if in == nil {
		return nil, fail("missing session rule sets")
	}
	if recompute == nil {
		return nil, fail("no rule set verifier installed")
	}
	sets := in.GetRuleSets()
	if len(sets) > MaxSets {
		return nil, fail("too many session rule sets")
	}
	seen := map[services.SessionRuleSet_Kind]bool{}
	out := make([]Verified, 0, len(sets))
	for _, s := range sets {
		kind := s.GetKind()
		switch kind {
		case services.SessionRuleSet_KIND_MASKING, services.SessionRuleSet_KIND_GUARDRAILS:
		default:
			return nil, fail("unknown session rule set kind")
		}
		if seen[kind] {
			return nil, fail("duplicate session rule set kind")
		}
		seen[kind] = true
		n := len(s.GetCompiledSet())
		if n == 0 {
			return nil, fail("session rule set is empty")
		}
		if n > MaxSetBytes {
			return nil, fail("session rule set exceeds the size cap")
		}
		if len(s.GetRuleIds()) > MaxRuleIDs {
			return nil, fail("session rule set has too many rule ids")
		}
		for _, id := range s.GetRuleIds() {
			if len(id) > MaxRuleIDBytes {
				return nil, fail("session rule set has an oversized rule id")
			}
		}
		if !hashRe.MatchString(s.GetSetHash()) {
			return nil, fail("session rule set hash is malformed")
		}
		got, err := recompute(kind, s.GetCompiledSet())
		if err != nil || got != s.GetSetHash() {
			// The cause is dropped: it could echo set contents.
			return nil, fail("session rule set hash does not match the compiled set")
		}
		out = append(out, Verified{
			Kind:     kind,
			Compiled: append([]byte(nil), s.GetCompiledSet()...),
			Hash:     s.GetSetHash(),
			RuleIDs:  append([]string(nil), s.GetRuleIds()...),
		})
	}
	for kind, req := range required {
		if req && !seen[kind] {
			return nil, fail("required session rule set is missing")
		}
	}
	return out, nil
}
