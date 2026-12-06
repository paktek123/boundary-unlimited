// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package guardrails

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
)

// wireVersion is the only encoding version EncodeRules writes and DecodeRules
// accepts.
const wireVersion = 1

// MaxWireBytes caps one encoded rule set. It mirrors
// rulesets.MaxSetBytes; it is repeated here so this library does not import
// the worker packages.
const MaxWireBytes = 64 * 1024

// ErrInvalidEncoding is returned by DecodeRules for any malformed, unknown or
// oversized input. The error never carries the input text, so a pattern or
// message can not leak through it.
var ErrInvalidEncoding = errors.New("guardrails: invalid rule encoding")

type wireMatch struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
}

type wireSelectors struct {
	AllTargets   bool     `json:"all_targets"`
	TargetIDs    []string `json:"target_ids"`
	ScopeIDs     []string `json:"scope_ids"`
	RoleIDs      []string `json:"role_ids"`
	PrincipalIDs []string `json:"principal_ids"`
}

// wireRule is the explicit field set of Rule on the wire.
type wireRule struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Description string        `json:"description"`
	ScopeID     string        `json:"scope_id"`
	Match       wireMatch     `json:"match"`
	Action      string        `json:"action"`
	Selectors   wireSelectors `json:"selectors"`
	Message     string        `json:"message"`
	Enabled     bool          `json:"enabled"`
}

// wireSet is the top-level encoding: {"version":1,"rules":[...]}.
type wireSet struct {
	Version int        `json:"version"`
	Rules   []wireRule `json:"rules"`
}

func sortedStrings(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	sort.Strings(out)
	return out
}

func toWireRule(r Rule) wireRule {
	return wireRule{
		ID:          r.ID,
		Name:        r.Name,
		Description: r.Description,
		ScopeID:     r.ScopeID,
		Match:       wireMatch{Kind: string(r.Match.Kind), Pattern: r.Match.Pattern},
		Action:      string(r.Action),
		Selectors: wireSelectors{
			AllTargets:   r.Selectors.AllTargets,
			TargetIDs:    sortedStrings(r.Selectors.TargetIDs),
			ScopeIDs:     sortedStrings(r.Selectors.ScopeIDs),
			RoleIDs:      sortedStrings(r.Selectors.RoleIDs),
			PrincipalIDs: sortedStrings(r.Selectors.PrincipalIDs),
		},
		Message: r.Message,
		Enabled: r.Enabled,
	}
}

func fromWireRule(w wireRule) Rule {
	return Rule{
		ID:          w.ID,
		Name:        w.Name,
		Description: w.Description,
		ScopeID:     w.ScopeID,
		Match:       Match{Kind: MatchKind(w.Match.Kind), Pattern: w.Match.Pattern},
		Action:      Action(w.Action),
		Selectors: Selectors{
			AllTargets:   w.Selectors.AllTargets,
			TargetIDs:    w.Selectors.TargetIDs,
			ScopeIDs:     w.Selectors.ScopeIDs,
			RoleIDs:      w.Selectors.RoleIDs,
			PrincipalIDs: w.Selectors.PrincipalIDs,
		},
		Message: w.Message,
		Enabled: w.Enabled,
	}
}

// EncodeRules returns the canonical versioned JSON encoding of rules: sorted by
// id, selector lists sorted, explicit field set. The output does not depend on
// the input order. It returns ErrDuplicateRuleID for repeated ids and
// ErrInvalidEncoding if the encoding would exceed MaxWireBytes.
func EncodeRules(rules []Rule) ([]byte, error) {
	wr := make([]wireRule, 0, len(rules))
	for _, r := range rules {
		wr = append(wr, toWireRule(r))
	}
	sort.SliceStable(wr, func(i, j int) bool { return wr[i].ID < wr[j].ID })
	for i := 1; i < len(wr); i++ {
		if wr[i].ID == wr[i-1].ID {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateRuleID, wr[i].ID)
		}
	}
	b, err := json.Marshal(wireSet{Version: wireVersion, Rules: wr})
	if err != nil {
		return nil, ErrInvalidEncoding
	}
	if len(b) > MaxWireBytes {
		return nil, ErrInvalidEncoding
	}
	return b, nil
}

// DecodeRules parses an encoding produced by EncodeRules. It is strict: unknown
// fields, an unknown version, trailing data, a payload above MaxWireBytes,
// more than limits.MaxRules rules (default DefaultMaxRules) or duplicate ids
// are all errors. The decoded rules are not compiled; callers must still pass
// them to Compile, which validates patterns, messages and actions.
func DecodeRules(b []byte, limits Limits) ([]Rule, error) {
	if len(b) == 0 || len(b) > MaxWireBytes {
		return nil, ErrInvalidEncoding
	}
	maxRules := limits.MaxRules
	if maxRules == 0 {
		maxRules = DefaultMaxRules
	}
	if maxRules < 0 {
		return nil, ErrInvalidLimits
	}

	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var set wireSet
	if err := dec.Decode(&set); err != nil {
		return nil, ErrInvalidEncoding
	}
	// Reject trailing data after the one top-level value.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidEncoding
	}
	if set.Version != wireVersion {
		return nil, ErrInvalidEncoding
	}
	if len(set.Rules) > maxRules {
		return nil, ErrTooManyRules
	}
	seen := make(map[string]struct{}, len(set.Rules))
	out := make([]Rule, 0, len(set.Rules))
	for _, w := range set.Rules {
		if _, dup := seen[w.ID]; dup {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateRuleID, w.ID)
		}
		seen[w.ID] = struct{}{}
		out = append(out, fromWireRule(w))
	}
	return out, nil
}

// HashRules returns the hash of the canonical form of rules, computed by the
// same function that Compile uses for a session's applicable rules, so the hash
// of decoded rules matches the hash of the rules that were encoded.
func HashRules(rules []Rule) string {
	return ruleSetHash(rules)
}
