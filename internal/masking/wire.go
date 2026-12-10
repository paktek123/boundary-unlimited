// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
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
// replacement can not leak through it.
var ErrInvalidEncoding = errors.New("masking: invalid rule encoding")

// wireSelectors is the explicit field set of Selectors on the wire.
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
	Detector    string        `json:"detector"`
	Regex       string        `json:"regex"`
	Replacement string        `json:"replacement"`
	AppliesTo   wireSelectors `json:"applies_to"`
	Enabled     bool          `json:"enabled"`
}

// wireSet is the top-level encoding: {"version":1,"rules":[...]}.
type wireSet struct {
	Version int        `json:"version"`
	Rules   []wireRule `json:"rules"`
}

func sortedCopy(in []string) []string {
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
		Detector:    string(r.Detector),
		Regex:       r.Regex,
		Replacement: r.Replacement,
		AppliesTo: wireSelectors{
			AllTargets:   r.AppliesTo.AllTargets,
			TargetIDs:    sortedCopy(r.AppliesTo.TargetIDs),
			ScopeIDs:     sortedCopy(r.AppliesTo.ScopeIDs),
			RoleIDs:      sortedCopy(r.AppliesTo.RoleIDs),
			PrincipalIDs: sortedCopy(r.AppliesTo.PrincipalIDs),
		},
		Enabled: r.Enabled,
	}
}

func fromWireRule(w wireRule) Rule {
	return Rule{
		ID:          w.ID,
		Name:        w.Name,
		Description: w.Description,
		ScopeID:     w.ScopeID,
		Detector:    DetectorKind(w.Detector),
		Regex:       w.Regex,
		Replacement: w.Replacement,
		AppliesTo: Selectors{
			AllTargets:   w.AppliesTo.AllTargets,
			TargetIDs:    w.AppliesTo.TargetIDs,
			ScopeIDs:     w.AppliesTo.ScopeIDs,
			RoleIDs:      w.AppliesTo.RoleIDs,
			PrincipalIDs: w.AppliesTo.PrincipalIDs,
		},
		Enabled: w.Enabled,
	}
}

// canonicalRules returns a copy of rules sorted by id with every selector list
// sorted. It returns ErrDuplicateRuleID if two rules share an id.
func canonicalRules(rules []Rule) ([]wireRule, error) {
	out := make([]wireRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, toWireRule(r))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	for i := 1; i < len(out); i++ {
		if out[i].ID == out[i-1].ID {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateRuleID, out[i].ID)
		}
	}
	return out, nil
}

// EncodeRules returns the canonical versioned JSON encoding of rules. The
// output does not depend on the input order, and encoding the decoded result
// again gives the same bytes. It returns ErrDuplicateRuleID for repeated ids
// and ErrInvalidEncoding if the encoding would exceed MaxWireBytes.
func EncodeRules(rules []Rule) ([]byte, error) {
	wr, err := canonicalRules(rules)
	if err != nil {
		return nil, err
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
// are all errors wrapping ErrInvalidEncoding or ErrDuplicateRuleID. The
// decoded rules are not compiled; callers must still pass them to Compile.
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

// HashRules returns the hex SHA-256 of the canonical form of rules, sorted by
// id, with length-prefixed fields and sorted selector lists. Name and
// Description are excluded, as in guardrails. The hash covers the fields that
// change enforcement, so two rule sets with the same hash enforce the same
// behaviour.
func HashRules(rules []Rule) string {
	sorted := append([]Rule(nil), rules...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	h := sha256.New()
	str := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	list := func(in []string) {
		s := sortedCopy(in)
		str(strconv.Itoa(len(s)))
		for _, v := range s {
			str(v)
		}
	}
	str("masking-ruleset-v1")
	str(strconv.Itoa(len(sorted)))
	for _, r := range sorted {
		str(r.ID)
		str(r.ScopeID)
		str(string(r.Detector))
		str(r.Regex)
		str(r.Replacement)
		str(strconv.FormatBool(r.Enabled))
		str(strconv.FormatBool(r.AppliesTo.AllTargets))
		list(r.AppliesTo.TargetIDs)
		list(r.AppliesTo.ScopeIDs)
		list(r.AppliesTo.RoleIDs)
		list(r.AppliesTo.PrincipalIDs)
	}
	return hex.EncodeToString(h.Sum(nil))
}
