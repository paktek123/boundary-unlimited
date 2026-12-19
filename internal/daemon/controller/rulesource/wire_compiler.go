// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"errors"

	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/masking"
)

// ErrInvalidSource is returned by WireCompiler for a source that is empty, does
// not decode with the bounded decoder, holds no rules, or is for an unknown
// kind. It never carries rule text.
var ErrInvalidSource = errors.New("rulesource: invalid rule set source")

// WireCompiler is a Compiler for the versioned wire encodings of the masking
// and guardrails packages (the holder keeps the validated raw rule set, per the
// security decision on #410). It decodes source with the bounded decoder,
// refuses an empty set, re-encodes the rules canonically and returns that
// encoding with the rule hash. The worker recomputes the same hash from the
// delivered bytes (ssh.recomputeRuleSetHash), so a delivered set verifies.
//
// It checks the encoding, not rule semantics: rules are compiled per session
// (masking.Compile, guardrails.Compile) at authorization, which is where an
// invalid pattern is refused.
//
// Nothing installs it yet: no config stanza feeds a Holder, so nothing is
// enabled by it.
func WireCompiler(kind services.SessionRuleSet_Kind, source []byte) ([]byte, string, error) {
	switch kind {
	case services.SessionRuleSet_KIND_MASKING:
		rules, err := masking.DecodeRules(source, masking.Limits{})
		if err != nil || len(rules) == 0 {
			return nil, "", ErrInvalidSource
		}
		b, err := masking.EncodeRules(rules)
		if err != nil {
			return nil, "", ErrInvalidSource
		}
		return b, masking.HashRules(rules), nil
	case services.SessionRuleSet_KIND_GUARDRAILS:
		rules, err := guardrails.DecodeRules(source, guardrails.Limits{})
		if err != nil || len(rules) == 0 {
			return nil, "", ErrInvalidSource
		}
		b, err := guardrails.EncodeRules(rules)
		if err != nil {
			return nil, "", ErrInvalidSource
		}
		return b, guardrails.HashRules(rules), nil
	}
	return nil, "", ErrInvalidSource
}
