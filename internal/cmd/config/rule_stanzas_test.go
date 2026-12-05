// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const minimalControllerHCL = `
controller {
  name = "c"
  description = "d"
  database { url = "postgres://user:fake@localhost/db" }
}
`

// TestRuleSetStanzasAreRefused checks that masking_rules and guardrail_rules
// fail the load instead of being silently ignored (enforcement-first, #411).
func TestRuleSetStanzasAreRefused(t *testing.T) {
	for _, block := range []string{
		`masking_rules { rule "r" { pattern = "x" } }`,
		`guardrail_rules { rule "r" { pattern = "x" } }`,
	} {
		_, err := Parse(minimalControllerHCL + block)
		require.Error(t, err, block)
		assert.Contains(t, err.Error(), "not yet supported")
	}
}

func TestRuleSetStanzasAbsentParses(t *testing.T) {
	_, err := Parse(minimalControllerHCL)
	require.NoError(t, err)
}
