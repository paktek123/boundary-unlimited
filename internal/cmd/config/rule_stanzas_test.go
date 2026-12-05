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
	for _, tc := range []struct{ name, block string }{
		{"masking_rules", `masking_rules { rule "r" { pattern = "x" } }`},
		{"guardrail_rules", `guardrail_rules { rule "r" { pattern = "x" } }`},
	} {
		_, err := Parse(minimalControllerHCL + tc.block)
		require.Error(t, err, tc.name)
		// Naming the block guards against a swap of the two refusals.
		assert.Contains(t, err.Error(), tc.name+": not yet supported")
	}
}

func TestRuleSetStanzasAbsentParses(t *testing.T) {
	_, err := Parse(minimalControllerHCL)
	require.NoError(t, err)
}
