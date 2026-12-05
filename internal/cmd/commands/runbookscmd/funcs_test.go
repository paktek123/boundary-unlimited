// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"strings"
	"testing"

	"github.com/hashicorp/boundary/api/runbooks"
)

func TestPrintItemTable(t *testing.T) {
	const fakeSha = "0123456789abcdef0123456789abcdef01234567"
	cases := []struct {
		name     string
		item     *runbooks.Runbook
		contains []string
		absent   []string
	}{
		{
			name: "pinned reference is shown",
			item: &runbooks.Runbook{
				Id:        "rb_fake1",
				Name:      "fake runbook",
				CommitSha: fakeSha,
				Version:   2,
			},
			contains: []string{"ID:", "rb_fake1", "Name:", "fake runbook", "Commit SHA:", fakeSha, "Version:"},
		},
		{
			name:     "empty item prints only the header",
			item:     &runbooks.Runbook{},
			contains: []string{"Runbook information:"},
			absent:   []string{"ID:", "Commit SHA:"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := printItemTable(tc.item, nil)
			for _, want := range tc.contains {
				if !strings.Contains(out, want) {
					t.Fatalf("output missing %q:\n%s", want, out)
				}
			}
			for _, bad := range tc.absent {
				if strings.Contains(out, bad) {
					t.Fatalf("output unexpectedly contains %q:\n%s", bad, out)
				}
			}
		})
	}
}
