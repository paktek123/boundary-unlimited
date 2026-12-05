// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/boundary/api"
	"github.com/hashicorp/boundary/api/runbooks"
)

// printItemTable renders a runbook as a table. It prints only the pinned
// reference and metadata; the script body is never stored or printed here.
func printItemTable(item *runbooks.Runbook, resp *api.Response) string {
	fields := map[string]any{}
	if item.Id != "" {
		fields["ID"] = item.Id
	}
	if item.Name != "" {
		fields["Name"] = item.Name
	}
	if item.Description != "" {
		fields["Description"] = item.Description
	}
	if item.ScopeId != "" {
		fields["Scope ID"] = item.ScopeId
	}
	if item.Interpreter != "" {
		fields["Interpreter"] = item.Interpreter
	}
	if item.CommitSha != "" {
		fields["Commit SHA"] = item.CommitSha
	}
	if item.ScriptPath != "" {
		fields["Script Path"] = item.ScriptPath
	}
	if item.ScriptSha256 != "" {
		fields["Script SHA256"] = item.ScriptSha256
	}
	if item.Version != 0 {
		fields["Version"] = item.Version
	}

	keys := make([]string, 0, len(fields))
	maxLen := 0
	for k := range fields {
		keys = append(keys, k)
		if len(k) > maxLen {
			maxLen = len(k)
		}
	}
	sort.Strings(keys)

	var b strings.Builder
	b.WriteString("Runbook information:\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "  %s:%s%v\n", k, strings.Repeat(" ", maxLen-len(k)+2), fields[k])
	}
	return b.String()
}
