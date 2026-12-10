// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"fmt"
	"sort"
	"strings"

	"github.com/paktek123/boundary-unlimited/api"
	"github.com/paktek123/boundary-unlimited/api/runbooks"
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

// printListTable renders one page of runbooks. Like printItemTable it shows
// only metadata and the pinned reference, never a script body.
func (c *Command) printListTable(items []*runbooks.Runbook) string {
	if len(items) == 0 {
		return "No runbooks found"
	}

	var b strings.Builder
	b.WriteString("Runbook information:\n")
	for i, item := range items {
		if i > 0 {
			b.WriteString("\n")
		}
		id := item.Id
		if id == "" {
			id = "(not available)"
		}
		fmt.Fprintf(&b, "  ID:           %s\n", id)
		if item.Name != "" {
			fmt.Fprintf(&b, "    Name:       %s\n", item.Name)
		}
		if item.ScopeId != "" {
			fmt.Fprintf(&b, "    Scope ID:   %s\n", item.ScopeId)
		}
		if item.CommitSha != "" {
			fmt.Fprintf(&b, "    Commit SHA: %s\n", item.CommitSha)
		}
		if item.ScriptPath != "" {
			fmt.Fprintf(&b, "    Script Path: %s\n", item.ScriptPath)
		}
	}
	return b.String()
}
