// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package main

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// kubernetesRegistrationAllowed lists the only kubernetes imports the binary
// may link (Refs #336). The handler and subtype make kubernetes targets
// creatable through the API; worker relay refuses every kubernetes session
// until #26 lands, so sessions stay fail closed. Any other kubernetes import
// fails this test, which keeps the enabling step explicit in review.
var kubernetesRegistrationAllowed = map[string]bool{
	`"github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers/targets/kubernetes"`: true,
	`"github.com/paktek123/boundary-unlimited/internal/target/kubernetes"`:                             true,
}

// TestKubernetesTargetNotRegistered guards the enforcement-first rule of
// #336/#26: the binary may link the kubernetes target handler (targets can be
// created through the API), but no other kubernetes package may be imported
// until the worker relay and session decoder (#26) exist, so sessions stay
// fail closed and a new import is a deliberate, reviewed change.
func TestKubernetesTargetNotRegistered(t *testing.T) {
	fset := token.NewFileSet()
	// Every non-test file of package main, so registration through any file is caught.
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		require.NoError(t, err)
		for _, imp := range f.Imports {
			if strings.Contains(strings.ToLower(imp.Path.Value), "kubernetes") {
				require.True(t, kubernetesRegistrationAllowed[imp.Path.Value], "unexpected kubernetes import in %s: %s", name, imp.Path.Value)
			}
		}
	}
}
