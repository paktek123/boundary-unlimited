// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package errors

import "testing"

func Test_trimOp(t *testing.T) {
	t.Parallel()
	if got, want := trimOp("github.com/paktek123/boundary-unlimited/internal/foo.Bar"), Op("internal/foo.Bar"); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if got, want := trimOp("other.example/x.Y"), Op("other.example/x.Y"); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
