// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	stderrors "errors"
	"testing"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/daemon/controller/common"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestNewProtocolContextDispatcher(t *testing.T) {
	ctx := context.Background()
	req := &pbs.AuthorizeConnectionRequest{SessionId: "s_1234567890"}
	calls := map[string]int{}
	hook := func(name string, out *anypb.Any, err error) ProtocolContextFunc {
		return func(context.Context, *session.Repository, *server.Repository, common.WorkerAuthRepoStorageFactory, *pbs.AuthorizeConnectionRequest, []string, string, intglobals.ControllerExtension) (*anypb.Any, error) {
			calls[name]++
			return out, err
		}
	}
	marker, err := anypb.New(wrapperspb.String("ssh"))
	require.NoError(t, err)
	byType := map[globals.Subtype]ProtocolContextFunc{
		"ssh":        hook("ssh", marker, nil),
		"kubernetes": hook("kube", nil, stderrors.New("kube refused")),
	}
	sub := func(st globals.Subtype, err error) SessionSubtypeLookup {
		return func(context.Context, string) (globals.Subtype, error) { return st, err }
	}
	run := func(l SessionSubtypeLookup, r *pbs.AuthorizeConnectionRequest) (*anypb.Any, error) {
		return NewProtocolContextDispatcher(l, byType, "tcp", "rdp")(ctx, nil, nil, nil, r, nil, "sc_1", nil)
	}

	t.Run("ssh runs the ssh hook only", func(t *testing.T) {
		got, err := run(sub("ssh", nil), req)
		require.NoError(t, err)
		assert.Equal(t, marker, got)
		assert.Equal(t, 1, calls["ssh"])
		assert.Zero(t, calls["kube"])
	})
	t.Run("hook errors pass through", func(t *testing.T) {
		_, err := run(sub("kubernetes", nil), req)
		assert.Error(t, err)
	})
	t.Run("tcp and rdp need no context and never reach a hook", func(t *testing.T) {
		before := calls["ssh"]
		for _, st := range []globals.Subtype{"tcp", "rdp"} {
			got, err := run(sub(st, nil), req)
			require.NoError(t, err)
			assert.Nil(t, got)
		}
		assert.Equal(t, before, calls["ssh"])
	})
	t.Run("unknown subtype, lookup error and bad input refuse", func(t *testing.T) {
		for name, tc := range map[string]struct {
			l SessionSubtypeLookup
			r *pbs.AuthorizeConnectionRequest
		}{
			"unknown subtype": {sub("future", nil), req},
			// A real target subtype that has no hook and is not listed as
			// needing no context must refuse, so a new target type cannot run
			// without the context its worker handler requires.
			"kubernetes without a hook": {sub(globals.Subtype("kubernetes"), nil), req},
			"lookup error":              {sub("", stderrors.New("db down tssh_1234567890")), req},
			"nil lookup":                {nil, req},
			"nil request":               {sub("tcp", nil), nil},
			"empty session":             {sub("tcp", nil), &pbs.AuthorizeConnectionRequest{}},
		} {
			got, err := run(tc.l, tc.r)
			require.Error(t, err, name)
			assert.Nil(t, got, name)
			assert.NotContains(t, err.Error(), "db down", name)
			assert.NotContains(t, err.Error(), "tssh_1234567890", name)
		}
	})
}
