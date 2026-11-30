// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"net"
	"testing"

	"github.com/hashicorp/boundary/internal/daemon/controller/handlers/runbooks"
	pbs "github.com/hashicorp/boundary/internal/gen/controller/api/services"
	"github.com/hashicorp/boundary/internal/perms"
	"github.com/hashicorp/boundary/internal/runbook"
	runbookpb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/runbooks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type fixedCaller struct{ c runbooks.Caller }

func (f fixedCaller) Caller(context.Context) (runbooks.Caller, error) { return f.c, nil }

func grantACL(t *testing.T, grants ...string) perms.ACL {
	t.Helper()
	var gs []perms.Grant
	for _, g := range grants {
		p, err := perms.Parse(context.Background(), perms.GrantTuple{RoleScopeId: "global", GrantScopeId: "global", Grant: g})
		require.NoError(t, err, g)
		gs = append(gs, p)
	}
	return perms.NewACL(gs...)
}

// TestRunbookReadDelete_Grants checks, through the wrapper actually
// registered in the controller, that each served RPC needs an explicit
// `runbook` grant (wildcard type grants never cover runbooks). Create has its
// own test below. It uses the in-memory repository: the DB-backed
// variant needs Postgres (see the PR description).
func TestRunbookReadDelete_Grants(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		grants  []string
		allowed bool
		// readOnlyOK: get is allowed by a read-only grant, list and delete are not.
		readOnlyOK bool
	}{
		{"explicit grant", []string{"ids=*;type=runbook;actions=read,list,delete"}, true, false},
		{"no grants", nil, false, false},
		{"wildcard type", []string{"ids=*;type=*;actions=*"}, false, false},
		{"read only", []string{"ids=*;type=runbook;actions=read"}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := runbook.NewMemRepository()
			def := runbook.Definition{Name: "restart", Interpreter: runbook.InterpreterPosixSh, Script: []byte("echo hi\n")}
			stored, err := runbook.NewStoredDefinition("rb_0000000001", "global", def, "0123456789abcdef0123456789abcdef01234567", "runbooks/restart.sh")
			require.NoError(t, err)
			_, err = repo.Create(ctx, stored)
			require.NoError(t, err)
			caller := runbooks.Caller{UserId: "u_1234567890", ACL: grantACL(t, tc.grants...)}
			srv := newRunbookServer(repo, noEmit{}, fixedCaller{c: caller})
			require.NotNil(t, srv)

			_, getErr := srv.GetRunbook(ctx, &pbs.GetRunbookRequest{Id: "rb_0000000001"})
			_, listErr := srv.ListRunbooks(ctx, &pbs.ListRunbooksRequest{ScopeId: "global"})
			_, delErr := srv.DeleteRunbook(ctx, &pbs.DeleteRunbookRequest{Id: "rb_0000000001"})
			if tc.readOnlyOK {
				assert.NoError(t, getErr)
				assert.Equal(t, codes.PermissionDenied, status.Code(listErr), "list")
				assert.Equal(t, codes.PermissionDenied, status.Code(delErr), "delete")
			} else if !tc.allowed {
				for _, e := range []struct {
					name string
					err  error
				}{{"get", getErr}, {"list", listErr}, {"delete", delErr}} {
					assert.Equal(t, codes.PermissionDenied, status.Code(e.err), e.name)
				}
			} else {
				assert.NoError(t, listErr)
				assert.NoError(t, getErr)
				assert.NoError(t, delErr)
			}

			// Create is served only with an explicit create grant (see
			// TestRunbookCreate_GrantRequired); none of the cases above grant it.
			_, err = srv.CreateRunbook(ctx, &pbs.CreateRunbookRequest{Item: pinnedItem()})
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}

// TestRunbookReadDelete_GrantInOtherScopeRefused checks that a grant scoped
// to a different scope never covers a runbook in the global scope.
func TestRunbookReadDelete_GrantInOtherScopeRefused(t *testing.T) {
	ctx := context.Background()
	p, err := perms.Parse(ctx, perms.GrantTuple{RoleScopeId: "o_1234567890", GrantScopeId: "o_1234567890", Grant: "ids=*;type=runbook;actions=read,list,delete"})
	require.NoError(t, err)
	repo := runbook.NewMemRepository()
	def := runbook.Definition{Name: "restart", Interpreter: runbook.InterpreterPosixSh, Script: []byte("echo hi\n")}
	stored, err := runbook.NewStoredDefinition("rb_0000000001", "global", def, "0123456789abcdef0123456789abcdef01234567", "runbooks/restart.sh")
	require.NoError(t, err)
	_, err = repo.Create(ctx, stored)
	require.NoError(t, err)
	srv := newRunbookServer(repo, noEmit{}, fixedCaller{c: runbooks.Caller{UserId: "u_1234567890", ACL: perms.NewACL(p)}})
	require.NotNil(t, srv)
	_, getErr := srv.GetRunbook(ctx, &pbs.GetRunbookRequest{Id: "rb_0000000001"})
	_, listErr := srv.ListRunbooks(ctx, &pbs.ListRunbooksRequest{ScopeId: "global"})
	_, delErr := srv.DeleteRunbook(ctx, &pbs.DeleteRunbookRequest{Id: "rb_0000000001"})
	assert.Equal(t, codes.PermissionDenied, status.Code(getErr), "get")
	assert.Equal(t, codes.PermissionDenied, status.Code(listErr), "list")
	assert.Equal(t, codes.PermissionDenied, status.Code(delErr), "delete")
}

// TestRunbookService_UnregisteredIsUnimplemented checks that a gRPC server
// without the runbook service (the fail-closed state the HTTP gateway proxies
// to) answers with a clean Unimplemented status, not an internal error.
func TestRunbookService_UnregisteredIsUnimplemented(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s := grpc.NewServer()
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	_, err = pbs.NewRunbookServiceClient(conn).GetRunbook(context.Background(), &pbs.GetRunbookRequest{Id: "rb_0000000001"})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
}

// pinnedItem is a valid pin-only runbook: full commit SHA and script path, no
// script bytes.
func pinnedItem() *runbookpb.Runbook {
	return &runbookpb.Runbook{
		ScopeId:     "global",
		Name:        "restart",
		Interpreter: "sh",
		CommitSha:   "0123456789abcdef0123456789abcdef01234567",
		ScriptPath:  "runbooks/restart.sh",
	}
}

// TestRunbookCreate_GrantRequired checks that the wrapper serves pin-only
// create and that only an explicit runbook create grant allows it.
func TestRunbookCreate_GrantRequired(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		grants  []string
		allowed bool
	}{
		{"no grants", nil, false},
		{"wildcard type", []string{"ids=*;type=*;actions=*"}, false},
		{"read only", []string{"ids=*;type=runbook;actions=read,list"}, false},
		{"explicit create", []string{"ids=*;type=runbook;actions=create"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := runbook.NewMemRepository()
			caller := runbooks.Caller{UserId: "u_1234567890", ACL: grantACL(t, tc.grants...)}
			srv := newRunbookServer(repo, noEmit{}, fixedCaller{c: caller})
			require.NotNil(t, srv)
			resp, err := srv.CreateRunbook(ctx, &pbs.CreateRunbookRequest{Item: pinnedItem()})
			if tc.allowed {
				require.NoError(t, err)
				assert.NotEmpty(t, resp.GetItem().GetId())
				assert.Empty(t, resp.GetItem().GetScriptSha256(), "created definitions are unverified")
			} else {
				assert.Equal(t, codes.PermissionDenied, status.Code(err))
			}
		})
	}
}

// TestRunbookUpdate_GrantRequired checks that the wrapper serves pin-only
// update and that only an explicit runbook update grant allows it. A stale
// version is refused even when the grant is present.
func TestRunbookUpdate_GrantRequired(t *testing.T) {
	ctx := context.Background()
	repo := runbook.NewMemRepository()
	seed := newRunbookServer(repo, noEmit{}, fixedCaller{c: runbooks.Caller{UserId: "u_1234567890", ACL: grantACL(t, "ids=*;type=runbook;actions=create")}})
	created, err := seed.CreateRunbook(ctx, &pbs.CreateRunbookRequest{Item: pinnedItem()})
	require.NoError(t, err)
	id := created.GetItem().GetId()
	version := created.GetItem().GetVersion()
	require.NotEmpty(t, id)
	require.NotZero(t, version)

	updated := pinnedItem()
	updated.Name = "restart-2"
	updated.Version = version

	for _, tc := range []struct {
		name    string
		grants  []string
		version uint32
		code    codes.Code
	}{
		{"no grants", nil, version, codes.PermissionDenied},
		{"wildcard type", []string{"ids=*;type=*;actions=*"}, version, codes.PermissionDenied},
		{"create only", []string{"ids=*;type=runbook;actions=create"}, version, codes.PermissionDenied},
		{"explicit update, stale version", []string{"ids=*;type=runbook;actions=update"}, version + 100, codes.Unknown},
		{"explicit update", []string{"ids=*;type=runbook;actions=update"}, version, codes.OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := runbooks.Caller{UserId: "u_1234567890", ACL: grantACL(t, tc.grants...)}
			srv := newRunbookServer(repo, noEmit{}, fixedCaller{c: caller})
			item := pinnedItem()
			item.Name = updated.Name
			item.Version = tc.version
			resp, err := srv.UpdateRunbook(ctx, &pbs.UpdateRunbookRequest{Id: id, Item: item})
			if tc.code == codes.OK {
				require.NoError(t, err)
				assert.Equal(t, "restart-2", resp.GetItem().GetName())
				assert.Empty(t, resp.GetItem().GetScriptSha256(), "updated definitions stay unverified")
				return
			}
			require.Error(t, err)
			if tc.code == codes.Unknown {
				assert.NotEqual(t, codes.PermissionDenied, status.Code(err), "a stale version is not a grant failure")
				return
			}
			assert.Equal(t, tc.code, status.Code(err))
		})
	}
}
