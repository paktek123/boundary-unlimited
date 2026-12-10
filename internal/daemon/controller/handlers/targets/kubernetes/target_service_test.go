// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/boundary-unlimited/globals"
	talias "github.com/paktek123/boundary-unlimited/internal/alias/target"
	"github.com/paktek123/boundary-unlimited/internal/authtoken"
	credstatic "github.com/paktek123/boundary-unlimited/internal/credential/static"
	"github.com/paktek123/boundary-unlimited/internal/credential/vault"
	"github.com/paktek123/boundary-unlimited/internal/daemon/controller/auth"
	"github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers"
	"github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers/targets"
	_ "github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers/targets/kubernetes"
	"github.com/paktek123/boundary-unlimited/internal/db"
	pbs "github.com/paktek123/boundary-unlimited/internal/gen/controller/api/services"
	authpb "github.com/paktek123/boundary-unlimited/internal/gen/controller/auth"
	hostplugin "github.com/paktek123/boundary-unlimited/internal/host/plugin"
	hoststatic "github.com/paktek123/boundary-unlimited/internal/host/static"
	"github.com/paktek123/boundary-unlimited/internal/iam"
	"github.com/paktek123/boundary-unlimited/internal/kms"
	"github.com/paktek123/boundary-unlimited/internal/requests"
	"github.com/paktek123/boundary-unlimited/internal/scheduler"
	"github.com/paktek123/boundary-unlimited/internal/server"
	"github.com/paktek123/boundary-unlimited/internal/session"
	"github.com/paktek123/boundary-unlimited/internal/target"
	"github.com/paktek123/boundary-unlimited/internal/target/kubernetes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/protobuf/field_mask"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// kubeTestService builds the target service the same way the rdp service
// tests do, so kubernetes targets go through the real registered handler.
func kubeTestService(t *testing.T, ctx context.Context, conn *db.DB, kms *kms.Kms, wrapper wrapping.Wrapper) (targets.Service, error) {
	t.Helper()
	rw := db.New(conn)
	sche := scheduler.TestScheduler(t, conn, wrapper)
	workerRPCGracePeriod := new(atomic.Int64)
	workerRPCGracePeriod.Store(int64(server.DefaultLiveness))
	repoFn := func(o ...target.Option) (*target.Repository, error) {
		return target.NewRepository(ctx, rw, rw, kms, o...)
	}
	iamRepoFn := func() (*iam.Repository, error) {
		return iam.TestRepo(t, conn, wrapper), nil
	}
	serversRepoFn := func() (*server.Repository, error) {
		return server.NewRepository(ctx, rw, rw, kms)
	}
	sessionRepoFn := func(opts ...session.Option) (*session.Repository, error) {
		return session.NewRepository(ctx, rw, rw, kms, opts...)
	}
	staticHostRepoFn := func() (*hoststatic.Repository, error) {
		return hoststatic.NewRepository(ctx, rw, rw, kms)
	}
	pluginHostRepoFn := func() (*hostplugin.Repository, error) {
		return hostplugin.NewRepository(ctx, rw, rw, kms, sche, map[string]plgpb.HostPluginServiceClient{})
	}
	vaultCredRepoFn := func() (*vault.Repository, error) {
		return vault.NewRepository(ctx, rw, rw, kms, sche)
	}
	staticCredRepoFn := func() (*credstatic.Repository, error) {
		return credstatic.NewRepository(context.Background(), rw, rw, kms)
	}
	targetAliasRepoFn := func() (*talias.Repository, error) {
		return talias.NewRepository(ctx, rw, rw, kms)
	}
	return targets.NewService(ctx, kms, repoFn, iamRepoFn, serversRepoFn, sessionRepoFn, pluginHostRepoFn, staticHostRepoFn, vaultCredRepoFn, staticCredRepoFn, targetAliasRepoFn, nil, workerRPCGracePeriod, 1000, nil)
}

// TestKubernetesTargetService_CRUD exercises create, read, update and list of
// a kubernetes target through the target service against the database, and
// checks that invalid attributes are refused with InvalidArgument.
func TestKubernetesTargetService_CRUD(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	wrapper := db.TestWrapper(t)
	kms := kms.TestKms(t, conn, wrapper)
	rw := db.New(conn)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	iamRepoFn := func() (*iam.Repository, error) { return iamRepo, nil }
	tokenRepoFn := func() (*authtoken.Repository, error) {
		return authtoken.NewRepository(ctx, rw, rw, kms)
	}
	serversRepoFn := func() (*server.Repository, error) {
		return server.NewRepository(ctx, rw, rw, kms)
	}
	org, proj := iam.TestScopes(t, iamRepo)
	at := authtoken.TestAuthToken(t, conn, kms, org.GetPublicId())
	r := iam.TestRole(t, conn, "global")
	_ = iam.TestUserRole(t, conn, r.GetPublicId(), at.GetIamUserId())
	_ = iam.TestRoleGrant(t, conn, r.GetPublicId(), "ids=*;type=*;actions=*")
	_ = iam.TestRoleGrantScope(t, conn, r, globals.GrantScopeDescendants)
	server.TestUseCommunityFilterWorkersFn(t)

	s, err := kubeTestService(t, ctx, conn, kms, wrapper)
	require.NoError(t, err)

	requestInfo := authpb.RequestInfo{
		TokenFormat: uint32(auth.AuthTokenTypeBearer),
		PublicId:    at.GetPublicId(),
		Token:       at.GetToken(),
	}
	requestContext := context.WithValue(context.Background(), requests.ContextRequestInformationKey, &requests.RequestContext{})
	authCtx := auth.NewVerifierContext(requestContext, iamRepoFn, tokenRepoFn, serversRepoFn, kms, &requestInfo)

	newTarget := func(port, clientPort uint32) *pb.Target {
		return &pb.Target{
			ScopeId: proj.GetPublicId(),
			Name:    wrapperspb.String("kube"),
			Type:    kubernetes.Subtype.String(),
			Attrs: &pb.Target_KubernetesTargetAttributes{
				KubernetesTargetAttributes: &pb.KubernetesTargetAttributes{
					DefaultPort:       wrapperspb.UInt32(port),
					DefaultClientPort: wrapperspb.UInt32(clientPort),
				},
			},
		}
	}

	created, err := s.CreateTarget(authCtx, &pbs.CreateTargetRequest{Item: newTarget(6443, 8080)})
	require.NoError(t, err)
	id := created.GetItem().GetId()
	require.True(t, strings.HasPrefix(id, globals.KubernetesTargetPrefix), id)
	assert.Equal(t, uint32(6443), created.GetItem().GetKubernetesTargetAttributes().GetDefaultPort().GetValue())
	assert.Equal(t, uint32(8080), created.GetItem().GetKubernetesTargetAttributes().GetDefaultClientPort().GetValue())
	assert.Equal(t, kubernetes.Subtype.String(), created.GetItem().GetType())

	got, err := s.GetTarget(authCtx, &pbs.GetTargetRequest{Id: id})
	require.NoError(t, err)
	assert.Equal(t, id, got.GetItem().GetId())
	assert.Equal(t, uint32(6443), got.GetItem().GetKubernetesTargetAttributes().GetDefaultPort().GetValue())

	upd := newTarget(7443, 8080)
	upd.Version = got.GetItem().GetVersion()
	updated, err := s.UpdateTarget(authCtx, &pbs.UpdateTargetRequest{
		Id:         id,
		Item:       upd,
		UpdateMask: &field_mask.FieldMask{Paths: []string{"attributes.default_port"}},
	})
	require.NoError(t, err)
	assert.Equal(t, uint32(7443), updated.GetItem().GetKubernetesTargetAttributes().GetDefaultPort().GetValue())

	stored, err := s.GetTarget(authCtx, &pbs.GetTargetRequest{Id: id})
	require.NoError(t, err)
	assert.Equal(t, uint32(7443), stored.GetItem().GetKubernetesTargetAttributes().GetDefaultPort().GetValue())

	list, err := s.ListTargets(authCtx, &pbs.ListTargetsRequest{ScopeId: proj.GetPublicId()})
	require.NoError(t, err)
	var found bool
	for _, item := range list.GetItems() {
		if item.GetId() == id {
			found = true
			assert.Equal(t, kubernetes.Subtype.String(), item.GetType())
		}
	}
	assert.True(t, found, "created kubernetes target not in list")

	for _, tc := range []struct {
		name string
		item *pb.Target
	}{
		{"zero default port", newTarget(0, 8080)},
		{"port out of range", newTarget(70000, 8080)},
		{"zero client port", newTarget(6443, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.CreateTarget(authCtx, &pbs.CreateTargetRequest{Item: tc.item})
			require.Error(t, err)
			assert.ErrorIs(t, err, handlers.ApiErrorWithCode(codes.InvalidArgument))
		})
	}

	badUpd := newTarget(70000, 8080)
	badUpd.Version = got.GetItem().GetVersion()
	_, err = s.UpdateTarget(authCtx, &pbs.UpdateTargetRequest{
		Id:         id,
		Item:       badUpd,
		UpdateMask: &field_mask.FieldMask{Paths: []string{"attributes.default_port"}},
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, handlers.ApiErrorWithCode(codes.InvalidArgument))
}
