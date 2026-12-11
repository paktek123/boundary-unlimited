// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package common

import (
	"github.com/paktek123/boundary-unlimited/internal/alias"
	"github.com/paktek123/boundary-unlimited/internal/alias/target"
	"github.com/paktek123/boundary-unlimited/internal/auth"
	"github.com/paktek123/boundary-unlimited/internal/auth/ldap"
	"github.com/paktek123/boundary-unlimited/internal/auth/oidc"
	"github.com/paktek123/boundary-unlimited/internal/auth/password"
	"github.com/paktek123/boundary-unlimited/internal/billing"
	"github.com/paktek123/boundary-unlimited/internal/credential"
	credstatic "github.com/paktek123/boundary-unlimited/internal/credential/static"
	"github.com/paktek123/boundary-unlimited/internal/credential/vault"
	"github.com/paktek123/boundary-unlimited/internal/host"
	pluginhost "github.com/paktek123/boundary-unlimited/internal/host/plugin"
	"github.com/paktek123/boundary-unlimited/internal/host/static"
	"github.com/paktek123/boundary-unlimited/internal/iam"
	"github.com/paktek123/boundary-unlimited/internal/plugin"
	"github.com/paktek123/boundary-unlimited/internal/server"
	"github.com/paktek123/boundary-unlimited/internal/session"
	pluginstorage "github.com/paktek123/boundary-unlimited/internal/storage/plugin"
)

type (
	AuthTokenRepoFactory           = oidc.AuthTokenRepoFactory
	VaultCredentialRepoFactory     = func() (*vault.Repository, error)
	StaticCredentialRepoFactory    = func() (*credstatic.Repository, error)
	CredentialStoreRepoFactory     func() (*credential.StoreRepository, error)
	HostCatalogRepoFactory         func() (*host.CatalogRepository, error)
	IamRepoFactory                 = iam.IamRepoFactory
	OidcAuthRepoFactory            = oidc.OidcRepoFactory
	LdapAuthRepoFactory            = ldap.RepoFactory
	PasswordAuthRepoFactory        func() (*password.Repository, error)
	AuthMethodRepoFactory          func() (*auth.AuthMethodRepository, error)
	ServersRepoFactory             func() (*server.Repository, error)
	StaticRepoFactory              func() (*static.Repository, error)
	PluginHostRepoFactory          func() (*pluginhost.Repository, error)
	PluginRepoFactory              func() (*plugin.Repository, error)
	ConnectionRepoFactory          func() (*session.ConnectionRepository, error)
	WorkerAuthRepoStorageFactory   func() (*server.WorkerAuthRepositoryStorage, error)
	PluginStorageBucketRepoFactory func() (*pluginstorage.Repository, error)
	BillingRepoFactory             func() (*billing.Repository, error)
	AliasRepoFactory               func() (*alias.Repository, error)
	TargetAliasRepoFactory         func() (*target.Repository, error)
)
