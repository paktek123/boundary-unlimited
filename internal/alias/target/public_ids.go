// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package target

import (
	"context"

	"github.com/paktek123/boundary-unlimited/globals"
	"github.com/paktek123/boundary-unlimited/internal/alias"
	"github.com/paktek123/boundary-unlimited/internal/db"
	"github.com/paktek123/boundary-unlimited/internal/errors"
	"github.com/paktek123/boundary-unlimited/internal/types/resource"
)

func init() {
	globals.RegisterPrefixToResourceInfo(globals.TargetAliasPrefix, resource.Alias, alias.Domain, Subtype)
}

// PublicId prefixes for the resources in the static package.
const (
	Subtype = globals.Subtype("target")
)

// newAliasId creates a new id for a target alias.
func newAliasId(ctx context.Context) (string, error) {
	const op = "target.newAliasId"
	id, err := db.NewPublicId(ctx, globals.TargetAliasPrefix)
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	return id, nil
}
