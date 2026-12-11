// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"context"

	"github.com/paktek123/boundary-unlimited/internal/db"
	"github.com/paktek123/boundary-unlimited/internal/errors"
)

// PublicId prefixes for the resources in the plugin package.
const (
	PluginPrefix = "pl"
)

func newPluginId(ctx context.Context) (string, error) {
	id, err := db.NewPublicId(ctx, PluginPrefix)
	if err != nil {
		return "", errors.Wrap(ctx, err, "plugin.newPluginId")
	}
	return id, nil
}
