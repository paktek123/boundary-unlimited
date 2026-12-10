// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"context"

	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/boundary-unlimited/internal/db"
	"github.com/paktek123/boundary-unlimited/internal/errors"
	"github.com/paktek123/boundary-unlimited/internal/kms"
	"github.com/paktek123/boundary-unlimited/internal/scheduler"
)

// RegisterJobs registers plugin host related jobs with the provided scheduler.
func RegisterJobs(ctx context.Context, scheduler *scheduler.Scheduler, r db.Reader, w db.Writer, kms *kms.Kms, plgm map[string]plgpb.HostPluginServiceClient) error {
	const op = "plugin.RegisterJobs"
	setSyncJob, err := newSetSyncJob(ctx, r, w, kms, plgm)
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if err = scheduler.RegisterJob(ctx, setSyncJob); err != nil {
		return errors.Wrap(ctx, err, op, errors.WithMsg("set sync job"))
	}
	orphanedHostCleanupJob, err := newOrphanedHostCleanupJob(ctx, r, w, kms)
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if err = scheduler.RegisterJob(ctx, orphanedHostCleanupJob); err != nil {
		return errors.Wrap(ctx, err, op, errors.WithMsg("orphaned host cleanup job"))
	}

	return nil
}
