// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package recording

import (
	"context"
	"fmt"

	"github.com/paktek123/boundary-unlimited/internal/db"
	"github.com/paktek123/boundary-unlimited/internal/errors"
	"github.com/paktek123/boundary-unlimited/internal/globals"
	"github.com/paktek123/boundary-unlimited/internal/kms"
	"github.com/paktek123/boundary-unlimited/internal/scheduler"
)

// RegisterJob registers the delete session recording job with the provided scheduler.
func RegisterJob(ctx context.Context,
	s *scheduler.Scheduler,
	r db.Reader,
	w db.Writer,
	controllerExt globals.ControllerExtension,
	kms kms.GetWrapperer,
) error {
	const op = "storage.RegisterJob"
	switch {
	case s == nil:
		return errors.New(ctx, errors.InvalidParameter, op, "missing scheduler")
	case r == nil:
		return errors.New(ctx, errors.InvalidParameter, op, "missing db.Reader")
	case w == nil:
		return errors.New(ctx, errors.InvalidParameter, op, "missing db.Writer")
	case kms == nil:
		return errors.New(ctx, errors.InvalidParameter, op, "missing kms")
	}

	dsrJob, err := NewDeleteSessionRecordingJobFn(ctx, r, w, controllerExt, kms)
	if err != nil {
		return fmt.Errorf("error creating delete session recording job: %w", err)
	}
	if err := s.RegisterJob(ctx, dsrJob); err != nil {
		return errors.Wrap(ctx, err, op)
	}

	return nil
}
