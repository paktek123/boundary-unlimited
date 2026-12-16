// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package sequential

import (
	// Enable tcp target support.
	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/tcp"
	_ "github.com/paktek123/hadd/internal/target/tcp"
)
