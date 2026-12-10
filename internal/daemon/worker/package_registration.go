// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package worker

import (
	_ "github.com/paktek123/boundary-unlimited/internal/daemon/worker/proxy/kube"
	_ "github.com/paktek123/boundary-unlimited/internal/daemon/worker/proxy/ssh"
	_ "github.com/paktek123/boundary-unlimited/internal/daemon/worker/proxy/tcp"
)
