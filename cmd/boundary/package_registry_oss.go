// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	// Enable tcp, ssh and rdp target support.
	_ "github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers/targets/kubernetes"
	_ "github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers/targets/rdp"
	_ "github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers/targets/ssh"
	_ "github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers/targets/tcp"
	_ "github.com/paktek123/boundary-unlimited/internal/event/netsink"
	_ "github.com/paktek123/boundary-unlimited/internal/target/kubernetes"
	_ "github.com/paktek123/boundary-unlimited/internal/target/rdp"
	_ "github.com/paktek123/boundary-unlimited/internal/target/ssh"
	_ "github.com/paktek123/boundary-unlimited/internal/target/tcp"
)
