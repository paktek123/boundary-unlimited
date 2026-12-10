// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"

	"github.com/paktek123/boundary-unlimited/internal/cmd"
)

func main() {
	os.Exit(cmd.Run(os.Args[1:]))
}
