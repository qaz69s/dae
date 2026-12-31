//go:build unix

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package nativeapi

import (
	"path/filepath"

	"golang.org/x/sys/unix"
)

// coreExecutableWritable reports whether exe can be replaced: its directory
// must take the new file and the rename, and exe itself must be writable.
func coreExecutableWritable(exe string) bool {
	return unix.Access(filepath.Dir(exe), unix.W_OK|unix.X_OK) == nil && unix.Access(exe, unix.W_OK) == nil
}
