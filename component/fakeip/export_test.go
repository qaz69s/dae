/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package fakeip

// resetForTest drops every pool.
func resetForTest() {
	registry.mu.Lock()
	registry.pools = nil
	publishLocked()
	registry.mu.Unlock()
}
