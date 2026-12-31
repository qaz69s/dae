/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"testing"

	"github.com/daeuniverse/dae/config"
)

func TestGroupIcon(t *testing.T) {
	if groupIcon(nil) != nil {
		t.Fatal("nil group must report no icon")
	}
	if groupIcon(&config.Group{Icon: "  "}) != nil {
		t.Fatal("blank icon must report no icon")
	}
	got := groupIcon(&config.Group{Icon: " https://example.com/a.svg "})
	if got == nil || *got != "https://example.com/a.svg" {
		t.Fatalf("icon = %v", got)
	}
}
