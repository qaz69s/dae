/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"strings"
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestGroupIconDecodeAndMarshal(t *testing.T) {
	conf := parseAPIConfig(t, `
group {
    proxy {
        filter: name(a)
        policy: select
        icon: 'https://example.com/icons/proxy.png'
    }
    plain {
        filter: name(b)
        policy: min_moving_avg
    }
}
`)
	if len(conf.Group) != 2 {
		t.Fatalf("groups = %d", len(conf.Group))
	}
	if got := conf.Group[0].Icon; got != "https://example.com/icons/proxy.png" {
		t.Fatalf("icon = %q", got)
	}
	if got := conf.Group[1].Icon; got != "" {
		t.Fatalf("unset icon = %q", got)
	}

	b, err := conf.Marshal(2)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if !strings.Contains(text, "https://example.com/icons/proxy.png") {
		t.Fatalf("marshalled config lost the icon:\n%s", text)
	}
	if strings.Count(text, "icon:") != 1 {
		t.Fatalf("an unset icon must be omitted:\n%s", text)
	}

	sections, err := config_parser.Parse(text)
	if err != nil {
		t.Fatalf("re-parse: %v\n%s", err, text)
	}
	again, err := New(sections)
	if err != nil {
		t.Fatalf("re-decode: %v\n%s", err, text)
	}
	if again.Group[0].Icon != conf.Group[0].Icon {
		t.Fatalf("round trip icon = %q", again.Group[0].Icon)
	}
}
