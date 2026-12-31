/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestNewAnnotationDialerProxy(t *testing.T) {
	anno, err := NewAnnotation([]*config_parser.Param{
		{Key: "dialer_proxy", Val: " a "},
		{Key: "add_latency", Val: "-20ms"},
		{Key: "dialer_proxy", Val: "b"},
	})
	if err != nil {
		t.Fatalf("NewAnnotation = %v", err)
	}
	if anno.DialerProxy != "a" {
		t.Fatalf("DialerProxy = %q, want a (first setting wins)", anno.DialerProxy)
	}
	if anno.AddLatency != -20*time.Millisecond {
		t.Fatalf("AddLatency = %v", anno.AddLatency)
	}

	if _, err := NewAnnotation([]*config_parser.Param{{Key: "dialer_proxy", Val: " "}}); err == nil ||
		!strings.Contains(err.Error(), "must name a group") {
		t.Fatalf("empty dialer_proxy error = %v", err)
	}
	if _, err := NewAnnotation([]*config_parser.Param{{Key: "nope", Val: "x"}}); err == nil ||
		!strings.Contains(err.Error(), "unknown filter annotation: nope") {
		t.Fatalf("unknown key error = %v", err)
	}
}
