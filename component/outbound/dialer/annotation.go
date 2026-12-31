/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"fmt"
	"strings"
	"time"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

const (
	AnnotationKey_AddLatency  = "add_latency"
	AnnotationKey_DialerProxy = "dialer_proxy"
)

type Annotation struct {
	AddLatency time.Duration
	// DialerProxy names the transit group the nodes selected by this filter
	// line dial through (filter annotation [dialer_proxy: <group>]). After
	// DialerSet.FilterAndAnnotateWithDialerProxy it holds the effective
	// transit: the annotation's own group, else the group-level dialer_proxy,
	// else empty for a direct first hop.
	DialerProxy string
}

func NewAnnotation(annotation []*config_parser.Param) (*Annotation, error) {
	var anno Annotation
	for _, param := range annotation {
		switch param.Key {
		case AnnotationKey_AddLatency:
			latency, err := time.ParseDuration(param.Val)
			if err != nil {
				return nil, fmt.Errorf("incorrect latency format: %w", err)
			}
			// Only the first setting is valid.
			if anno.AddLatency == 0 {
				anno.AddLatency = latency
			}
		case AnnotationKey_DialerProxy:
			via := strings.TrimSpace(param.Val)
			if via == "" {
				return nil, fmt.Errorf("filter annotation dialer_proxy must name a group")
			}
			// Only the first setting is valid.
			if anno.DialerProxy == "" {
				anno.DialerProxy = via
			}
		default:
			return nil, fmt.Errorf("unknown filter annotation: %v", param.Key)
		}
	}
	return &anno, nil
}
