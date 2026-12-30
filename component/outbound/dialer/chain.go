/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"context"
	"errors"
	"fmt"
	"strings"

	obcommon "github.com/daeuniverse/outbound/common"
	D "github.com/daeuniverse/outbound/dialer"
)

// ErrDialerProxyUnsupported reports a node whose protocol cannot open its
// connection through an upstream dialer, so it cannot sit behind a transit.
var ErrDialerProxyUnsupported = errors.New("node cannot be chained behind dialer_proxy")

// ignoresUpstream lists link schemes whose dialer opens its own sockets
// instead of dialing through the dialer it is built on. Anywhere in a node's
// link chain, such a hop would silently bypass the transit, so the node is
// refused.
var ignoresUpstream = map[string]string{
	// tsubasa opens its session sockets itself (see
	// component/outbound/tsubasa); its next dialer only resolves names.
	"tsubasa": "tsubasa opens its own sockets and cannot dial through another node",
}

// LinkSchemes returns the scheme of every hop of a node link, landing hop
// first, for "a -> b" link chains as well as single links.
func LinkSchemes(link string) []string {
	_, linklike := obcommon.GetTagFromLinkLikePlaintext(link)
	parts := strings.Split(linklike, "->")
	schemes := make([]string, 0, len(parts))
	for _, part := range parts {
		scheme, _, ok := strings.Cut(strings.TrimSpace(part), "://")
		if !ok {
			schemes = append(schemes, "")
			continue
		}
		schemes = append(schemes, strings.ToLower(strings.TrimSpace(scheme)))
	}
	return schemes
}

// CheckChainable reports why a node link cannot be chained behind a transit,
// or nil when it can.
func CheckChainable(link string) error {
	for _, scheme := range LinkSchemes(link) {
		if reason, ok := ignoresUpstream[scheme]; ok {
			return fmt.Errorf("%w: %s", ErrDialerProxyUnsupported, reason)
		}
	}
	return nil
}

// newChainedFromLinkContext builds a node dialer whose first hop is
// gOption.UpstreamDialer. dae-DNS node resolution and sticky-IP caching are
// deliberately skipped: they resolve the node's server locally and dial the
// address directly, while behind a transit the server name is handed to the
// transit node, which resolves it on its side (as mihomo's dialer-proxy does).
func newChainedFromLinkContext(ctx context.Context, gOption *GlobalOption, iOption InstanceOption, link string, subscriptionTag string) (*Dialer, error) {
	if err := CheckChainable(link); err != nil {
		return nil, err
	}
	base := scopeTransportCacheDialer(gOption.UpstreamDialer, gOption.TransportCacheNamespace)
	d, _p, err := D.NewNetproxyDialerFromLink(base, &gOption.ExtraOption, link)
	if err != nil {
		return nil, err
	}
	p := Property{
		Property:        *_p,
		SubscriptionTag: subscriptionTag,
	}
	return NewDialerContext(ctx, d, gOption, iOption, &p), nil
}

// NewChainedDialer builds a separate instance of src whose first hop is
// option.UpstreamDialer. It never falls back to sharing src: an error means
// the node cannot be chained.
func NewChainedDialer(ctx context.Context, option *GlobalOption, src *Dialer) (*Dialer, error) {
	if option == nil || option.UpstreamDialer == nil {
		return nil, errors.New("dialer_proxy: chained option has no upstream dialer")
	}
	if src == nil || src.property == nil || src.property.Link == "" {
		return nil, errors.New("dialer_proxy: node has no link to rebuild from")
	}
	d, err := NewFromLinkWithProxyCacheContext(ctx, option, src.InstanceOption, src.property.Link, src.property.SubscriptionTag, nil)
	if err != nil {
		return nil, err
	}
	d.property = cloneProperty(src.property)
	return d, nil
}
