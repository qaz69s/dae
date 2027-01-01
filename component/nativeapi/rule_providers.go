/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package nativeapi

import (
	"context"
	"net/http"
	"strings"
)

// RuleProvider is one rule_provider entry of the running configuration.
type RuleProvider struct {
	Name     string `json:"name"`
	Behavior string `json:"behavior"`
	Format   string `json:"format"`
	// Kind is "url" for a downloaded provider and "file" for a local one.
	Kind        string  `json:"kind"`
	URLRedacted *string `json:"url_redacted"`
	Path        *string `json:"path"`
	// RuleCount is the number of usable entries loaded; 0 while pending.
	RuleCount uint64 `json:"rule_count"`
	// SkippedCount is the number of entries dae cannot express.
	SkippedCount    uint64  `json:"skipped_count"`
	IntervalSeconds uint64  `json:"interval_seconds"`
	UpdatedAt       *string `json:"updated_at"`
	// Status is "loaded" or "pending" (a url provider not downloaded yet).
	Status    string     `json:"status"`
	LastError *SafeError `json:"last_error"`
}

// RuleProviderList is the body of GET /api/v1/rule-providers.
type RuleProviderList struct {
	Providers []RuleProvider `json:"providers"`
}

// RuleProviderProvider serves the rule_provider section.
type RuleProviderProvider interface {
	ListRuleProviders(ctx context.Context) (RuleProviderList, error)
	// RefreshRuleProvider downloads one url provider now and queues a reload
	// when its content changed. It returns the provider as it stands after
	// the download.
	RefreshRuleProvider(ctx context.Context, name string) (RuleProvider, error)
}

func (s *Server) SetRuleProviderProvider(provider RuleProviderProvider) {
	if s == nil {
		return
	}
	s.ruleProviders = provider
}

func (s *Server) handleRuleProviders(w http.ResponseWriter, r *http.Request) {
	requestID := requestIDFromContext(r.Context())
	if s.ruleProviders == nil {
		writeError(w, requestID, http.StatusNotFound, codeCapabilityNotSupported, "resource is not supported by this engine")
		return
	}
	if !isReadMethod(r.Method) {
		writeMethodNotAllowed(w, requestID, "GET, HEAD")
		return
	}
	list, err := s.ruleProviders.ListRuleProviders(r.Context())
	if err != nil {
		s.writeProviderFailure(w, requestID, err)
		return
	}
	if list.Providers == nil {
		list.Providers = []RuleProvider{}
	}
	writeJSON(w, http.StatusOK, list)
}

// handleRuleProvider serves /api/v1/rule-providers/{name}[/refresh].
func (s *Server) handleRuleProvider(w http.ResponseWriter, r *http.Request) {
	requestID := requestIDFromContext(r.Context())
	if s.ruleProviders == nil {
		writeError(w, requestID, http.StatusNotFound, codeCapabilityNotSupported, "resource is not supported by this engine")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/rule-providers/")
	refresh := strings.HasSuffix(rest, "/refresh")
	name := strings.TrimSuffix(rest, "/refresh")
	if name == "" || strings.Contains(name, "/") {
		writeError(w, requestID, http.StatusNotFound, codeResourceNotFound, "resource not found")
		return
	}
	if refresh {
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, requestID, "POST")
			return
		}
		provider, err := s.ruleProviders.RefreshRuleProvider(r.Context(), name)
		if err != nil {
			s.writeProviderFailure(w, requestID, err)
			return
		}
		writeJSON(w, http.StatusOK, provider)
		return
	}
	if !isReadMethod(r.Method) {
		writeMethodNotAllowed(w, requestID, "GET, HEAD")
		return
	}
	list, err := s.ruleProviders.ListRuleProviders(r.Context())
	if err != nil {
		s.writeProviderFailure(w, requestID, err)
		return
	}
	for _, p := range list.Providers {
		if p.Name == name {
			writeJSON(w, http.StatusOK, p)
			return
		}
	}
	writeError(w, requestID, http.StatusNotFound, codeResourceNotFound, "rule provider not found")
}
