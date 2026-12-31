/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/control"
	"github.com/sirupsen/logrus"
)

// Persisted runtime selections, after mihomo's profile.store-selected: every
// choice made through the API (a selector's member, or a pin on an automatic
// group) is written to a small file beside the configuration and applied
// again to each generation the engine builds, so a reload or a restart keeps
// what the user picked instead of falling back to the configured default.
//
// Members are keyed by their stable member ID, with the node name kept as a
// fallback for a node whose link changed (a subscription that rewrote a
// parameter) but kept its name. An entry whose group or member is gone is
// skipped and left in the file, so it applies again once the node returns.

const selectionStoreFile = "selected.json"

type storedMember struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

type storedGroupSelection struct {
	TCP *storedMember `json:"tcp,omitempty"`
	UDP *storedMember `json:"udp,omitempty"`
}

type selectionFile struct {
	Version int                              `json:"version"`
	Groups  map[string]*storedGroupSelection `json:"groups"`
}

type selectionStore struct {
	mu   sync.Mutex
	path string
	data selectionFile
	log  *logrus.Logger
}

var (
	selectionStoreMu   sync.Mutex
	selectionStoreInst *selectionStore
)

// activeSelectionStore returns the store for the running configuration, or
// nil when dae runs without a configuration file (tests, validate).
func activeSelectionStore(log *logrus.Logger) *selectionStore {
	if cfgFile == "" {
		return nil
	}
	path := filepath.Join(filepath.Dir(cfgFile), selectionStoreFile)
	selectionStoreMu.Lock()
	defer selectionStoreMu.Unlock()
	if selectionStoreInst == nil || selectionStoreInst.path != path {
		selectionStoreInst = loadSelectionStore(log, path)
	}
	return selectionStoreInst
}

func loadSelectionStore(log *logrus.Logger, path string) *selectionStore {
	s := &selectionStore{
		path: path,
		data: selectionFile{Version: 1, Groups: map[string]*storedGroupSelection{}},
		log:  log,
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && log != nil {
			log.WithError(err).Warnln("[Selection] cannot read stored selections; starting empty")
		}
		return s
	}
	var parsed selectionFile
	if err := json.Unmarshal(b, &parsed); err != nil {
		if log != nil {
			log.WithError(err).Warnln("[Selection] stored selections are unreadable; starting empty")
		}
		return s
	}
	if parsed.Groups != nil {
		s.data.Groups = parsed.Groups
	}
	return s
}

// saveLocked writes the file atomically: a crash mid-write leaves the
// previous copy rather than a truncated one.
func (s *selectionStore) saveLocked() error {
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *selectionStore) slots(network string) []func(*storedGroupSelection) **storedMember {
	tcp := func(g *storedGroupSelection) **storedMember { return &g.TCP }
	udp := func(g *storedGroupSelection) **storedMember { return &g.UDP }
	switch network {
	case "tcp":
		return []func(*storedGroupSelection) **storedMember{tcp}
	case "udp":
		return []func(*storedGroupSelection) **storedMember{udp}
	default:
		return []func(*storedGroupSelection) **storedMember{tcp, udp}
	}
}

// record stores the member chosen for a group on network (tcp, udp, both).
func (s *selectionStore) record(group, network, memberID, memberName string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.data.Groups[group]
	if entry == nil {
		entry = &storedGroupSelection{}
		s.data.Groups[group] = entry
	}
	for _, slot := range s.slots(network) {
		*slot(entry) = &storedMember{ID: memberID, Name: memberName}
	}
	s.persistLocked()
}

// forget drops a group's stored choice on network (an automatic group's pin
// was cleared, so the policy chooses again after a reload too).
func (s *selectionStore) forget(group, network string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.data.Groups[group]
	if entry == nil {
		return
	}
	for _, slot := range s.slots(network) {
		*slot(entry) = nil
	}
	if entry.TCP == nil && entry.UDP == nil {
		delete(s.data.Groups, group)
	}
	s.persistLocked()
}

func (s *selectionStore) persistLocked() {
	if err := s.saveLocked(); err != nil && s.log != nil {
		s.log.WithError(err).Warnln("[Selection] cannot save the selection; it will not survive a restart")
	}
}

func (s *selectionStore) snapshot() map[string]storedGroupSelection {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]storedGroupSelection, len(s.data.Groups))
	for name, entry := range s.data.Groups {
		if entry != nil {
			out[name] = *entry
		}
	}
	return out
}

// resolveStoredMember finds the dialer index for a stored member: by member
// ID first, then by a unique node name.
func resolveStoredMember(group *outbound.DialerGroup, member *storedMember) (int, bool) {
	if member == nil {
		return 0, false
	}
	members, indexByID := groupMembers(group)
	if index, ok := indexByID[member.ID]; ok {
		return index, true
	}
	if member.Name == "" {
		return 0, false
	}
	found := -1
	for _, m := range members {
		if m.Name != member.Name {
			continue
		}
		if found >= 0 {
			return 0, false // ambiguous name: do not guess
		}
		found = indexByID[m.ID]
	}
	return found, found >= 0
}

// applyStoredSelections replays the stored choices onto the groups of a
// freshly built control plane. A selector takes the member as its runtime
// choice; an automatic policy takes it as a pin; a fixed group is left alone.
func applyStoredSelections(log *logrus.Logger, plane *control.ControlPlane, store *selectionStore) {
	if plane == nil || store == nil {
		return
	}
	stored := store.snapshot()
	if len(stored) == 0 {
		return
	}
	for _, group := range plane.OutboundGroups() {
		if group == nil {
			continue
		}
		entry, ok := stored[group.Name]
		if !ok {
			continue
		}
		policy := group.GetSelectionPolicy()
		selectable := policy == consts.DialerSelectionPolicy_Select
		if !selectable && !policy.SupportsOverride() {
			continue
		}
		applied := false
		for _, item := range []struct {
			network outbound.SelectionNetwork
			member  *storedMember
		}{
			{outbound.SelectionNetworkTCP, entry.TCP},
			{outbound.SelectionNetworkUDP, entry.UDP},
		} {
			index, ok := resolveStoredMember(group, item.member)
			if !ok {
				continue
			}
			var err error
			if selectable {
				_, err = group.SetSelection(item.network, index)
			} else {
				_, err = group.SetOverride(item.network, index)
			}
			if err != nil {
				if log != nil {
					log.WithError(err).Warnf("[Selection] cannot restore the choice of group %q", group.Name)
				}
				continue
			}
			applied = true
		}
		if applied && !selectable {
			plane.RepublishOutboundConnectivity(group)
		}
	}
}
