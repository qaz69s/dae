/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSelectionStoreRecordForgetPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), selectionStoreFile)
	s := loadSelectionStore(nil, path)

	s.record("Proxy", "both", "n_aaa", "HK")
	s.record("Transit", "tcp", "n_bbb", "US")

	again := loadSelectionStore(nil, path)
	got := again.snapshot()
	if p := got["Proxy"]; p.TCP == nil || p.UDP == nil || p.TCP.ID != "n_aaa" || p.UDP.Name != "HK" {
		t.Fatalf("Proxy = %+v", p)
	}
	if tr := got["Transit"]; tr.TCP == nil || tr.TCP.ID != "n_bbb" || tr.UDP != nil {
		t.Fatalf("Transit = %+v", tr)
	}

	again.forget("Transit", "tcp")
	again.forget("Proxy", "udp")
	third := loadSelectionStore(nil, path).snapshot()
	if _, ok := third["Transit"]; ok {
		t.Fatal("a group with no stored transport must be dropped")
	}
	if p := third["Proxy"]; p.TCP == nil || p.UDP != nil {
		t.Fatalf("Proxy after forget = %+v", p)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temporary file left behind")
	}
}

func TestSelectionStoreUnreadableFileStartsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), selectionStoreFile)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSelectionStore(nil, path).snapshot(); len(got) != 0 {
		t.Fatalf("snapshot = %+v", got)
	}
}

func TestNilSelectionStoreIsInert(t *testing.T) {
	var s *selectionStore
	s.record("g", "both", "n", "x")
	s.forget("g", "both")
}
