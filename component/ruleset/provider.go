/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ruleset

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

// Provider describes one rule_provider entry of the configuration.
type Provider struct {
	Name     string
	URL      string
	Path     string
	Behavior Behavior
	Format   Format
	// Interval is how often a URL provider is refreshed. Zero disables the
	// periodic refresh (the cache is then only downloaded when missing).
	Interval time.Duration
}

const (
	// MaxDownloadSize bounds one rule-set download.
	MaxDownloadSize = 32 << 20
	// DefaultDownloadTimeout bounds one rule-set download.
	DefaultDownloadTimeout = 60 * time.Second
	// CacheDirName is the directory next to the configuration file that holds
	// downloaded rule sets.
	CacheDirName = "rules"
)

var providerNamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// ValidName reports whether name can be used as a provider name (and cache
// file name).
func ValidName(name string) bool {
	return len(name) <= 128 && providerNamePattern.MatchString(name)
}

// CachePath is where a URL provider's payload is cached.
func CachePath(configDir string, p *Provider) string {
	return filepath.Join(configDir, CacheDirName, p.Name+"."+string(p.Format))
}

// LocalPath resolves a path provider's file, relative paths against the
// configuration directory.
func LocalPath(configDir string, p *Provider) string {
	if filepath.IsAbs(p.Path) || configDir == "" {
		return p.Path
	}
	return filepath.Join(configDir, p.Path)
}

// Set is a collection of parsed rule sets by provider name.
type Set map[string]*RuleSet

// LookupRuleSet returns the named rule set.
func (s Set) LookupRuleSet(name string) (*RuleSet, error) {
	rs, ok := s[name]
	if ok && rs != nil {
		return rs, nil
	}
	if ok {
		return nil, fmt.Errorf("rule-set %q has not been downloaded yet", name)
	}
	if len(s) == 0 {
		return nil, fmt.Errorf("rule-set %q is not defined: no rule_provider is configured", name)
	}
	names := make([]string, 0, len(s))
	for n := range s {
		names = append(names, n)
	}
	sort.Strings(names)
	return nil, fmt.Errorf("rule-set %q is not defined in rule_provider (defined: %s)", name, strings.Join(names, ", "))
}

// RuleSetPending reports whether name is a configured url provider that has
// not been downloaded yet. Rules referencing it are left out of the
// generation until it is fetched.
func (s Set) RuleSetPending(name string) bool {
	rs, ok := s[name]
	return ok && rs == nil
}

// Loader loads rule providers from local files, the download cache and the
// network.
type Loader struct {
	Log *logrus.Logger
	// ConfigDir is the directory of the configuration file; the cache lives
	// in ConfigDir/rules.
	ConfigDir string
	// Client returns the HTTP client downloads use. nil disables downloads.
	Client func() *http.Client
	// Timeout bounds one download. Zero uses DefaultDownloadTimeout.
	Timeout time.Duration
	// MaxSize bounds one download. Zero uses MaxDownloadSize.
	MaxSize int64
	// Now is the clock; nil uses time.Now.
	Now func() time.Time
}

func (l *Loader) log() *logrus.Logger {
	if l.Log != nil {
		return l.Log
	}
	return logrus.StandardLogger()
}

func (l *Loader) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// ErrNotDownloaded marks a url provider that has no usable cache yet.
var ErrNotDownloaded = errors.New("not downloaded yet")

// LoadAll loads every provider from local files and the download cache. It
// never touches the network: a url provider without a usable cache is left
// out of the configuration for now, as a nil entry of the returned set (see
// Set.RuleSetPending), and is listed in pending so the caller can download it
// through the running control plane. The first hard failure (a path provider
// that cannot be read or parsed) is returned with the provider name in it.
func (l *Loader) LoadAll(providers []Provider) (set Set, pending []Provider, err error) {
	set = make(Set, len(providers))
	for i := range providers {
		p := &providers[i]
		rs, err := l.Load(p)
		if errors.Is(err, ErrNotDownloaded) {
			set[p.Name] = nil
			pending = append(pending, *p)
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		set[p.Name] = rs
	}
	return set, pending, nil
}

// Load loads one provider without downloading.
//
// A path provider is read from disk; a missing or invalid file is an error.
// A url provider is read from its cache whatever the cache's age (the
// refresher renews a stale cache through the proxy); without a usable cache
// Load returns an error wrapping ErrNotDownloaded.
func (l *Loader) Load(p *Provider) (*RuleSet, error) {
	rs, err := l.load(p)
	if err != nil {
		return nil, fmt.Errorf("rule_provider %q: %w", p.Name, err)
	}
	if summary := rs.SkippedSummary(); summary != "" {
		l.log().Warnf("rule_provider %q: skipped %s that dae cannot express", p.Name, summary)
	}
	l.log().Infof("rule_provider %q: loaded %d %s entries", p.Name, rs.Len(), p.Behavior)
	return rs, nil
}

func (l *Loader) load(p *Provider) (*RuleSet, error) {
	if p.URL == "" {
		path := LocalPath(l.ConfigDir, p)
		data, err := readFileLimited(path, l.maxSize())
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		return Parse(p.Name, data, p.Behavior, p.Format)
	}
	cachePath := CachePath(l.ConfigDir, p)
	cached, err := readFileLimited(cachePath, l.maxSize())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			l.log().Warnf("rule_provider %q: cannot read cache %s: %v", p.Name, cachePath, err)
		}
		return nil, fmt.Errorf("%w: no cache at %s", ErrNotDownloaded, cachePath)
	}
	rs, err := Parse(p.Name, cached, p.Behavior, p.Format)
	if err != nil {
		l.log().Warnf("rule_provider %q: ignoring unreadable cache %s: %v", p.Name, cachePath, err)
		return nil, fmt.Errorf("%w: unreadable cache at %s", ErrNotDownloaded, cachePath)
	}
	return rs, nil
}

// Download fetches a url provider and writes its cache. The cache is only
// written when the payload parses.
func (l *Loader) Download(ctx context.Context, p *Provider) error {
	data, _, err := l.Fetch(ctx, p)
	if err != nil {
		return fmt.Errorf("download %s: %w", redactURL(p.URL), err)
	}
	if err := WriteCache(CachePath(l.ConfigDir, p), data); err != nil {
		return fmt.Errorf("write cache: %w", err)
	}
	return nil
}

func (l *Loader) maxSize() int64 {
	if l.MaxSize > 0 {
		return l.MaxSize
	}
	return MaxDownloadSize
}

func (l *Loader) cacheStale(path string, interval time.Duration) bool {
	info, err := os.Stat(path)
	if err != nil {
		return true
	}
	return l.now().Sub(info.ModTime()) >= interval
}

// Fetch downloads a URL provider and parses it. The payload is returned only
// when it parses, so a broken download never replaces a good cache.
func (l *Loader) Fetch(ctx context.Context, p *Provider) ([]byte, *RuleSet, error) {
	if l.Client == nil {
		return nil, nil, errors.New("downloads are disabled")
	}
	timeout := l.Timeout
	if timeout <= 0 {
		timeout = DefaultDownloadTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "dae rule-provider")
	client := l.Client()
	if client == nil {
		return nil, nil, errors.New("no http client")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	maxSize := l.maxSize()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, nil, fmt.Errorf("payload exceeds %d bytes", maxSize)
	}
	rs, err := Parse(p.Name, data, p.Behavior, p.Format)
	if err != nil {
		return nil, nil, fmt.Errorf("downloaded payload is invalid: %w", err)
	}
	return data, rs, nil
}

// Refresh downloads a URL provider whose cache is older than its interval.
// It reports changed=true when the new payload differs from the cache (and
// has been written to it). An unchanged payload only renews the cache's
// modification time.
func (l *Loader) Refresh(ctx context.Context, p *Provider) (changed bool, err error) {
	if p.URL == "" || p.Interval <= 0 {
		return false, nil
	}
	cachePath := CachePath(l.ConfigDir, p)
	if !l.cacheStale(cachePath, p.Interval) {
		return false, nil
	}
	data, _, err := l.Fetch(ctx, p)
	if err != nil {
		return false, err
	}
	old, readErr := os.ReadFile(cachePath)
	if readErr == nil && bytes.Equal(old, data) {
		now := l.now()
		_ = os.Chtimes(cachePath, now, now)
		return false, nil
	}
	if err := WriteCache(cachePath, data); err != nil {
		return false, err
	}
	return true, nil
}

// WriteCache atomically replaces a cache file.
func WriteCache(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Chmod(tmpName, 0o640)
	}
	if err == nil {
		err = os.Rename(tmpName, path)
	}
	if err != nil {
		_ = os.Remove(tmpName)
	}
	return err
}

func readFileLimited(path string, maxSize int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, fmt.Errorf("file exceeds %d bytes", maxSize)
	}
	return data, nil
}

// RedactURL drops the query and user info, which may carry tokens.
func RedactURL(u string) string { return redactURL(u) }

// redactURL drops the query and user info, which may carry tokens.
func redactURL(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	if scheme, rest, ok := strings.Cut(u, "://"); ok {
		if at := strings.Index(rest, "@"); at >= 0 && at < strings.IndexByte(rest+"/", '/') {
			rest = rest[at+1:]
		}
		u = scheme + "://" + rest
	}
	return u
}

// ValidationSet builds a Set for configuration validation without touching
// the network: path providers and cached URL providers are parsed; a URL
// provider that was never downloaded gets a placeholder with one inert entry
// of its behavior, so rule references still resolve and type-check.
func ValidationSet(configDir string, providers []Provider) (Set, error) {
	set := make(Set, len(providers))
	for i := range providers {
		p := &providers[i]
		var data []byte
		var err error
		if p.URL == "" {
			path := LocalPath(configDir, p)
			if data, err = readFileLimited(path, MaxDownloadSize); err != nil {
				return nil, fmt.Errorf("rule_provider %q: read %s: %w", p.Name, path, err)
			}
		} else if data, err = readFileLimited(CachePath(configDir, p), MaxDownloadSize); err != nil {
			set[p.Name] = placeholder(p)
			continue
		}
		rs, err := Parse(p.Name, data, p.Behavior, p.Format)
		if err != nil {
			if p.URL != "" {
				set[p.Name] = placeholder(p)
				continue
			}
			return nil, fmt.Errorf("rule_provider %q: %w", p.Name, err)
		}
		set[p.Name] = rs
	}
	return set, nil
}

func placeholder(p *Provider) *RuleSet {
	rs := &RuleSet{Name: p.Name, Behavior: p.Behavior}
	switch p.Behavior {
	case BehaviorIPCIDR:
		rs.Rules = []Rule{{Func: FuncIP, Val: "192.0.2.255/32"}}
	case BehaviorClassical:
		rs.Rules = []Rule{
			{Func: FuncDomain, Key: "full", Val: p.Name + ".ruleset.invalid"},
			{Func: FuncIP, Val: "192.0.2.255/32"},
			{Func: FuncSourceIP, Val: "192.0.2.255/32"},
		}
	default:
		rs.Rules = []Rule{{Func: FuncDomain, Key: "full", Val: p.Name + ".ruleset.invalid"}}
	}
	return rs
}
