/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ruleset

// Decoder for mihomo's binary rule-set format (MRS).
//
// The layout follows mihomo (https://github.com/MetaCubeX/mihomo, GPL-3.0):
// rules/provider/mrs_reader.go, component/trie/domain_set_bin.go and
// component/cidr/ipcidr_set_bin.go. The domain set is mihomo's succinct
// LOUDS trie (component/trie/domain_set.go, itself derived from
// github.com/openacid/succinct). Only the reading side is reimplemented here,
// and the trie is enumerated into plain patterns instead of being queried, so
// no mihomo code or dependency is pulled in.
//
// Stream (zstd compressed):
//
//	"MRS" 0x01 | behavior byte (0 domain, 1 ipcidr, 2 classical)
//	count int64 BE | extra length int64 BE | extra bytes
//	payload
//
// Domain payload: version byte 1, then three length-prefixed (int64 BE)
// arrays: leaves []uint64, labelBitmap []uint64 (both BE words) and labels
// []byte. IP-CIDR payload: version byte 1, count int64, then count pairs of
// 16-byte from/to addresses (IPv4 as IPv4-mapped IPv6).

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/klauspost/compress/zstd"
)

var mrsMagic = [4]byte{'M', 'R', 'S', 1}

// MaxMrsDecodedSize bounds the decompressed size of one MRS payload.
const MaxMrsDecodedSize = 256 << 20

func mrsBehaviorByte(b Behavior) byte {
	switch b {
	case BehaviorDomain:
		return 0
	case BehaviorIPCIDR:
		return 1
	case BehaviorClassical:
		return 2
	}
	return 255
}

type mrsReader struct {
	buf []byte
	off int
}

func (r *mrsReader) take(n int) ([]byte, error) {
	if n < 0 || r.off+n > len(r.buf) || r.off+n < r.off {
		return nil, io.ErrUnexpectedEOF
	}
	b := r.buf[r.off : r.off+n]
	r.off += n
	return b, nil
}

func (r *mrsReader) int64() (int64, error) {
	b, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return int64(binary.BigEndian.Uint64(b)), nil
}

// length reads an int64 element count and checks that count*elemSize bytes
// remain, so a corrupt length cannot trigger a huge allocation.
func (r *mrsReader) length(elemSize int) (int, error) {
	n, err := r.int64()
	if err != nil {
		return 0, err
	}
	if n < 1 || n > int64(len(r.buf)-r.off)/int64(elemSize) {
		return 0, errors.New("length is invalid")
	}
	return int(n), nil
}

func (r *mrsReader) words() ([]uint64, error) {
	n, err := r.length(8)
	if err != nil {
		return nil, err
	}
	b, _ := r.take(n * 8)
	out := make([]uint64, n)
	for i := range out {
		out[i] = binary.BigEndian.Uint64(b[i*8:])
	}
	return out, nil
}

func decodeMrs(data []byte, behavior Behavior, set *RuleSet) error {
	dec, err := zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(MaxMrsDecodedSize))
	if err != nil {
		return err
	}
	defer dec.Close()
	raw, err := io.ReadAll(io.LimitReader(dec, MaxMrsDecodedSize+1))
	if err != nil {
		return err
	}
	if len(raw) > MaxMrsDecodedSize {
		return fmt.Errorf("decompressed payload exceeds %d bytes", MaxMrsDecodedSize)
	}
	r := &mrsReader{buf: raw}
	magic, err := r.take(4)
	if err != nil {
		return err
	}
	if !bytes.Equal(magic, mrsMagic[:]) {
		return errors.New("invalid MRS magic bytes")
	}
	bb, err := r.take(1)
	if err != nil {
		return err
	}
	if bb[0] != mrsBehaviorByte(behavior) {
		return fmt.Errorf("behavior mismatch: file has behavior byte %d, provider says %s", bb[0], behavior)
	}
	if _, err = r.int64(); err != nil { // count
		return err
	}
	extra, err := r.int64()
	if err != nil {
		return err
	}
	if extra < 0 || extra > int64(len(r.buf)-r.off) {
		return errors.New("extra length is invalid")
	}
	if _, err = r.take(int(extra)); err != nil {
		return err
	}
	switch behavior {
	case BehaviorDomain:
		return decodeMrsDomainSet(r, set)
	case BehaviorIPCIDR:
		return decodeMrsIPCIDRSet(r, set)
	default:
		return fmt.Errorf("unsupported mrs behavior %s", behavior)
	}
}

func getBit(bm []uint64, i int) bool {
	return bm[i>>6]&(1<<uint(i&63)) != 0
}

func decodeMrsDomainSet(r *mrsReader, set *RuleSet) error {
	ver, err := r.take(1)
	if err != nil {
		return err
	}
	if ver[0] != 1 {
		return fmt.Errorf("unsupported domain set version %d", ver[0])
	}
	leaves, err := r.words()
	if err != nil {
		return fmt.Errorf("leaves: %w", err)
	}
	labelBitmap, err := r.words()
	if err != nil {
		return fmt.Errorf("label bitmap: %w", err)
	}
	n, err := r.length(1)
	if err != nil {
		return fmt.Errorf("labels: %w", err)
	}
	labels, _ := r.take(n)

	bits := len(labelBitmap) * 64
	leafBits := len(leaves) * 64
	// ones[k] is the position of the k-th set bit: node k+1's labels start
	// right after it (node 0 starts at 0). This replaces mihomo's rank/select
	// index, which only a lookup needs.
	var ones []int
	for i := 0; i < bits; i++ {
		if getBit(labelBitmap, i) {
			ones = append(ones, i)
		}
	}
	isLeaf := func(node int) bool { return node < leafBits && getBit(leaves, node) }

	type frame struct{ node, bm, depth int }
	stack := []frame{{node: 0, bm: 0, depth: 0}}
	key := make([]byte, 0, 64)
	emit := func(k []byte) {
		if r, ok := mrsDomainKeyRule(k); ok {
			set.Rules = append(set.Rules, r)
		} else {
			set.skip("INVALID")
		}
	}
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if top.bm >= bits || getBit(labelBitmap, top.bm) {
			stack = stack[:len(stack)-1]
			continue
		}
		labelIdx := top.bm - top.node
		if labelIdx < 0 || labelIdx >= len(labels) {
			return errors.New("corrupt domain set: label index out of range")
		}
		child := labelIdx + 1
		if child <= top.node || child-1 >= len(ones) {
			return errors.New("corrupt domain set: bad child node")
		}
		top.bm++
		depth := top.depth
		key = append(key[:depth], labels[labelIdx])
		if isLeaf(child) {
			emit(key)
		}
		if len(stack) > len(labels)+1 {
			return errors.New("corrupt domain set: trie too deep")
		}
		stack = append(stack, frame{node: child, bm: ones[child-1] + 1, depth: depth + 1})
	}
	return nil
}

// mrsDomainKeyRule turns one stored key back into a mihomo pattern and lowers
// it. Keys are stored reversed (rune-wise) with a trailing '+' standing for
// "any subdomains", e.g. "moc.elpmaxe.+" is ".example.com".
func mrsDomainKeyRule(k []byte) (Rule, bool) {
	s := string(k)
	s = strings.TrimSuffix(s, "+")
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return domainPatternRule(string(runes))
}

func decodeMrsIPCIDRSet(r *mrsReader, set *RuleSet) error {
	ver, err := r.take(1)
	if err != nil {
		return err
	}
	if ver[0] != 1 {
		return fmt.Errorf("unsupported ipcidr set version %d", ver[0])
	}
	n, err := r.length(32)
	if err != nil {
		return fmt.Errorf("ranges: %w", err)
	}
	for range n {
		b, _ := r.take(32)
		from := netip.AddrFrom16([16]byte(b[:16])).Unmap()
		to := netip.AddrFrom16([16]byte(b[16:32])).Unmap()
		prefixes, err := rangePrefixes(from, to)
		if err != nil {
			return err
		}
		for _, p := range prefixes {
			set.Rules = append(set.Rules, Rule{Func: FuncIP, Val: p.String()})
		}
	}
	return nil
}

// lastAddr returns the highest address inside p.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	if a.Is4() {
		b := a.As4()
		for i := p.Bits(); i < 32; i++ {
			b[i/8] |= 1 << uint(7-i%8)
		}
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	for i := p.Bits(); i < 128; i++ {
		b[i/8] |= 1 << uint(7-i%8)
	}
	return netip.AddrFrom16(b)
}

// rangePrefixes splits the inclusive range [from, to] into the minimal list
// of CIDR prefixes.
func rangePrefixes(from, to netip.Addr) ([]netip.Prefix, error) {
	if !from.IsValid() || !to.IsValid() || from.Is4() != to.Is4() || to.Less(from) {
		return nil, fmt.Errorf("invalid ip range %v-%v", from, to)
	}
	var out []netip.Prefix
	total := from.BitLen()
	for {
		bits := total
		for bits > 0 {
			cand := netip.PrefixFrom(from, bits-1)
			if cand.Masked().Addr() != from || to.Less(lastAddr(cand)) {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(from, bits)
		out = append(out, p)
		last := lastAddr(p)
		if !last.Less(to) {
			return out, nil
		}
		from = last.Next()
		if !from.IsValid() {
			return out, nil
		}
	}
}
