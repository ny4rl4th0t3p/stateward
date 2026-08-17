package main

import "strings"

// Minimal bech32 encoder (BIP-173), hand-rolled to avoid a dependency for what
// is a display-only convenience — stateward always emits the raw hex address
// too, so the bech32 rendering is a nicety, not a source of truth. Encoding only
// (we never need to decode a bech32 string in this tool).
//
// bech32 = <hrp> "1" <data-part> where the data part is the payload re-grouped
// from 8-bit bytes into 5-bit symbols, plus a 6-symbol checksum, each symbol
// mapped through the charset below.

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// toBech32 renders a byte address as a bech32 string with the given human-
// readable prefix (e.g. "cosmos"). Returns "" if hrp is empty or encoding is not
// possible — callers fall back to hex, which is always emitted.
func toBech32(hrp string, addr []byte) string {
	if hrp == "" || len(addr) == 0 {
		return ""
	}
	conv, ok := convertBits(addr, 8, 5, true)
	if !ok {
		return ""
	}
	sum := bech32Checksum(hrp, conv)
	var b strings.Builder
	b.WriteString(hrp)
	b.WriteByte('1')
	for _, x := range conv {
		b.WriteByte(bech32Charset[x])
	}
	for _, x := range sum {
		b.WriteByte(bech32Charset[x])
	}
	return b.String()
}

// convertBits regroups a byte slice from `from`-bit groups into `to`-bit groups
// (here 8→5 for encoding). With pad=true a final partial group is zero-padded.
// Returns ok=false only on malformed input (cannot happen for 8→5 with pad).
func convertBits(data []byte, from, to uint, pad bool) ([]byte, bool) {
	var acc uint
	var bits uint
	var out []byte
	maxv := uint((1 << to) - 1)
	for _, b := range data {
		acc = (acc << from) | uint(b)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(to-bits))&maxv))
		}
	} else if bits >= from || (acc<<(to-bits))&maxv != 0 {
		return nil, false
	}
	return out, true
}

// bech32Checksum computes the 6-symbol BIP-173 checksum for hrp+data.
func bech32Checksum(hrp string, data []byte) []byte {
	values := append(hrpExpand(hrp), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	polymod := bech32Polymod(values) ^ 1
	out := make([]byte, 6)
	for i := range 6 {
		out[i] = byte((polymod >> uint(5*(5-i))) & 31)
	}
	return out
}

// hrpExpand expands the human-readable part per BIP-173: high bits of each char,
// a zero separator, then low bits of each char.
func hrpExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := range len(hrp) {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := range len(hrp) {
		out = append(out, hrp[i]&31)
	}
	return out
}

// bech32Polymod is the BIP-173 checksum polynomial over GF(32).
func bech32Polymod(values []byte) uint32 {
	gen := []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := range 5 {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}
