package main

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Golden vectors: real (hex address, bech32) pairs observed on cosmoshub-4
// (from the bank dump's address_hex / address_bech32 columns). If the BIP-173
// encoder is correct, these must round-trip exactly.
func TestToBech32Golden(t *testing.T) {
	cases := []struct {
		hexAddr string
		want    string
	}{
		{"286ba8caf3d5f3aef9be0874104cb1505de60279", "cosmos19p463jhn6he6a7d7pp6pqn932pw7vqneu2kdty"},
		{"5223f46343329195cc91a1cfe802a86d98069dcd", "cosmos12g3lgc6rx2getny35887sq4gdkvqd8wdvk7wan"},
	}
	for _, c := range cases {
		addr, err := hex.DecodeString(c.hexAddr)
		require.NoError(t, err)
		assert.Equal(t, c.want, toBech32("cosmos", addr))
	}
}

func TestToBech32Empty(t *testing.T) {
	addr, _ := hex.DecodeString("286ba8caf3d5f3aef9be0874104cb1505de60279")
	assert.Empty(t, toBech32("", addr), "empty hrp → empty (fall back to hex)")
	assert.Empty(t, toBech32("cosmos", nil), "empty address → empty")
}
