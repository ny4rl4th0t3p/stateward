package istore

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestCapFromLimit locks the adaptive fd-cache sizing policy: half the soft
// limit, headroom on small limits, clamped to [64, 8192], with a fallback when
// the limit is unknown.
func TestCapFromLimit(t *testing.T) {
	cases := []struct {
		name string
		soft int
		want int
	}{
		{"unknown -> fallback", 0, 512},
		{"negative -> fallback", -1, 512},
		{"default 1024 -> half", 1024, 512},
		{"node host 65535 -> maxCap", 65535, 8192},
		{"unlimited (clamped) -> maxCap", 1 << 20, 8192},
		{"small 200 -> leaves headroom", 200, 72}, // 200-128, since 100 would crowd headroom
		{"exactly 2*headroom -> half", 256, 128},
		{"tiny 100 -> floor", 100, 64},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := capFromLimit(c.soft)
			assert.Equal(t, c.want, got)
			if c.soft > 0 {
				assert.GreaterOrEqual(t, got, 64, "never below the floor")
				assert.LessOrEqual(t, got, 8192, "never above the ceiling")
			}
		})
	}
}
