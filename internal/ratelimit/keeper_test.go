package ratelimit

import (
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

func TestKeeper_KeepsOverflowBucketWhenToolLimitsUnchanged(t *testing.T) {
	cfg := config.RateLimitConfig{Enabled: true, RPS: 1000, Burst: 1000, PerTool: true, ToolRPS: 0.001, ToolBurst: 1}
	k := NewKeeper()
	long := strings.Repeat("n", maxToolNameLen+1)
	a := k.For(cfg)
	if !a.getToolLimiter(long).Allow() || a.getToolLimiter(long).Allow() {
		t.Fatal("overflow bucket should hold exactly one token")
	}
	b := k.For(cfg)
	if b.getToolLimiter(long).Allow() {
		t.Error("overflow bucket refilled by For")
	}
	cfg.ToolBurst = 2
	if !k.For(cfg).getToolLimiter(long).Allow() {
		t.Error("changed tool limits kept the old overflow bucket")
	}
}

func TestKeeper_NilBuildsFreshLimiter(t *testing.T) {
	var k *Keeper
	cfg := config.RateLimitConfig{Enabled: true, RPS: 1, Burst: 1}
	first, second := k.For(cfg), k.For(cfg)
	if first == second {
		t.Error("nil keeper returned a shared limiter")
	}
}

func TestKeeper_SameSettingsSameGlobalBucket(t *testing.T) {
	cfg := config.RateLimitConfig{Enabled: true, RPS: 0.001, Burst: 1}
	k := NewKeeper()
	a, b := k.For(cfg), k.For(cfg)
	if a.global != b.global {
		t.Error("global bucket not carried over")
	}
	cfg.Burst = 0 // defaults to 1: same bucket parameters
	if k.For(cfg).global != b.global {
		t.Error("burst 0 and 1 are the same bucket")
	}
}

// With tool_rps and tool_burst unset the per-tool buckets are built from rps
// and burst, so changing those starts them full again; changing only the
// global bucket's settings when tool_rps is set does not.
func TestKeeper_ToolBucketsFallBackToGlobalSettings(t *testing.T) {
	k := NewKeeper()
	cfg := config.RateLimitConfig{Enabled: true, RPS: 0.001, Burst: 1, PerTool: true}
	a := k.For(cfg)
	if !a.getToolLimiter("t").Allow() || a.getToolLimiter("t").Allow() {
		t.Fatal("bucket should hold one token")
	}
	if k.For(cfg).getToolLimiter("t").Allow() {
		t.Error("unchanged settings refilled the tool bucket")
	}
	cfg.RPS = 0.002
	if !k.For(cfg).getToolLimiter("t").Allow() {
		t.Error("rps changed with tool_rps unset: the tool bucket should start full")
	}
}
