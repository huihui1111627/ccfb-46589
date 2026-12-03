package ipv6x_test

import (
	"net/netip"
	"testing"

	"srcsel/internal/ipv6x"
)

func TestScopeOf(t *testing.T) {
	cases := map[string]int{
		"::1":         ipv6x.ScopeNode,
		"fe80::1":     ipv6x.ScopeLink,
		"ff02::1":     ipv6x.ScopeLink,
		"2001:db8::1": ipv6x.ScopeGlobal,
		"fec0::1":     ipv6x.ScopeSite,
		"fd00::1":     ipv6x.ScopeGlobal, // ULA treated global per OS stacks
	}
	for s, want := range cases {
		if got := ipv6x.ScopeOf(netip.MustParseAddr(s)); got != want {
			t.Errorf("scope(%s)=%d want %d", s, got, want)
		}
	}
}

func TestCommonPrefixLen(t *testing.T) {
	a := netip.MustParseAddr("2001:db8:1100:1:8000::5")
	b := netip.MustParseAddr("2001:db8:1100:1:1::99")
	c := netip.MustParseAddr("2001:db8:9999::1")
	if l := ipv6x.CommonPrefixLen(a, b); l != 64 {
		t.Errorf("same-/64 different IID common prefix = %d, expected 64", l)
	}
	if l := ipv6x.CommonPrefixLen(a, c); l != 32 {
		t.Errorf("2001:0db8 shared prefix = %d, want 32 (two hextets)", l)
	}
	if ipv6x.CommonPrefixLen(a, a) != 128 {
		t.Error("identical addresses must share 128 bits")
	}
}

func TestSlaacAndTempDistinct(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:1100:1::/64")
	s := ipv6x.SlaacAddr(p, "host1")
	tmp1 := ipv6x.TempAddr(p, "host1", 1)
	tmp2 := ipv6x.TempAddr(p, "host1", 2)
	if !p.Contains(s) || !p.Contains(tmp1) || !p.Contains(tmp2) {
		t.Fatal("generated addresses must stay inside the /64")
	}
	if tmp1 == tmp2 {
		t.Error("different epochs must produce different temp addresses")
	}
	if s == tmp1 {
		t.Error("SLAAC and temp addresses must differ")
	}
	// Determinism.
	if ipv6x.TempAddr(p, "host1", 1) != tmp1 {
		t.Error("temp address generation is not deterministic")
	}
}
