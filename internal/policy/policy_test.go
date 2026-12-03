package policy_test

import (
	"net/netip"
	"testing"

	"srcsel/internal/policy"
)

func TestLookupLongestPrefix(t *testing.T) {
	table := append(policy.DefaultTable(),
		policy.Entry{Prefix: netip.MustParsePrefix("2001:db8:3300::/40"),
			Precedence: 40, Label: 99})
	e, ok := policy.Lookup(table, netip.MustParseAddr("2001:db8:3300::5"))
	if !ok || e.Label != 99 {
		t.Fatalf("specific /40 should win, got %+v", e)
	}
	// A different global address falls through to the ::/0 default label 1.
	e, ok = policy.Lookup(table, netip.MustParseAddr("2001:db8:abcd::1"))
	if !ok || e.Label != 1 {
		t.Fatalf("default entry expected, got %+v", e)
	}
}

func TestDefaultTableHasCatchAll(t *testing.T) {
	var found bool
	for _, e := range policy.DefaultTable() {
		if e.Prefix == netip.MustParsePrefix("::/0") {
			found = true
		}
	}
	if !found {
		t.Error("RFC 6724 default table must contain ::/0")
	}
}
