package selection_test

import (
	"net/netip"
	"testing"

	"srcsel/internal/ipv6x"
	"srcsel/internal/policy"
	"srcsel/internal/selection"
)

func addr(s string) netip.Addr   { return netip.MustParseAddr(s) }
func pref(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func cand(s string, ifx int, kind string, deprecated bool) selection.Candidate {
	return selection.Candidate{Addr: addr(s), IfIndex: ifx, Kind: kind,
		Deprecated: deprecated, Preferred: !deprecated}
}

// TestOracleAgreement cross-checks the main implementation against the
// independent literal RFC oracle on a hand-built candidate matrix covering
// scope, deprecated, interface, label, temp and prefix-length effects.
func TestOracleAgreement(t *testing.T) {
	dst := addr("2001:db8:ff::10")
	cases := []struct {
		name   string
		cands  []selection.Candidate
		outIf  int
		r7     selection.Rule7Mode
		strict bool
		strong bool
	}{
		{"mixed temp/public", []selection.Candidate{
			cand("2001:db8:1100::1", 0, "slaac", false),
			cand("2001:db8:1100::2", 0, "temp", false),
			cand("2001:db8:3300::3", 0, "slaac", false),
		}, 0, selection.Rule7RFC, true, true},
		{"deprecated present", []selection.Candidate{
			cand("2001:db8:1100::1", 0, "slaac", true),
			cand("2001:db8:1100::2", 0, "slaac", false),
		}, 0, selection.Rule7Skip, true, false},
		{"two interfaces", []selection.Candidate{
			cand("2001:db8:1100::1", 0, "slaac", false),
			cand("2001:db8:3300::2", 1, "slaac", false),
			cand("2001:db8:4400::3", 1, "temp", false),
		}, 1, selection.Rule7RFC, true, true},
		{"link-local scope", []selection.Candidate{
			cand("fe80::1", 0, "slaac", false),
			cand("2001:db8:1100::2", 0, "slaac", false),
		}, 0, selection.Rule7Skip, true, false},
		{"all deprecated", []selection.Candidate{
			cand("2001:db8:1100::1", 0, "slaac", true),
			cand("2001:db8:3300::2", 0, "temp", true),
		}, 0, selection.Rule7RFC, true, true},
		{"longest prefix close", []selection.Candidate{
			cand("2001:db8:ff::99", 0, "static", false),
			cand("2001:db8:1100::2", 0, "slaac", false),
		}, 0, selection.Rule7Skip, true, false},
		{"public preferred inverted", []selection.Candidate{
			cand("2001:db8:1100::1", 0, "slaac", false),
			cand("2001:db8:1100::2", 0, "temp", false),
		}, 0, selection.Rule7PreferPublic, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := selection.Input{
				Dst: dst, Candidates: tc.cands, OutIfIndex: tc.outIf,
				Policy: policy.DefaultTable(), Rule7Mode: tc.r7,
				Rule3Strict: tc.strict, IfOutWeight: func() selection.IfOutWeight {
					if tc.strong {
						return selection.IfOutStrong
					}
					return selection.IfOutStandard
				}(),
			}
			got := selection.Select(in)
			want := selection.OracleSelect(dst, tc.cands, tc.outIf,
				policy.DefaultTable(), tc.r7, tc.strict, tc.strong)
			if got.Selected != want.Selected {
				t.Fatalf("selected %s, oracle says %s; traces=%+v",
					got.Selected, want.Selected, got.Traces)
			}
			if got.DecidedBy != want.DecidedBy {
				t.Errorf("deciding rule %d vs oracle %d", got.DecidedBy, want.DecidedBy)
			}
		})
	}
}

// TestRule1SameAddress checks the destination itself wins when configured.
func TestRule1SameAddress(t *testing.T) {
	dst := addr("2001:db8:1100::7")
	in := selection.Input{
		Dst: dst, OutIfIndex: 0, Policy: policy.DefaultTable(),
		Candidates: []selection.Candidate{
			cand(dst.String(), 0, "slaac", false),
			cand("2001:db8:3300::8", 0, "temp", false),
		},
		Rule7Mode: selection.Rule7RFC, Rule3Strict: true,
	}
	r := selection.Select(in)
	if r.Selected != dst || r.DecidedBy != 1 {
		t.Fatalf("rule 1 failed: %s by rule %d", r.Selected, r.DecidedBy)
	}
}

// TestRule2Scope verifies link-local source wins for link-local destination.
func TestRule2Scope(t *testing.T) {
	dst := addr("fe80::abcd")
	in := selection.Input{
		Dst: dst, OutIfIndex: 0, Policy: policy.DefaultTable(),
		Candidates: []selection.Candidate{
			cand("fe80::1", 0, "slaac", false),
			cand("2001:db8:1100::2", 0, "slaac", false),
		},
		Rule7Mode: selection.Rule7Skip, Rule3Strict: true,
	}
	r := selection.Select(in)
	if ipv6x.ScopeOf(r.Selected) != ipv6x.ScopeLink || r.DecidedBy != 2 {
		t.Fatalf("rule 2 failed: %s by %d", r.Selected, r.DecidedBy)
	}
}

// TestRule3Deprecated ensures a preferred address beats a deprecated one.
func TestRule3Deprecated(t *testing.T) {
	in := selection.Input{
		Dst: addr("2001:db8:ff::1"), OutIfIndex: 0,
		Policy: policy.DefaultTable(), Rule7Mode: selection.Rule7Skip, Rule3Strict: true,
		Candidates: []selection.Candidate{
			cand("2001:db8:1100::1", 0, "slaac", true),
			cand("2001:db8:1100::2", 0, "slaac", false),
		},
	}
	r := selection.Select(in)
	if r.Selected != addr("2001:db8:1100::2") || r.DecidedBy != 3 {
		t.Fatalf("rule 3 failed: %s by %d", r.Selected, r.DecidedBy)
	}
}

// TestRule5OutgoingInterface checks interface preference.
func TestRule5OutgoingInterface(t *testing.T) {
	in := selection.Input{
		Dst: addr("2001:db8:ff::1"), OutIfIndex: 1,
		Policy: policy.DefaultTable(), Rule7Mode: selection.Rule7Skip, Rule3Strict: true,
		Candidates: []selection.Candidate{
			cand("2001:db8:1100::1", 0, "slaac", false),
			cand("2001:db8:3300::2", 1, "slaac", false),
		},
	}
	r := selection.Select(in)
	if r.Selected != addr("2001:db8:3300::2") || r.DecidedBy != 5 {
		t.Fatalf("rule 5 failed: %s by %d", r.Selected, r.DecidedBy)
	}
}

// TestRule6Label uses a custom policy table to force a label mismatch.
func TestRule6Label(t *testing.T) {
	table := append(policy.DefaultTable(),
		policy.Entry{Prefix: pref("2001:db8:3300::/40"), Precedence: 40, Label: 99})
	in := selection.Input{
		Dst: addr("2001:db8:3300::50"), OutIfIndex: 0, Policy: table,
		Rule7Mode: selection.Rule7Skip, Rule3Strict: true,
		Candidates: []selection.Candidate{
			cand("2001:db8:1100::1", 0, "slaac", false), // label 1
			cand("2001:db8:3300::2", 0, "slaac", false), // label 99, matches dst
		},
	}
	r := selection.Select(in)
	if r.Selected != addr("2001:db8:3300::2") || r.DecidedBy != 6 {
		t.Fatalf("rule 6 failed: %s by %d", r.Selected, r.DecidedBy)
	}
}

// TestRule7Temp verifies both directions of the temporary rule.
func TestRule7Temp(t *testing.T) {
	cands := []selection.Candidate{
		cand("2001:db8:1100::1", 0, "slaac", false),
		cand("2001:db8:1100::2", 0, "temp", false),
	}
	for _, tc := range []struct {
		mode selection.Rule7Mode
		want netip.Addr
	}{
		{selection.Rule7RFC, addr("2001:db8:1100::2")},
		{selection.Rule7PreferPublic, addr("2001:db8:1100::1")},
	} {
		in := selection.Input{
			Dst: addr("2001:db8:ff::1"), OutIfIndex: 0,
			Policy: policy.DefaultTable(), Rule7Mode: tc.mode, Rule3Strict: true,
			Candidates: cands,
		}
		r := selection.Select(in)
		if r.Selected != tc.want || r.DecidedBy != 7 {
			t.Fatalf("rule 7 mode %d: got %s by %d, want %s",
				tc.mode, r.Selected, r.DecidedBy, tc.want)
		}
	}
}

// TestRule8LongestPrefix checks the longest-common-prefix rule.
func TestRule8LongestPrefix(t *testing.T) {
	in := selection.Input{
		Dst: addr("2001:db8:1100:1::99"), OutIfIndex: 0,
		Policy: policy.DefaultTable(), Rule7Mode: selection.Rule7Skip, Rule3Strict: true,
		Candidates: []selection.Candidate{
			cand("2001:db8:1100:1::5", 0, "slaac", false),
			cand("2001:db8:1100:2::6", 0, "slaac", false),
		},
	}
	r := selection.Select(in)
	if r.Selected != addr("2001:db8:1100:1::5") || r.DecidedBy != 8 {
		t.Fatalf("rule 8 failed: %s by %d", r.Selected, r.DecidedBy)
	}
}
