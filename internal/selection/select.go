// Package selection implements RFC 6724 default source address selection
// (section 5) with the eight pairwise rules, operating-system specific
// behaviour profiles, and an independent reference oracle used to verify
// the main implementation.
package selection

import (
	"net/netip"

	"srcsel/internal/ipv6x"
	"srcsel/internal/policy"
)

// Candidate is one source address eligible for selection.
type Candidate struct {
	Addr       netip.Addr `json:"addr"`
	IfIndex    int        `json:"if_index"`
	Kind       string     `json:"kind"`
	Deprecated bool       `json:"deprecated"`
	Preferred  bool       `json:"preferred"`
}

// Input bundles everything rule 1-8 need.
type Input struct {
	Dst         netip.Addr
	Candidates  []Candidate
	OutIfIndex  int // interface selected by the destination route; -1 if none
	Policy      []policy.Entry
	Rule7Mode   Rule7Mode
	Rule3Strict bool // false => deprecated may win even when a preferred
	// candidate exists (macOS-style)
	Rule6Before7 bool // rule 6 evaluated before rule 7 (always true per RFC;
	// retained to document ordering experiments)
	IfOutWeight IfOutWeight // how strongly rule 5/6 favour the outgoing interface
}

// Rule7Mode encodes how the temporary-address rule is applied.
type Rule7Mode int

const (
	Rule7RFC          Rule7Mode = 0 // prefer temporary (RFC 6724 default)
	Rule7PreferPublic Rule7Mode = 1 // invert: prefer public/anonymous off (macOS <10.11)
	Rule7Skip         Rule7Mode = 2 // OS does not implement rule 7
)

// IfOutWeight models the rule-5/6 difference between strict Linux stacks and
// more permissive BSD stacks.
type IfOutWeight int

const (
	IfOutStandard IfOutWeight = 0 // rule 5 as written
	IfOutStrong   IfOutWeight = 1 // rule 5 and rule 6 both penalize off-iface (Linux)
)

// RuleTrace records what one rule did to the surviving set.
type RuleTrace struct {
	Rule       int      `json:"rule"`
	Name       string   `json:"name"`
	Before     []string `json:"before"`
	After      []string `json:"after"`
	Eliminated []string `json:"eliminated"`
	Decided    bool     `json:"decided"`
	Note       string   `json:"note,omitempty"`
}

// Result is the selection outcome with full evidence.
type Result struct {
	Selected  netip.Addr  `json:"selected"`
	Traces    []RuleTrace `json:"traces"`
	DecidedBy int         `json:"decided_by_rule"`
	Note      string      `json:"note,omitempty"`
}

var ruleNames = map[int]string{
	1: "same address",
	2: "prefer appropriate scope",
	3: "avoid deprecated",
	4: "prefer matching home agent precedence",
	5: "prefer outgoing interface",
	6: "prefer matching label",
	7: "prefer temporary address",
	8: "prefer longest matching prefix",
}

func addrList(cs []Candidate) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Addr.String()
	}
	return out
}

// Select runs the canonical elimination-loop implementation of RFC 6724 §5.
func Select(in Input) Result {
	res := Result{}
	surv := append([]Candidate(nil), in.Candidates...)
	pol := in.Policy
	if len(pol) == 0 {
		pol = policy.DefaultTable()
	}
	dstLabel := lookupLabel(pol, in.Dst)

	for rule := 1; rule <= 8; rule++ {
		if len(surv) <= 1 {
			break
		}
		before := append([]Candidate(nil), surv...)
		var keep []Candidate
		var eliminated []Candidate
		note := ""

		for _, c := range surv {
			better := false
			for _, other := range surv {
				if c.Addr == other.Addr {
					continue
				}
				dir, n := compareRule(rule, c, other, in, dstLabel)
				if n != "" {
					note = n
				}
				if dir < 0 { // other beats c
					better = true
					break
				}
			}
			if !better {
				keep = append(keep, c)
			} else {
				eliminated = append(eliminated, c)
			}
		}

		tr := RuleTrace{
			Rule:       rule,
			Name:       ruleNames[rule],
			Before:     addrList(before),
			After:      addrList(keep),
			Eliminated: addrList(eliminated),
		}
		if len(keep) >= 1 && len(keep) < len(before) {
			tr.Decided = len(keep) == 1
		}
		if note != "" {
			tr.Note = note
		}
		res.Traces = append(res.Traces, tr)
		surv = keep
		if len(surv) == 1 {
			res.DecidedBy = rule
			break
		}
	}

	if len(surv) == 0 { // defensive: should be impossible
		res.Note = "no candidate survived"
		return res
	}
	if len(surv) > 1 {
		// Rule 8 "otherwise retain both"; deterministic tie-break by address.
		picked := tieBreak(surv)
		res.DecidedBy = 8
		res.Traces = append(res.Traces, RuleTrace{
			Rule: 8, Name: ruleNames[8],
			Before: addrList(surv), After: []string{picked.Addr.String()},
			Eliminated: addrList(removeAddr(surv, picked.Addr)),
			Decided:    true, Note: "rule 8 tie; deterministic address order",
		})
		surv = []Candidate{picked}
	}
	res.Selected = surv[0].Addr
	return res
}

// compareRule returns -1 when b beats a, +1 when a beats b, 0 if the rule
// does not distinguish them.
func compareRule(rule int, a, b Candidate, in Input, dstLabel int) (int, string) {
	switch rule {
	case 1:
		// Prefer the candidate equal to the destination.
		if a.Addr == in.Dst && b.Addr != in.Dst {
			return 1, ""
		}
		if b.Addr == in.Dst && a.Addr != in.Dst {
			return -1, ""
		}
	case 2:
		// Prefer smaller scope when it can reach the destination.
		sa, sb := ipv6x.ScopeOf(a.Addr), ipv6x.ScopeOf(b.Addr)
		ds := ipv6x.ScopeOf(in.Dst)
		if sa != sb {
			if sa < sb && sa >= ds {
				return 1, ""
			}
			if sb < sa && sb >= ds {
				return -1, ""
			}
		}
	case 3:
		// Avoid deprecated states, with the reachability exception.
		if a.Deprecated != b.Deprecated {
			if !in.Rule3Strict {
				// Both addresses are assumed reachable to the destination in
				// this simulation's routed network; relax as macOS does.
				if a.Deprecated && !b.Deprecated {
					return -1, ""
				}
				return 1, ""
			}
			anyPreferred := false
			for _, c := range in.Candidates {
				if !c.Deprecated {
					anyPreferred = true
					break
				}
			}
			if anyPreferred {
				if a.Deprecated && !b.Deprecated {
					return -1, "deprecated avoided; preferred candidate exists"
				}
				return 1, "deprecated avoided; preferred candidate exists"
			}
		}
	case 4:
		// Mobile IPv6 home-agent precedence: not used in this deployment,
		// kept so the rule sequence matches the standard.
	case 5:
		if in.OutIfIndex >= 0 && a.IfIndex != b.IfIndex {
			if a.IfIndex == in.OutIfIndex {
				return 1, ""
			}
			if b.IfIndex == in.OutIfIndex {
				return -1, ""
			}
		}
	case 6:
		la, lb := lookupLabel(in.Policy, a.Addr), lookupLabel(in.Policy, b.Addr)
		ma, mb := la == dstLabel, lb == dstLabel
		if ma != mb {
			if in.IfOutWeight == IfOutStrong && in.OutIfIndex >= 0 {
				// Linux: a mismatch on the outgoing interface is penalized
				// harder than a label mismatch on another interface.
				if a.IfIndex != in.OutIfIndex && b.IfIndex == in.OutIfIndex {
					return -1, "label mismatch on outgoing interface penalized"
				}
				if b.IfIndex != in.OutIfIndex && a.IfIndex == in.OutIfIndex {
					return 1, "label mismatch on outgoing interface penalized"
				}
			}
			if ma {
				return 1, ""
			}
			return -1, ""
		}
	case 7:
		if in.Rule7Mode == Rule7Skip {
			return 0, "rule 7 not implemented by this OS"
		}
		ta, tb := a.Kind == "temp", b.Kind == "temp"
		if ta != tb {
			if in.Rule7Mode == Rule7RFC {
				if ta {
					return 1, ""
				}
				return -1, ""
			}
			if ta {
				return -1, "temporary addresses deprioritized"
			}
			return 1, "temporary addresses deprioritized"
		}
	case 8:
		na, nb := ipv6x.CommonPrefixLen(a.Addr, in.Dst), ipv6x.CommonPrefixLen(b.Addr, in.Dst)
		if na != nb {
			if na > nb {
				return 1, ""
			}
			return -1, ""
		}
	}
	return 0, ""
}

func lookupLabel(table []policy.Entry, a netip.Addr) int {
	e, ok := policy.Lookup(table, a)
	if !ok {
		return 1
	}
	return e.Label
}

func tieBreak(cs []Candidate) Candidate {
	best := cs[0]
	for _, c := range cs[1:] {
		if c.Addr.Less(best.Addr) {
			best = c
		}
	}
	return best
}

func removeAddr(cs []Candidate, a netip.Addr) []Candidate {
	var out []Candidate
	for _, c := range cs {
		if c.Addr != a {
			out = append(out, c)
		}
	}
	return out
}
