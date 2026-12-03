package selection

import (
	"net/netip"

	"srcsel/internal/ipv6x"
	"srcsel/internal/policy"
)

// oracle.go contains an INDEPENDENT reference implementation of RFC 6724
// source selection. It deliberately uses a different control structure
// (one literal pass through the eight rules, no compareRule helper, no
// shared helpers beyond scope/label math) so that tests can compare the two
// implementations rule by rule. A shared bug is much less likely to survive
// two independent readings of the RFC text.

// OracleResult pairs the selected address with the first rule that reduced
// the candidate set to one.
type OracleResult struct {
	Selected  netip.Addr
	DecidedBy int
}

// OracleSelect is the literal RFC 6724 §5 algorithm.
func OracleSelect(dst netip.Addr, cands []Candidate, outIf int, table []policy.Entry,
	r7 Rule7Mode, strictRule3, strongIfOut bool) OracleResult {

	if len(table) == 0 {
		table = policy.DefaultTable()
	}
	set := append([]Candidate(nil), cands...)
	dstLabel, _ := policy.Lookup(table, dst)

	// Rule 1: same address.
	if len(set) > 1 {
		var nxt []Candidate
		for _, c := range set {
			if c.Addr == dst {
				nxt = append(nxt, c)
			}
		}
		if len(nxt) == 1 {
			return OracleResult{nxt[0].Addr, 1}
		}
		if len(nxt) > 1 {
			set = nxt
		}
	}

	// Rule 2: prefer appropriate scope.
	if len(set) > 1 {
		ds := ipv6x.ScopeOf(dst)
		nxt := reduce(set, func(c Candidate) bool {
			for _, o := range set {
				if o.Addr == c.Addr {
					continue
				}
				sc, so := ipv6x.ScopeOf(c.Addr), ipv6x.ScopeOf(o.Addr)
				if so < sc && so >= ds {
					return false // o has smaller but sufficient scope
				}
			}
			return true
		})
		if len(nxt) == 1 {
			return OracleResult{nxt[0].Addr, 2}
		}
		set = nxt
	}

	// Rule 3: avoid deprecated.
	if len(set) > 1 {
		nxt := reduce(set, func(c Candidate) bool {
			if !c.Deprecated {
				return true
			}
			if !strictRule3 {
				// relaxed variant: still prefer preferred, but deprecated
				// stays if nothing preferred exists anywhere.
				hasPreferred := false
				for _, o := range cands {
					if !o.Deprecated {
						hasPreferred = true
					}
				}
				if !hasPreferred {
					return true
				}
			}
			for _, o := range set {
				if o.Addr != c.Addr && !o.Deprecated {
					return false
				}
			}
			return true
		})
		if len(nxt) == 1 {
			return OracleResult{nxt[0].Addr, 3}
		}
		set = nxt
	}

	// Rule 4: home agent precedence — no MIPv6 in this network, no-op.

	// Rule 5: prefer outgoing interface.
	if len(set) > 1 && outIf >= 0 {
		nxt := reduce(set, func(c Candidate) bool {
			if c.IfIndex != outIf {
				for _, o := range set {
					if o.Addr != c.Addr && o.IfIndex == outIf {
						return false
					}
				}
			}
			return true
		})
		if len(nxt) == 1 {
			return OracleResult{nxt[0].Addr, 5}
		}
		set = nxt
	}

	// Rule 6: prefer matching label.
	if len(set) > 1 {
		nxt := reduce(set, func(c Candidate) bool {
			le, _ := policy.Lookup(table, c.Addr)
			if le.Label != dstLabel.Label {
				for _, o := range set {
					if o.Addr == c.Addr {
						continue
					}
					lo, _ := policy.Lookup(table, o.Addr)
					if lo.Label == dstLabel.Label {
						// Linux strong variant: off-interface mismatch loses first.
						if strongIfOut && outIf >= 0 && o.IfIndex == outIf && c.IfIndex != outIf {
							return false
						}
						return false
					}
				}
			}
			return true
		})
		if len(nxt) == 1 {
			return OracleResult{nxt[0].Addr, 6}
		}
		set = nxt
	}

	// Rule 7: prefer temporary / public.
	if len(set) > 1 && r7 != Rule7Skip {
		nxt := reduce(set, func(c Candidate) bool {
			cTemp := c.Kind == "temp"
			for _, o := range set {
				if o.Addr == c.Addr || (o.Kind == "temp") == cTemp {
					continue
				}
				oTemp := o.Kind == "temp"
				if r7 == Rule7RFC && oTemp {
					return false
				}
				if r7 == Rule7PreferPublic && !oTemp {
					return false
				}
			}
			return true
		})
		if len(nxt) == 1 {
			return OracleResult{nxt[0].Addr, 7}
		}
		set = nxt
	}

	// Rule 8: longest common prefix; ties retained, deterministic fallback.
	best := set[0]
	bestLen := ipv6x.CommonPrefixLen(best.Addr, dst)
	decided := 8
	for _, c := range set[1:] {
		l := ipv6x.CommonPrefixLen(c.Addr, dst)
		if l > bestLen {
			best, bestLen = c, l
		} else if l == bestLen && c.Addr.Less(best.Addr) {
			best = c
		}
	}
	return OracleResult{best.Addr, decided}
}

func reduce(set []Candidate, keep func(Candidate) bool) []Candidate {
	var nxt []Candidate
	for _, c := range set {
		if keep(c) {
			nxt = append(nxt, c)
		}
	}
	if len(nxt) == 0 {
		return set // an inconsistent predicate must not erase the set
	}
	return nxt
}
