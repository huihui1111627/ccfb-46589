package sim

import (
	"net/netip"
	"sort"

	"srcsel/internal/hostnet"
	"srcsel/internal/policy"
	"srcsel/internal/selection"
	"srcsel/internal/topo"
)

// Path is the full per-connection evaluation result, including the rule
// trace explaining the chosen source.
type Path struct {
	Host        topo.Host             `json:"host"`
	Dest        topo.Destination      `json:"dest"`
	Source      netip.Addr            `json:"source"`
	SourceValid bool                  `json:"source_valid"`
	Egress      *hostnet.RouterEntry  `json:"egress"`
	EgressUp    bool                  `json:"egress_up"`
	DropReason  string                `json:"drop_reason"`
	Selection   selection.Result      `json:"selection"`
	Candidates  []selection.Candidate `json:"candidates"`
}

// evalPath runs source selection + egress choice + all filters for one
// host/destination pair at the current simulated time.
func (e *Engine) evalPath(h topo.Host, d topo.Destination) Path {
	now := e.now
	st := e.states[h.Name]
	p := Path{Host: h, Dest: d}

	// Build candidate list from live, valid addresses.
	var cands []selection.Candidate
	for _, a := range st.Addrs {
		if !a.Valid(now) {
			continue
		}
		cands = append(cands, selection.Candidate{
			Addr:       a.Addr,
			IfIndex:    a.IfIndex,
			Kind:       string(a.Kind),
			Deprecated: a.Deprecated(now),
			Preferred:  a.Preferred(now),
		})
	}
	p.Candidates = cands
	if len(cands) == 0 {
		p.DropReason = DropNoSource
		return p
	}

	// Source selection is host-local and must NOT be biased by a pre-chosen
	// egress: the host picks its source per RFC 6724 from its full address
	// set, then the routing layer decides which egress can carry it. Rule 5
	// (outgoing interface) therefore uses -1; interface effects surface via
	// the egress stage below.
	table := e.policyFor(h)
	prof := selection.ProfileFor(h.OS)
	in := selection.Input{
		Dst:         d.Addr,
		Candidates:  cands,
		OutIfIndex:  -1,
		Policy:      table,
		Rule7Mode:   prof.ResolveRule7(st.TempInUse()),
		Rule3Strict: prof.Rule3Strict,
		IfOutWeight: prof.IfOutWeight,
	}
	res := selection.Select(in)
	p.Selection = res
	p.Source = res.Selected
	p.SourceValid = true

	// Egress choice. Under SADR the router must belong to the carrier that
	// owns the selected source; otherwise the highest-preference eligible
	// default router is used and BCP38 may drop the packet.
	egress := e.chooseEgress(st, p.Source)
	p.Egress = egress
	if egress == nil {
		if e.opt.SADR {
			p.DropReason = DropSADRNoEgress
		} else {
			p.DropReason = DropNoRoute
		}
		return p
	}
	p.EgressUp = egress.Up && e.routerUp[egress.Name]
	if !p.EgressUp {
		p.DropReason = DropEgressDown
		return p
	}

	// Carrier BCP38 filtering.
	carrier := e.t.CarrierByName(egress.Carrier)
	if carrier != nil && carrier.BCP38 && !carrier.OwnsAddr(p.Source) {
		p.DropReason = DropBCP38
		return p
	}

	// Peer-side source whitelist.
	if len(d.WhitelistPrefixes) > 0 {
		allowed := false
		for _, wl := range d.WhitelistPrefixes {
			if wl.Contains(p.Source) {
				allowed = true
				break
			}
		}
		if !allowed {
			p.DropReason = DropWhitelist
			return p
		}
	}
	return p
}

// chooseEgress selects a default router. With source set under SADR, only
// routers whose carrier owns the source are eligible. Preference order:
// RFC 4191 router preference (with fix override), then up-state, then name.
func (e *Engine) chooseEgress(st *hostnet.State, source netip.Addr) *hostnet.RouterEntry {
	// Build the eligible list in topology (router) order rather than map
	// iteration order, so equal-preference ties break deterministically.
	var eligible []*hostnet.RouterEntry
	for _, rt := range e.t.Routers {
		r, ok := st.Routers[rt.Name]
		if !ok || !r.Up || !e.routerUp[rt.Name] {
			continue
		}
		if source.IsValid() && e.opt.SADR {
			c := e.t.CarrierByName(r.Carrier)
			if c == nil || !c.OwnsAddr(source) {
				continue
			}
		}
		eligible = append(eligible, r)
	}
	if len(eligible) == 0 {
		return nil
	}
	sort.SliceStable(eligible, func(i, j int) bool {
		pi, pj := e.prefOf(eligible[i]), e.prefOf(eligible[j])
		if pi != pj {
			return pi > pj
		}
		if eligible[i].IfIndex != eligible[j].IfIndex {
			return eligible[i].IfIndex < eligible[j].IfIndex
		}
		return eligible[i].Name < eligible[j].Name
	})
	return eligible[0]
}

func (e *Engine) prefOf(r *hostnet.RouterEntry) int {
	if e.opt.RouterPrefOverride != nil {
		if p, ok := e.opt.RouterPrefOverride[r.Name]; ok {
			return p
		}
	}
	return r.Pref
}

// policyFor returns the effective RFC 6724 policy table of a host: an
// administrative override installed by a fix, or the RFC default.
func (e *Engine) policyFor(h topo.Host) []policy.Entry {
	if e.opt.PolicyOverrides != nil {
		if t, ok := e.opt.PolicyOverrides[h.Name]; ok {
			return t
		}
	}
	if len(h.Policy) > 0 {
		return h.Policy
	}
	return policy.DefaultTable()
}
