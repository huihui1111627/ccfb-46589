// Package fixes implements and quantifies the three remediation families:
// router-advertisement tuning (RFC 4191 preference + lifetimes), host
// policy-table changes (RFC 6724 section 2) and source-aware egress routing.
package fixes

import (
	"net/netip"

	"srcsel/internal/policy"
	"srcsel/internal/sim"
	"srcsel/internal/topo"
)

// ScenarioResult compares one fix against the baseline run.
type ScenarioResult struct {
	Name             string         `json:"name"`
	Description      string         `json:"description"`
	BaselineDropped  int            `json:"baseline_dropped"`
	FixedDropped     int            `json:"fixed_dropped"`
	Reduction        int            `json:"reduction"`
	DropByReason     map[string]int `json:"drop_by_reason"`
	LongConnsBroken  int            `json:"long_conns_broken"`
	MaxSwitchS       int64          `json:"max_switch_seconds"`
	SwitchS          []int64        `json:"switch_seconds"`
	RouteTableMissed int            `json:"route_table_missed"`
}

// Clone returns a deep enough copy of a topology for a modified re-run.
func Clone(t *topo.Topology) *topo.Topology {
	c := *t
	c.Carriers = append([]topo.Carrier(nil), t.Carriers...)
	for i := range c.Carriers {
		c.Carriers[i].Prefixes = append([]netip.Prefix(nil), t.Carriers[i].Prefixes...)
	}
	c.Routers = append([]topo.Router(nil), t.Routers...)
	for i := range c.Routers {
		c.Routers[i].Announces = append([]topo.RASpec(nil), t.Routers[i].Announces...)
		for j := range c.Routers[i].Announces {
			c.Routers[i].Announces[j] = *cloneSpec(t.Routers[i].Announces[j])
		}
	}
	c.Hosts = append([]topo.Host(nil), t.Hosts...)
	for i := range c.Hosts {
		c.Hosts[i].Ifaces = append([]topo.Iface(nil), t.Hosts[i].Ifaces...)
		c.Hosts[i].Addrs = append([]topo.AddrConfig(nil), t.Hosts[i].Addrs...)
		c.Hosts[i].Policy = append([]policy.Entry(nil), t.Hosts[i].Policy...)
	}
	c.Destinations = append([]topo.Destination(nil), t.Destinations...)
	for i := range c.Destinations {
		c.Destinations[i].WhitelistPrefixes =
			append([]netip.Prefix(nil), t.Destinations[i].WhitelistPrefixes...)
	}
	c.Events = append([]topo.Event(nil), t.Events...)
	for i := range c.Events {
		if t.Events[i].NewSpec != nil {
			c.Events[i].NewSpec = cloneSpec(*t.Events[i].NewSpec)
		}
	}
	return &c
}

func cloneSpec(s topo.RASpec) *topo.RASpec {
	return &s
}

func run(t *topo.Topology, opt sim.Options) *sim.Report {
	return sim.New(t, opt).Run()
}

func toResult(name, desc string, base *sim.Report, r *sim.Report) ScenarioResult {
	maxS := int64(-1)
	for _, s := range r.SwitchSeconds {
		if s > maxS {
			maxS = s
		}
	}
	return ScenarioResult{
		Name: name, Description: desc,
		BaselineDropped:  base.DroppedProbes,
		FixedDropped:     r.DroppedProbes,
		Reduction:        base.DroppedProbes - r.DroppedProbes,
		DropByReason:     r.DropByReason,
		LongConnsBroken:  r.LongConnsBroken,
		MaxSwitchS:       maxS,
		SwitchS:          r.SwitchSeconds,
		RouteTableMissed: r.RouteTableOnly["missed"],
	}
}

// Baseline runs the unmodified simulation.
func Baseline(t *topo.Topology) (*sim.Report, ScenarioResult) {
	r := run(t, sim.DefaultOptions())
	return r, toResult("baseline", "no changes; current OS defaults and RAs", r, r)
}

// RATuning models router-side changes:
//   - give the BCP38 carrier whose prefixes dominate host source choices a
//     higher RFC 4191 preference, so the egress matches the source;
//   - shorten RA intervals and prefix lifetimes so withdrawals and
//     deprecations propagate in seconds rather than hours.
func RATuning(t *topo.Topology, base *sim.Report) (*sim.Report, ScenarioResult) {
	ct := Clone(t)
	// Fast failure detection: 60s RAs, short lifetimes.
	for i := range ct.Routers {
		ct.Routers[i].RAdvInterval = 60
		for j := range ct.Routers[i].Announces {
			a := &ct.Routers[i].Announces[j]
			if a.PreferredLifetime > 1800 {
				a.PreferredLifetime = 900
			}
			if a.ValidLifetime > 3600 {
				a.ValidLifetime = 1800
			}
		}
	}
	// Make ISP-A routers preferred on each segment where they appear.
	pref := map[string]int{}
	for _, r := range ct.Routers {
		if r.Carrier == "ISP-A" {
			pref[r.Name] = topo.RPrefHigh
		}
	}
	opt := sim.DefaultOptions()
	opt.RouterPrefOverride = pref
	r := run(ct, opt)
	return r, toResult("ra_tuning",
		"RFC 4191 preference on ISP-A routers; RA interval 600->60s; preferred/valid lifetimes capped",
		base, r)
}

// HostPolicy models changing the on-host RFC 6724 policy table so that the
// labels of the carrier prefixes force source/egress pairing. Each carrier
// /40 gets its own label and the matching destinations receive the same
// label; the ::/0 default keeps label 1 for the open internet.
func HostPolicy(t *topo.Topology, base *sim.Report) (*sim.Report, ScenarioResult) {
	ct := Clone(t)
	overrides := map[string][]policy.Entry{}
	label := 20
	labelByPrefix := map[string]int{}
	for _, c := range ct.Carriers {
		for _, pfx := range c.Prefixes {
			labelByPrefix[pfx.String()] = label
			label++
		}
	}
	// Build one table shared by all hosts; destination prefixes inherit the
	// label of the carrier that whitelists them where possible.
	table := policy.DefaultTable()
	added := map[int]bool{}
	for _, c := range ct.Carriers {
		for _, pfx := range c.Prefixes {
			lb := labelByPrefix[pfx.String()]
			if added[lb] {
				continue
			}
			table = append(table, policy.Entry{Prefix: pfx, Precedence: 40, Label: lb})
			added[lb] = true
		}
	}
	// Destinations: give whitelisted destination addresses labels matching
	// an allowed carrier prefix so rule 6 steers the source accordingly.
	extraLabel := 100
	destLabel := map[netip.Addr]int{}
	for _, d := range ct.Destinations {
		if len(d.WhitelistPrefixes) == 0 {
			continue
		}
		lb, ok := labelByPrefix[d.WhitelistPrefixes[0].String()]
		if !ok {
			lb = extraLabel
			extraLabel++
		}
		destLabel[d.Addr] = lb
		table = append(table, policy.Entry{
			Prefix: netip.PrefixFrom(d.Addr, 128), Precedence: 40, Label: lb,
		})
	}
	for i := range ct.Hosts {
		overrides[ct.Hosts[i].Name] = append([]policy.Entry(nil), table...)
	}
	opt := sim.DefaultOptions()
	opt.PolicyOverrides = overrides
	r := run(ct, opt)
	return r, toResult("host_policy",
		"per-carrier labels in the RFC 6724 policy table; destinations labelled to match whitelisted carriers",
		base, r)
}

// SADR models source-aware egress routing: the edge router forwards along
// whichever carrier actually owns the packet's source address, eliminating
// BCP38 drops. Whitelist drops remain and are counted separately.
func SADR(t *topo.Topology, base *sim.Report) (*sim.Report, ScenarioResult) {
	opt := sim.DefaultOptions()
	opt.SADR = true
	r := run(Clone(t), opt)
	return r, toResult("sadr",
		"source-aware egress: next-hop chosen from the carrier that owns the selected source",
		base, r)
}

// Combined stacks all three fixes to show the achievable ceiling.
func Combined(t *topo.Topology, base *sim.Report) (*sim.Report, ScenarioResult) {
	ct := Clone(t)
	for i := range ct.Routers {
		ct.Routers[i].RAdvInterval = 60
		for j := range ct.Routers[i].Announces {
			a := &ct.Routers[i].Announces[j]
			if a.PreferredLifetime > 1800 {
				a.PreferredLifetime = 900
			}
			if a.ValidLifetime > 3600 {
				a.ValidLifetime = 1800
			}
		}
	}
	opt := sim.DefaultOptions()
	opt.SADR = true
	r := run(ct, opt)
	return r, toResult("combined", "short-lived RAs + source-aware egress (policy table unchanged)",
		base, r)
}
