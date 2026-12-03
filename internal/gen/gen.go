// Package gen builds deterministic synthetic topologies: hundreds of hosts
// across three operating systems, three carriers with independent prefixes,
// temporary-address variety and a scripted timeline of link and prefix events.
package gen

import (
	"net/netip"

	"srcsel/internal/topo"
)

// LCG is a tiny deterministic PRNG so generated datasets are reproducible
// without touching the global rand source.
type LCG struct{ s uint64 }

func NewLCG(seed uint64) *LCG { return &LCG{s: seed} }
func (g *LCG) Intn(n int) int {
	g.s = g.s*6364136223846793005 + 1442695040888963407
	return int((g.s >> 33) % uint64(n))
}

// Options controls dataset size.
type Options struct {
	HostsPerOS int
	Seed       uint64
}

// Build constructs the canonical three-carrier, two-segment test topology.
func Build(o Options) *topo.Topology {
	if o.HostsPerOS == 0 {
		o.HostsPerOS = 100
	}
	rng := NewLCG(o.Seed)

	t := &topo.Topology{
		Name:          "multi-prefix campus",
		TempPreferred: 12 * 3600,
		TempValid:     24 * 3600,
		SimDuration:   24 * 3600,
	}

	// Three carriers; each owns two global prefixes.
	p := func(s string) netip.Prefix { return netip.MustParsePrefix(s) }
	t.Carriers = []topo.Carrier{
		{Name: "ISP-A", BCP38: true, Prefixes: []netip.Prefix{
			p("2001:db8:1100::/40"), p("2001:db8:2200::/40"),
		}},
		{Name: "ISP-B", BCP38: true, Prefixes: []netip.Prefix{
			p("2001:db8:3300::/40"), p("2001:db8:4400::/40"),
		}},
		{Name: "ISP-C", BCP38: false, Prefixes: []netip.Prefix{
			p("2001:db8:5500::/40"), p("2001:db8:6600::/40"),
		}},
	}

	// Two L2 segments, each dual-homed to two carriers via two routers.
	// RAs carry per-link /64 prefixes (RFC 4862 SLAAC requires /64), all
	// inside the carriers' covering /40 allocations.
	ra := func(prefix netip.Prefix, pref, valid int64) topo.RASpec {
		return topo.RASpec{Prefix: prefix, OnLink: true, Autonomous: true,
			PreferredLifetime: pref, ValidLifetime: valid}
	}
	const day = 24 * 3600
	t.Routers = []topo.Router{
		{Name: "R1", Segment: "seg1", Carrier: "ISP-A", RouterPref: topo.RPrefMedium,
			LinkLocal: netip.MustParseAddr("fe80::1"), RAdvInterval: 600, Up: true,
			Announces: []topo.RASpec{
				ra(p("2001:db8:1100:1::/64"), day, 2*day),
				ra(p("2001:db8:2200:1::/64"), day, 2*day),
			}},
		{Name: "R2", Segment: "seg1", Carrier: "ISP-B", RouterPref: topo.RPrefMedium,
			LinkLocal: netip.MustParseAddr("fe80::2"), RAdvInterval: 600, Up: true,
			Announces: []topo.RASpec{
				ra(p("2001:db8:3300:1::/64"), day, 2*day),
				ra(p("2001:db8:4400:1::/64"), day, 2*day),
			}},
		{Name: "R3", Segment: "seg2", Carrier: "ISP-B", RouterPref: topo.RPrefMedium,
			LinkLocal: netip.MustParseAddr("fe80::3"), RAdvInterval: 600, Up: true,
			Announces: []topo.RASpec{
				ra(p("2001:db8:3300:2::/64"), day, 2*day),
				ra(p("2001:db8:4400:2::/64"), day, 2*day),
			}},
		{Name: "R4", Segment: "seg2", Carrier: "ISP-C", RouterPref: topo.RPrefMedium,
			LinkLocal: netip.MustParseAddr("fe80::4"), RAdvInterval: 600, Up: true,
			Announces: []topo.RASpec{
				ra(p("2001:db8:5500:2::/64"), day, 2*day),
				ra(p("2001:db8:6600:2::/64"), day, 2*day),
			}},
	}

	// Destination classes.
	t.Destinations = []topo.Destination{
		{Name: "D1-public-web", Class: "web", Addr: netip.MustParseAddr("2001:db8:ff::10"),
			WhitelistPrefixes: []netip.Prefix{p("2001:db8:1100::/40"), p("2001:db8:3300::/40")}},
		{Name: "D2-open-api", Class: "api", Addr: netip.MustParseAddr("2001:db8:ff::20")},
		{Name: "D3-partner", Class: "partner", Addr: netip.MustParseAddr("2001:db8:ff::30"),
			WhitelistPrefixes: []netip.Prefix{p("2001:db8:2200::/40")}},
		{Name: "D4-vendor", Class: "vendor", Addr: netip.MustParseAddr("2001:db8:ff::40"),
			WhitelistPrefixes: []netip.Prefix{p("2001:db8:5500::/40"), p("2001:db8:6600::/40")}},
		{Name: "D5-internal", Class: "internal", Addr: netip.MustParseAddr("2001:db8:ff::50"),
			WhitelistPrefixes: []netip.Prefix{p("2001:db8:1100::/40"), p("2001:db8:2200::/40"),
				p("2001:db8:3300::/40"), p("2001:db8:4400::/40")}},
	}

	// Hosts.
	oses := []string{topo.OSLinux, topo.OSWindows, topo.OSMacOS}
	n := 0
	for _, osName := range oses {
		for i := 0; i < o.HostsPerOS; i++ {
			n++
			seg := "seg1"
			if rng.Intn(2) == 0 {
				seg = "seg2"
			}
			h := topo.Host{
				Name:   hostName(osName, i),
				OS:     osName,
				Ifaces: []topo.Iface{{Name: "eth0", Index: 0, Segment: seg}},
			}
			// Roughly 12% of hosts are dual-homed onto both segments.
			if rng.Intn(100) < 12 {
				h.Ifaces = append(h.Ifaces, topo.Iface{Name: "eth1", Index: 1,
					Segment: otherSeg(seg)})
			}
			// Privacy mode is host-level: macOS defaults to prefer-public,
			// a minority explicitly enables RFC 4941 temporary addresses;
			// some Linux hosts disable privacy altogether.
			if osName == topo.OSMacOS && rng.Intn(100) < 30 {
				h.PrivacyOverride = "prefer-temp"
			}

			// 8% of hosts carry an extra statically configured address from
			// the first carrier prefix (whitelisted legacy servers).
			if rng.Intn(100) < 8 {
				pi := netip.MustParsePrefix("2001:db8:1100:1::/64")
				if seg == "seg2" {
					pi = netip.MustParsePrefix("2001:db8:1100:2::/64")
				}
				h.Addrs = append(h.Addrs, topo.AddrConfig{
					Kind: topo.KindStatic, IfIndex: 0, Prefix: pi,
					StaticAddr: staticAddr(pi, i),
				})
			}
			if osName == topo.OSLinux && rng.Intn(100) < 15 {
				h.PrivacyOverride = "none"
			}
			t.Hosts = append(t.Hosts, h)
		}
	}

	// Events: link failure, recovery, withdrawal, deprecation and preference
	// changes spread across the 24h window.
	hour := int64(3600)
	t.Events = []topo.Event{
		{T: 2 * hour, Type: topo.EvLinkDown, Router: "R2"},
		{T: 3 * hour, Type: topo.EvLinkUp, Router: "R2"},
		{T: 5 * hour, Type: topo.EvPrefixWithdraw, Router: "R1",
			Prefix: p("2001:db8:2200:1::/64")},
		{T: 8 * hour, Type: topo.EvLifetimeChange, Router: "R3",
			Prefix: p("2001:db8:4400:2::/64"),
			NewSpec: &topo.RASpec{Prefix: p("2001:db8:4400:2::/64"), OnLink: true,
				Autonomous: true, PreferredLifetime: 0, ValidLifetime: 2 * hour}},
		{T: 11 * hour, Type: topo.EvLinkDown, Router: "R1"},
		{T: 12 * hour, Type: topo.EvLinkUp, Router: "R1"},
		{T: 14 * hour, Type: topo.EvPrefixAdd, Router: "R4",
			NewSpec: &topo.RASpec{Prefix: p("2001:db8:7700:2::/64"), OnLink: true,
				Autonomous: true, PreferredLifetime: day, ValidLifetime: 2 * day}},
		{T: 18 * hour, Type: topo.EvLifetimeChange, Router: "R2",
			Prefix: p("2001:db8:3300:1::/64"),
			NewSpec: &topo.RASpec{Prefix: p("2001:db8:3300:1::/64"), OnLink: true,
				Autonomous: true, PreferredLifetime: 900, ValidLifetime: 3600}},
		{T: 21 * hour, Type: topo.EvLinkDown, Router: "R4"},
	}
	// The newly added prefix must be owned by its carrier for BCP38 logic.
	t.Carriers[2].Prefixes = append(t.Carriers[2].Prefixes, p("2001:db8:7700::/40"))
	return t
}

func hostName(osName string, i int) string {
	short := map[string]string{
		topo.OSLinux: "lnx", topo.OSWindows: "win", topo.OSMacOS: "mac",
	}[osName]
	return short + "-" + itoa(i)
}

func otherSeg(seg string) string {
	if seg == "seg1" {
		return "seg2"
	}
	return "seg1"
}

func staticAddr(sub netip.Prefix, i int) netip.Addr {
	a := sub.Masked().Addr().As16()
	a[15] = byte(1 + i%250)
	return netip.AddrFrom16(a)
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [12]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}
