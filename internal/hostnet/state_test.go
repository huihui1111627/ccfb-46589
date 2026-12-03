package hostnet_test

import (
	"net/netip"
	"testing"

	"srcsel/internal/hostnet"
	"srcsel/internal/topo"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestAddressLifecycle(t *testing.T) {
	h := &topo.Host{Name: "h1", OS: topo.OSLinux,
		Ifaces: []topo.Iface{{Name: "eth0", Index: 0, Segment: "seg1"}}}
	st := hostnet.New(h)
	r := &topo.Router{Name: "R1", Segment: "seg1", Carrier: "ISP-A",
		RAdvInterval: 600}
	pi := topo.RASpec{Prefix: pfx("2001:db8:1100:1::/64"), OnLink: true,
		Autonomous: true, PreferredLifetime: 100, ValidLifetime: 300}
	st.ApplyRA(0, r, pi, 50, 200)
	if len(st.Addrs) < 1 {
		t.Fatal("SLAAC address should be created from autonomous RA")
	}
	a := st.Addrs[0]
	if !a.Preferred(50) || a.Deprecated(50) {
		t.Error("address should be preferred inside preferred lifetime")
	}
	if !a.Deprecated(150) {
		t.Error("address should be deprecated after preferred lifetime")
	}
	if !a.Valid(150) {
		t.Error("deprecated address remains valid until valid lifetime")
	}
	pi.ValidLifetime = 0
	st.ApplyRA(200, r, pi, 50, 200)
	if len(st.Addrs) != 0 {
		t.Fatalf("withdrawn prefix should remove addresses, got %d", len(st.Addrs))
	}
}

func TestPrivacyRotation(t *testing.T) {
	h := &topo.Host{Name: "h2", OS: topo.OSLinux,
		Ifaces: []topo.Iface{{Name: "eth0", Index: 0, Segment: "seg1"}}}
	st := hostnet.New(h)
	r := &topo.Router{Name: "R1", Segment: "seg1", Carrier: "ISP-A"}
	pi := topo.RASpec{Prefix: pfx("2001:db8:1100:1::/64"), Autonomous: true,
		PreferredLifetime: 1000, ValidLifetime: 2000}
	st.ApplyRA(0, r, pi, 500, 1000)
	st.RotateTemp(500, map[netip.Prefix]topo.RASpec{
		pfx("2001:db8:1100:1::/64"): pi,
	}, 500, 1000)
	hasNew := false
	for _, a := range st.Addrs {
		if a.Kind == topo.KindTemp && a.Preferred(500) {
			hasNew = true
		}
	}
	if !hasNew {
		t.Error("rotation must mint a fresh preferred temporary address")
	}
	// Rotation is idempotent for the same clock instant.
	n := len(st.Addrs)
	st.RotateTemp(500, map[netip.Prefix]topo.RASpec{
		pfx("2001:db8:1100:1::/64"): pi,
	}, 500, 1000)
	if len(st.Addrs) != n {
		t.Error("re-running rotation at the same epoch must not add addresses")
	}
}
