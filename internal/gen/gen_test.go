package gen_test

import (
	"testing"

	"srcsel/internal/gen"
	"srcsel/internal/topo"
)

func TestBuildShape(t *testing.T) {
	tp := gen.Build(gen.Options{HostsPerOS: 100, Seed: 2026})
	if len(tp.Hosts) != 300 {
		t.Fatalf("want 300 hosts, got %d", len(tp.Hosts))
	}
	osCount := map[string]int{}
	privacyNone := 0
	static := 0
	dualHomed := 0
	for _, h := range tp.Hosts {
		osCount[h.OS]++
		if h.PrivacyOverride == "none" {
			privacyNone++
		}
		if len(h.Ifaces) > 1 {
			dualHomed++
		}
		for _, a := range h.Addrs {
			if a.Kind == topo.KindStatic {
				static++
			}
		}
	}
	if osCount[topo.OSLinux] != 100 || osCount[topo.OSWindows] != 100 ||
		osCount[topo.OSMacOS] != 100 {
		t.Errorf("OS distribution wrong: %+v", osCount)
	}
	if privacyNone == 0 {
		t.Error("expected some Linux hosts with privacy disabled")
	}
	if static == 0 {
		t.Error("expected some statically addressed hosts")
	}
	if dualHomed == 0 {
		t.Error("expected some dual-homed hosts")
	}
	if len(tp.Carriers) != 3 || len(tp.Routers) != 4 || len(tp.Events) < 8 {
		t.Errorf("topology scale wrong: carriers=%d routers=%d events=%d",
			len(tp.Carriers), len(tp.Routers), len(tp.Events))
	}
	// Every autonomous RA prefix must be /64 for SLAAC.
	for _, r := range tp.Routers {
		for _, pi := range r.Announces {
			if pi.Autonomous && pi.Prefix.Bits() != 64 {
				t.Errorf("router %s advertises non-/64 SLAAC prefix %s",
					r.Name, pi.Prefix)
			}
		}
	}
}

func TestBuildDeterministic(t *testing.T) {
	a := gen.Build(gen.Options{HostsPerOS: 20, Seed: 1})
	b := gen.Build(gen.Options{HostsPerOS: 20, Seed: 1})
	if len(a.Hosts) != len(b.Hosts) {
		t.Fatal("same seed produced different host counts")
	}
	for i := range a.Hosts {
		if a.Hosts[i].Name != b.Hosts[i].Name {
			t.Fatal("same seed produced different host ordering")
		}
	}
}
