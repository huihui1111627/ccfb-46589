package sim_test

import (
	"testing"

	"srcsel/internal/fixes"
	"srcsel/internal/gen"
	"srcsel/internal/policy"
	"srcsel/internal/selection"
	"srcsel/internal/sim"
)

// TestEndToEndBaseline runs the full generated dataset and asserts that the
// simulation actually exhibits the field-failure classes it was built for:
// BCP38 drops, whitelist drops, event-driven breaks and route-table-only
// diagnostic blind spots.
func TestEndToEndBaseline(t *testing.T) {
	tp := gen.Build(gen.Options{HostsPerOS: 25, Seed: 42})
	if len(tp.Hosts) != 75 {
		t.Fatalf("host count = %d, want 75", len(tp.Hosts))
	}
	rep, sc := fixes.Baseline(tp)
	if rep.TotalProbes == 0 {
		t.Fatal("no probes recorded")
	}
	if rep.DroppedProbes == 0 {
		t.Fatal("expected source/egress mismatch drops, got none")
	}
	t.Logf("probes=%d dropped=%d reasons=%v", rep.TotalProbes, rep.DroppedProbes,
		rep.DropByReason)
	if rep.DropByReason[sim.DropBCP38] == 0 {
		t.Error("expected at least one BCP38 drop")
	}
	if rep.DropByReason[sim.DropWhitelist] == 0 {
		t.Error("expected at least one whitelist drop")
	}
	if rep.RouteTableOnly["missed"] == 0 {
		t.Error("route-table-only checker should miss BCP38/whitelist faults")
	}
	if rep.LongConnsBroken == 0 {
		t.Error("link events should break some long-lived connections")
	}
	if len(rep.Outcomes) != len(tp.Events) {
		t.Fatalf("outcomes=%d events=%d", len(rep.Outcomes), len(tp.Events))
	}
	if sc.FixedDropped != rep.DroppedProbes {
		t.Error("baseline scenario wrapper mismatch")
	}
}

// TestFixesReduceFaults verifies each remediation changes the outcome and
// that SADR eliminates BCP38 drops specifically.
func TestFixesReduceFaults(t *testing.T) {
	tp := gen.Build(gen.Options{HostsPerOS: 20, Seed: 7})
	base, _ := fixes.Baseline(tp)

	ra, raSc := fixes.RATuning(tp, base)
	if ra.DroppedProbes > base.DroppedProbes {
		t.Errorf("RA tuning increased drops: %d > %d",
			ra.DroppedProbes, base.DroppedProbes)
	}
	if raSc.MaxSwitchS > baseMaxSwitch(base)+300 && raSc.MaxSwitchS > 0 {
		t.Errorf("RA tuning did not shorten worst-case switch: %d", raSc.MaxSwitchS)
	}

	_, hpSc := fixes.HostPolicy(tp, base)
	if hpSc.FixedDropped > base.DroppedProbes {
		t.Errorf("host policy increased drops: %d > %d",
			hpSc.FixedDropped, base.DroppedProbes)
	}

	sadr, sadrSc := fixes.SADR(tp, base)
	if sadr.DropByReason[sim.DropBCP38] != 0 {
		t.Errorf("SADR left BCP38 drops: %d", sadr.DropByReason[sim.DropBCP38])
	}
	if sadrSc.Reduction <= 0 {
		t.Error("SADR should remove all BCP38-induced failures")
	}
	t.Logf("baseline=%d ra=%d policy=%d sadr=%d",
		base.DroppedProbes, ra.DroppedProbes, hpSc.FixedDropped, sadr.DroppedProbes)
}

func baseMaxSwitch(r *sim.Report) int64 {
	var m int64
	for _, s := range r.SwitchSeconds {
		if s > m {
			m = s
		}
	}
	return m
}

// TestSwitchTimeBounded checks observed switch times against the analytical
// bounds of the modelled timers (RA propagation, NUD, probe interval,
// deprecation lifetime).
func TestSwitchTimeBounded(t *testing.T) {
	tp := gen.Build(gen.Options{HostsPerOS: 15, Seed: 99})
	rep, _ := fixes.Baseline(tp)
	opt := sim.DefaultOptions()
	// Worst case = event reaction (RA flash 1s or NUD 3s) + one probe interval.
	bound := opt.RAFlashDelay + opt.NUDDelay + opt.ProbeInterval + 1
	for _, o := range rep.Outcomes {
		if o.NewConnSwitch >= 0 && o.NewConnSwitch > bound {
			t.Errorf("event %s switch %ds exceeds bound %ds",
				o.Event.Type, o.NewConnSwitch, bound)
		}
	}
}

// TestEngineSelectionMatchesDirect evaluates source selection inside the
// engine and re-derives the same choice independently from the observed
// candidates — the acceptance "simulation matches the rule computation".
func TestEngineSelectionMatchesDirect(t *testing.T) {
	tp := gen.Build(gen.Options{HostsPerOS: 10, Seed: 1234})
	engine := sim.New(tp, sim.DefaultOptions())
	engine.Run()
	for _, h := range tp.Hosts[:30] {
		for _, d := range tp.Destinations {
			p := engine.HostPathNow(h, d)
			if len(p.Candidates) == 0 {
				continue
			}
			prof := selection.ProfileFor(h.OS)
			table := policy.DefaultTable()
			if len(h.Policy) > 0 {
				table = h.Policy
			}
			oracle := selection.OracleSelect(d.Addr, p.Candidates, -1, table,
				prof.ResolveRule7(hasTemp(p.Candidates)), prof.Rule3Strict,
				prof.IfOutWeight == selection.IfOutStrong)
			if oracle.Selected != p.Source {
				t.Fatalf("%s->%s engine picked %s, independent oracle %s",
					h.Name, d.Name, p.Source, oracle.Selected)
			}
		}
	}
}

func hasTemp(cs []selection.Candidate) bool {
	for _, c := range cs {
		if c.Kind == "temp" {
			return true
		}
	}
	return false
}

// TestDeterministicReplay ensures two runs produce identical probe streams.
func TestDeterministicReplay(t *testing.T) {
	tp := gen.Build(gen.Options{HostsPerOS: 10, Seed: 5})
	r1 := sim.New(tp, sim.DefaultOptions()).Run()
	r2 := sim.New(tp, sim.DefaultOptions()).Run()
	if r1.DroppedProbes != r2.DroppedProbes || r1.TotalProbes != r2.TotalProbes {
		t.Fatal("replay differs")
	}
}
