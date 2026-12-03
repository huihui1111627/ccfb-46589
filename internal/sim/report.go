package sim

import (
	"sort"

	"srcsel/internal/hostnet"
	"srcsel/internal/topo"
)

// Report is the full quantitative output of one engine run.
type Report struct {
	TotalProbes   int            `json:"total_probes"`
	DroppedProbes int            `json:"dropped_probes"`
	DropByReason  map[string]int `json:"drop_by_reason"`
	DropByOS      map[string]int `json:"drop_by_os"`
	DropByDest    map[string]int `json:"drop_by_dest"`
	// RouteTableOnly is what a checker looking at routes alone would find:
	// it flags no_route / egress_down but cannot see BCP38 or whitelist drops.
	RouteTableOnly  map[string]int   `json:"route_table_only"`
	ExplainedExtra  int              `json:"explained_extra"`
	LongConnsTotal  int              `json:"long_conns_total"`
	LongConnsBroken int              `json:"long_conns_broken"`
	Outcomes        []EventOutcome   `json:"outcomes"`
	ReasonNames     map[uint8]string `json:"reason_names"`
	SwitchSeconds   []int64          `json:"new_conn_switch_seconds"`
}

func (e *Engine) buildReport() *Report {
	rep := &Report{
		DropByReason:   map[string]int{},
		DropByOS:       map[string]int{},
		DropByDest:     map[string]int{},
		RouteTableOnly: map[string]int{"flagged": 0, "missed": 0},
		ReasonNames:    map[uint8]string{},
	}
	hosts := e.sortedHosts()
	rep.TotalProbes = len(e.records)
	for _, r := range e.records {
		if r.Status == 0 {
			continue
		}
		rep.DroppedProbes++
		reason := e.ReasonName(r.ReasonID)
		rep.DropByReason[reason]++
		rep.DropByOS[hosts[r.HostIdx].OS]++
		rep.DropByDest[e.t.Destinations[r.DestIdx].Name]++
		if reason == DropNoRoute || reason == DropEgressDown {
			rep.RouteTableOnly["flagged"]++
		} else {
			rep.RouteTableOnly["missed"]++
			rep.ExplainedExtra++
		}
	}
	for id, n := range e.reasons {
		rep.ReasonNames[id] = n
	}

	rep.LongConnsTotal = len(e.longs)
	for _, lr := range e.longs {
		if lr.failed {
			rep.LongConnsBroken++
		}
	}
	rep.Outcomes = e.outcomes
	for _, o := range e.outcomes {
		if o.NewConnSwitch >= 0 {
			rep.SwitchSeconds = append(rep.SwitchSeconds, o.NewConnSwitch)
		}
	}
	sort.Slice(rep.SwitchSeconds, func(i, j int) bool {
		return rep.SwitchSeconds[i] < rep.SwitchSeconds[j]
	})
	return rep
}

// Records exposes compact probe records for the UI and tests.
func (e *Engine) Records() []LightRecord { return e.records }

// LongRecords exposes long-lived connection outcomes.
func (e *Engine) LongRecords() []LongConnRecord {
	out := make([]LongConnRecord, len(e.longs))
	for i, lr := range e.longs {
		out[i] = lr.rec
	}
	return out
}

// HostStateAt re-evaluates one host/dest pair at the engine's current time,
// returning the detailed Path for UI inspection.
func (e *Engine) HostPathNow(h topo.Host, d topo.Destination) Path {
	return e.evalPath(h, d)
}

// States exposes host runtime states (addresses, routers) for snapshots.
func (e *Engine) States() map[string]*hostnet.State { return e.states }

// Now returns the current simulated time.
func (e *Engine) Now() int64 { return e.now }
