// Package sim is the event-driven network simulator: it replays router
// advertisements, address lifetimes, privacy rotations, link and prefix
// events, then evaluates source selection, egress choice and carrier/peer
// filtering for short probes and long-lived connections.
package sim

import (
	"container/heap"
	"net/netip"
	"sort"

	"srcsel/internal/hostnet"
	"srcsel/internal/policy"
	"srcsel/internal/topo"
)

// Drop reasons used across reports and the UI.
const (
	DropNone         = ""
	DropNoRoute      = "no_route"
	DropEgressDown   = "egress_down"
	DropNoSource     = "no_source"
	DropBCP38        = "bcp38"
	DropWhitelist    = "whitelist"
	DropSADRNoEgress = "sadr_no_egress"
	DropAddrGone     = "addr_gone"
)

// Options tunes engine behaviour; fixes programs these knobs.
type Options struct {
	ProbeInterval   int64 // spacing between new-connection probes, seconds
	ReconnectDelay  int64 // long-lived connection retry backoff, seconds
	NUDDelay        int64 // NUD failure detection for pinned connections, seconds
	RAFlashDelay    int64 // config-change RA propagation delay, seconds
	SADR            bool  // source-aware egress routing
	PolicyOverrides map[string][]policy.Entry
	// RouterPrefOverride lets a fix reorder RFC 4191 preferences.
	RouterPrefOverride map[string]int
}

// DefaultOptions returns realistic-ish timing constants.
func DefaultOptions() Options {
	return Options{
		ProbeInterval:  120,
		ReconnectDelay: 60,
		NUDDelay:       3,
		RAFlashDelay:   1,
	}
}

// LightRecord is one probe outcome in compact form (traces are regenerated
// on demand by replaying the deterministic engine to the same time).
type LightRecord struct {
	T        int64
	HostIdx  uint16
	DestIdx  uint16
	SrcIdx   int16 // index into topology-derived address table, -1 none
	RtrIdx   int16 // index into routers, -1 none
	Status   uint8 // 0 ok, 1 dropped
	Rule     uint8 // deciding RFC 6724 rule
	ReasonID uint8
}

// LongConnRecord traces one pinned connection from t=0.
type LongConnRecord struct {
	HostIdx       uint16
	DestIdx       uint16
	SrcIdx        int16
	StartRtrIdx   int16
	FailedAt      int64 // -1 never failed
	ReasonID      uint8
	ReconnectedAt int64 // -1 never reconnected
	HealedAt      int64 // -1 path for original source never healed
}

// EventOutcome quantifies host reaction to one topology event.
type EventOutcome struct {
	Event         topo.Event `json:"event"`
	AffectedHosts int        `json:"affected_hosts"`
	// New-connection source switch: seconds from event to first working probe
	// with a different (working) source. -1 = never switched.
	NewConnSwitch       int64 `json:"new_conn_switch_s"`
	MaxNewSwitch        int64 `json:"max_new_conn_switch_s"`
	OldConnBroken       int   `json:"old_conn_broken"`
	OldConnBlackholeMax int64 `json:"old_conn_blackhole_max_s"`
	ReconnectMax        int64 `json:"reconnect_max_s"`
}

type qItem struct {
	at     int64
	kind   string
	router string
	host   string
	timer  hostnet.PendingTimer
	seq    int
}

type pq []*qItem

func (p pq) Len() int { return len(p) }
func (p pq) Less(i, j int) bool {
	if p[i].at != p[j].at {
		return p[i].at < p[j].at
	}
	return p[i].seq < p[j].seq
}
func (p pq) Swap(i, j int) { p[i], p[j] = p[j], p[i] }
func (p *pq) Push(x any)   { *p = append(*p, x.(*qItem)) }
func (p *pq) Pop() any {
	old := *p
	n := len(old)
	it := old[n-1]
	*p = old[:n-1]
	return it
}

type longRT struct {
	rec         LongConnRecord
	src         netip.Addr
	failed      bool
	reconnected bool
	nextRetry   int64
}

// Engine runs one simulation.
type Engine struct {
	t   *topo.Topology
	opt Options

	states map[string]*hostnet.State
	queue  pq
	seq    int
	now    int64

	// current prefix information options actually being advertised
	pi        map[string]map[netip.Prefix]topo.RASpec
	routerUp  map[string]bool
	knownDown map[string]map[string]int64 // host -> router -> usable-again time
	downSince map[string]int64

	records        []LightRecord
	longs          []*longRT
	outcomes       []EventOutcome
	windowStates   map[int]*windowState
	initialized    bool
	savedActiveIdx []int
	reasonIDs      map[string]uint8
	reasons        map[uint8]string
	addrIDs        map[netip.Addr]int16
	addrs          []netip.Addr
	rtrIDs         map[string]int16

	// per host-dest, last probe used for event-window comparisons
	lastProbe map[uint32]LightRecord
}

// New constructs an engine and indexes the topology.
func New(t *topo.Topology, opt Options) *Engine {
	if opt.ProbeInterval == 0 {
		opt = DefaultOptions()
	}
	e := &Engine{
		t: t, opt: opt,
		states:       map[string]*hostnet.State{},
		pi:           map[string]map[netip.Prefix]topo.RASpec{},
		routerUp:     map[string]bool{},
		knownDown:    map[string]map[string]int64{},
		downSince:    map[string]int64{},
		windowStates: map[int]*windowState{},
		reasonIDs:    map[string]uint8{},
		reasons:      map[uint8]string{},
		addrIDs:      map[netip.Addr]int16{},
		rtrIDs:       map[string]int16{},
		lastProbe:    map[uint32]LightRecord{},
	}
	for i, r := range t.Routers {
		e.rtrIDs[r.Name] = int16(i)
	}
	for _, h := range t.Hosts {
		e.states[h.Name] = hostnet.New(&h)
		e.knownDown[h.Name] = map[string]int64{}
	}
	for _, r := range t.Routers {
		m := map[netip.Prefix]topo.RASpec{}
		for _, pi := range r.Announces {
			m[pi.Prefix] = pi
		}
		e.pi[r.Name] = m
		e.routerUp[r.Name] = r.Up
	}
	return e
}

func (e *Engine) reasonID(r string) uint8 {
	if r == DropNone {
		return 0
	}
	if id, ok := e.reasonIDs[r]; ok {
		return id
	}
	id := uint8(len(e.reasons) + 1)
	e.reasons[id] = r
	e.reasonIDs[r] = id
	return id
}

// ReasonName maps a stored reason id back to its string.
func (e *Engine) ReasonName(id uint8) string {
	if id == 0 {
		return DropNone
	}
	return e.reasons[id]
}

func (e *Engine) addrID(a netip.Addr) int16 {
	if !a.IsValid() {
		return -1
	}
	if id, ok := e.addrIDs[a]; ok {
		return id
	}
	id := int16(len(e.addrs))
	e.addrs = append(e.addrs, a)
	e.addrIDs[a] = id
	return id
}

// AddrByID exposes the compact-record address table.
func (e *Engine) AddrByID(id int16) netip.Addr {
	if id < 0 || int(id) >= len(e.addrs) {
		return netip.Addr{}
	}
	return e.addrs[id]
}

func (e *Engine) push(at int64, kind string, it qItem) {
	e.seq++
	it.at = at
	it.kind = kind
	it.seq = e.seq
	heap.Push(&e.queue, &it)
}

// Run executes the full simulation and returns the aggregated report.
func (e *Engine) Run() *Report {
	return e.runUntil(e.t.SimDuration, true)
}

// RunUntil advances the simulation to t and returns. It is used by the web
// service to inspect arbitrary points in the timeline without storing full
// snapshots; the engine is deterministic, so replay is cheap and exact.
func (e *Engine) RunUntil(t int64) {
	e.runUntil(t, false)
}

func (e *Engine) runUntil(limit int64, collect bool) *Report {
	if !e.initialized {
		e.initialized = true
		// Initial RA sweep first, so default-router lists and SLAAC
		// addresses exist before any connection is opened at t=0.
		for _, r := range e.t.Routers {
			if e.routerUp[r.Name] {
				e.dispatchRA(0, r.Name, true)
			}
		}
		// The first periodic RA must arrive before the router lifetime
		// (3 * interval) learned at t=0 expires; schedule the chain from
		// interval/2 and reschedule each time the RA is actually delivered.
		for _, r := range e.t.Routers {
			next := r.RAdvInterval
			if next > 1 {
				next = r.RAdvInterval / 2
			}
			e.push(next, "ra", qItem{router: r.Name})
		}
		for _, h := range e.t.Hosts {
			e.push(e.t.TempPreferred, "temp_tick", qItem{host: h.Name})
		}
		e.openLongConns(0)
		for tick := e.opt.ProbeInterval; tick < e.t.SimDuration; tick += e.opt.ProbeInterval {
			e.push(tick, "probe", qItem{})
		}
		for _, ev := range e.t.Events {
			e.push(ev.T, "event", qItem{router: ev.Router})
		}
	}

	var activeIdx []int
	if e.savedActiveIdx != nil {
		activeIdx = e.savedActiveIdx
	}

	for len(e.queue) > 0 {
		next := e.queue[0]
		if next.at > limit {
			break
		}
		it := heap.Pop(&e.queue).(*qItem)
		e.now = it.at
		switch it.kind {
		case "ra":
			if e.routerUp[it.router] {
				e.dispatchRA(it.at, it.router, true)
			}
			if r := e.t.RouterByName(it.router); r != nil {
				e.push(it.at+r.RAdvInterval, "ra", qItem{router: it.router})
			}
		case "timer":
			e.handleTimer(it.timer)
		case "temp_tick":
			e.rotateAll(it.host)
			e.push(it.at+e.t.TempPreferred, "temp_tick", qItem{host: it.host})
		case "event":
			if ev := e.eventAt(it.at, it.router); ev != nil {
				e.applyEventTracked(ev, &activeIdx)
			}
		case "probe":
			e.openPendingLongs(it.at)
			e.probeAll(it.at)
			e.evaluateLongs(it.at)
			activeIdx = e.measureWindowsIdx(activeIdx)
		case "ra_flash":
			if e.routerUp[it.router] {
				e.dispatchRA(it.at, it.router, true)
			}
		case "nud":
		}
	}
	e.savedActiveIdx = activeIdx
	if !collect {
		return nil
	}
	return e.buildReport()
}

// eventAt finds the topology event firing at time t for router r.
func (e *Engine) eventAt(t int64, r string) *topo.Event {
	for i := range e.t.Events {
		ev := &e.t.Events[i]
		if ev.T == t && ev.Router == r {
			return ev
		}
	}
	return nil
}

func (e *Engine) handleTimer(tm hostnet.PendingTimer) {
	st := e.states[tm.Host]
	if st == nil {
		return
	}
	switch tm.Kind {
	case hostnet.TimerAddrPreferred:
		// State is derived; nothing to mutate, but a probe at this instant
		// will observe deprecation. Nothing to do.
	case hostnet.TimerAddrValid:
		// Stale valid-expiry timers linger after RA refreshes; only remove
		// the address if its current deadline has actually elapsed.
		for _, a := range st.Addrs {
			if a.Addr == tm.Addr && a.ValidUntil > e.now {
				return
			}
		}
		st.ExpireAddr(tm.Addr)
	case hostnet.TimerTempRotate:
		if r := e.routerForPrefix(tm.Host, tm.Prefix); r != "" {
			timers := st.RotateTemp(e.now, e.pi[r], e.t.TempPreferred, e.t.TempValid)
			for _, nt := range timers {
				e.push(nt.At, "timer", qItem{host: nt.Host, timer: nt})
			}
		}
	case hostnet.TimerRouterExpire:
		// Stale expiry timers linger after every RA refresh; only expire
		// the router if its current deadline has actually elapsed.
		if rt, ok := st.Routers[tm.Router]; ok && rt.ExpireAt > e.now {
			return
		}
		st.ExpireRouter(tm.Router)
	}
}

func (e *Engine) routerForPrefix(host string, p netip.Prefix) string {
	st := e.states[host]
	// Iterate routers in topology order: the same carrier prefix is
	// advertised on multiple segments, and map iteration would otherwise
	// make the choice (and timer scheduling) nondeterministic.
	for _, rt := range e.t.Routers {
		m, ok := e.pi[rt.Name]
		if !ok {
			continue
		}
		if _, ok := m[p]; !ok {
			continue
		}
		if st != nil && st.Host.IfaceOnSegment(rt.Segment) {
			return rt.Name
		}
	}
	return ""
}

// dispatchRA delivers one full RA from a router to every host on its segment.
// installTimers is true only for the initial sweep and flash RAs after
// topology changes; periodic RAs merely refresh deadlines in host state.
func (e *Engine) dispatchRA(now int64, routerName string, installTimers bool) {
	r := e.t.RouterByName(routerName)
	if r == nil {
		return
	}
	raLifetime := 3 * r.RAdvInterval
	for _, h := range e.t.Hosts {
		st := e.states[h.Name]
		onSeg := false
		for _, f := range h.Ifaces {
			if f.Segment == r.Segment {
				onSeg = true
			}
		}
		if !onSeg {
			continue
		}
		rt := st.LearnRouter(now, r, raLifetime)
		if installTimers {
			e.push(rt.At, "timer", qItem{host: h.Name, timer: rt})
		}
		for _, pi := range e.pi[routerName] {
			timers := st.ApplyRA(now, r, pi, e.t.TempPreferred, e.t.TempValid)
			if installTimers {
				for _, nt := range timers {
					// Only schedule valid-expiry; preferred expiry is a
					// derived state and needs no queue item.
					if nt.Kind == hostnet.TimerAddrValid {
						e.push(nt.At, "timer", qItem{host: h.Name, timer: nt})
					}
				}
			}
		}
	}
}

// rotateAll performs one RFC 4941 privacy rotation for a host across every
// autonomous prefix it currently holds.
func (e *Engine) rotateAll(hostName string) {
	st := e.states[hostName]
	if st == nil || st.PrivacyMode != "prefer-temp" {
		return
	}
	prefixes := map[netip.Prefix]topo.RASpec{}
	for _, rt := range e.t.Routers {
		for p, pi := range e.pi[rt.Name] {
			// First advertiser wins; topology order makes this deterministic.
			if _, seen := prefixes[p]; !seen {
				prefixes[p] = pi
			}
		}
	}
	for _, nt := range st.RotateTemp(e.now, prefixes, e.t.TempPreferred, e.t.TempValid) {
		if nt.Kind == hostnet.TimerAddrValid {
			e.push(nt.At, "timer", qItem{host: nt.Host, timer: nt})
		}
	}
}

// sortedHosts / sortedDests give every iteration deterministic order.
func (e *Engine) sortedHosts() []topo.Host {
	out := append([]topo.Host(nil), e.t.Hosts...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
