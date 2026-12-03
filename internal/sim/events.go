package sim

import (
	"net/netip"
	"sort"

	"srcsel/internal/hostnet"
	"srcsel/internal/topo"
)

// applyEvent mutates topology state for one timed event and seeds the
// follow-up work (flash RAs, NUD probes, prefix timers).
func (e *Engine) applyEvent(ev *topo.Event) EventOutcome {
	out := EventOutcome{Event: *ev}
	out.NewConnSwitch = -1
	out.MaxNewSwitch = -1
	out.OldConnBlackholeMax = -1
	out.ReconnectMax = -1

	r := e.t.RouterByName(ev.Router)
	if r == nil {
		return out
	}
	affected := 0
	for _, h := range e.t.Hosts {
		if h.IfaceOnSegment(r.Segment) {
			affected++
		}
	}
	out.AffectedHosts = affected

	switch ev.Type {
	case topo.EvLinkDown:
		e.routerUp[ev.Router] = false
		e.downSince[ev.Router] = e.now
		for _, h := range e.t.Hosts {
			if h.IfaceOnSegment(r.Segment) {
				e.states[h.Name].RouterDown(ev.Router)
				e.knownDown[h.Name][ev.Router] = e.now + e.opt.NUDDelay
			}
		}
		// Existing connections discover the dead neighbour after NUD delay.
		e.push(e.now+e.opt.NUDDelay, "nud", qItem{router: ev.Router})

	case topo.EvLinkUp:
		e.routerUp[ev.Router] = true
		delete(e.downSince, ev.Router)
		for _, h := range e.t.Hosts {
			if h.IfaceOnSegment(r.Segment) {
				e.states[h.Name].RouterUp(ev.Router)
				delete(e.knownDown[h.Name], ev.Router)
			}
		}
		e.push(e.now+e.opt.RAFlashDelay, "ra_flash", qItem{router: ev.Router})

	case topo.EvPrefixWithdraw:
		if m, ok := e.pi[ev.Router]; ok {
			if pi, ok := m[ev.Prefix]; ok {
				pi.ValidLifetime = 0
				pi.PreferredLifetime = 0
				m[ev.Prefix] = pi
			}
		}
		e.push(e.now+e.opt.RAFlashDelay, "ra_flash", qItem{router: ev.Router})

	case topo.EvPrefixAdd:
		if ev.NewSpec != nil {
			e.pi[ev.Router][ev.NewSpec.Prefix] = *ev.NewSpec
		}
		e.push(e.now+e.opt.RAFlashDelay, "ra_flash", qItem{router: ev.Router})

	case topo.EvLifetimeChange:
		if ev.NewSpec != nil {
			e.pi[ev.Router][ev.NewSpec.Prefix] = *ev.NewSpec
		}
		e.push(e.now+e.opt.RAFlashDelay, "ra_flash", qItem{router: ev.Router})
	}
	return out
}

// probeAll evaluates every host/destination pair once and stores a compact
// record; this models freshly initiated connections at this instant.
func (e *Engine) probeAll(now int64) {
	hosts := e.sortedHosts()
	for hi := range hosts {
		h := hosts[hi]
		st := e.states[h.Name]
		for di := range e.t.Destinations {
			d := e.t.Destinations[di]
			p := e.evalPath(h, d)
			srcID := int16(-1)
			rtrID := int16(-1)
			if p.Source.IsValid() {
				srcID = e.addrID(p.Source)
			}
			if p.Egress != nil {
				rtrID = e.rtrIDs[p.Egress.Name]
			}
			status := uint8(0)
			if p.DropReason != DropNone {
				status = 1
			}
			rec := LightRecord{
				T: now, HostIdx: uint16(hi), DestIdx: uint16(di),
				SrcIdx: srcID, RtrIdx: rtrID, Status: status,
				Rule:     uint8(p.Selection.DecidedBy),
				ReasonID: e.reasonID(p.DropReason),
			}
			e.records = append(e.records, rec)
			key := uint32(hi)<<16 | uint32(di)
			e.lastProbe[key] = rec
			_ = st
		}
	}
}

// openLongConns pins one long-lived connection per host/dest pair at t=0.
// Its source and egress never change unless the connection breaks and the
// application reconnects — this is what makes source/egress mismatch visible
// for existing sessions. Hosts whose SLAAC addresses are not yet ready are
// retried on the first probe tick.
func (e *Engine) openLongConns(now int64) {
	hosts := e.sortedHosts()
	for hi := range hosts {
		h := hosts[hi]
		for di := range e.t.Destinations {
			d := e.t.Destinations[di]
			p := e.evalPath(h, d)
			if !p.Source.IsValid() {
				continue // retry later via openPendingLongs
			}
			if e.longExists(uint16(hi), uint16(di)) {
				continue
			}
			rec := LongConnRecord{
				HostIdx: uint16(hi), DestIdx: uint16(di),
				SrcIdx: e.addrID(p.Source), StartRtrIdx: -1,
				FailedAt: -1, ReconnectedAt: -1, HealedAt: -1,
			}
			if p.Egress != nil {
				rec.StartRtrIdx = e.rtrIDs[p.Egress.Name]
			}
			lr := &longRT{rec: rec, src: p.Source, nextRetry: -1}
			e.longs = append(e.longs, lr)
		}
	}
}

// openPendingLongs retries long-connection establishment for host/dest
// pairs that had no source address at t=0.
func (e *Engine) openPendingLongs(now int64) {
	hosts := e.sortedHosts()
	for hi := range hosts {
		h := hosts[hi]
		for di := range e.t.Destinations {
			if e.longExists(uint16(hi), uint16(di)) {
				continue
			}
			d := e.t.Destinations[di]
			p := e.evalPath(h, d)
			if !p.Source.IsValid() {
				continue
			}
			rec := LongConnRecord{
				HostIdx: uint16(hi), DestIdx: uint16(di),
				SrcIdx: e.addrID(p.Source), StartRtrIdx: -1,
				FailedAt: -1, ReconnectedAt: -1, HealedAt: -1,
			}
			if p.Egress != nil {
				rec.StartRtrIdx = e.rtrIDs[p.Egress.Name]
			}
			e.longs = append(e.longs,
				&longRT{rec: rec, src: p.Source, nextRetry: -1})
		}
	}
}

func (e *Engine) longExists(hi, di uint16) bool {
	for _, lr := range e.longs {
		if lr.rec.HostIdx == hi && lr.rec.DestIdx == di {
			return true
		}
	}
	return false
}

// evaluateLongs checks pinned connections against current forwarding state.
// It only consults the cheap pinned-path predicate; full source selection
// runs exclusively when a broken connection attempts a reconnect.
func (e *Engine) evaluateLongs(now int64) {
	for _, lr := range e.longs {
		h := e.t.Hosts[lr.rec.HostIdx]
		d := e.t.Destinations[lr.rec.DestIdx]
		st := e.states[h.Name]

		if !e.addrStillPresent(st, lr.src) {
			if !lr.failed {
				lr.failed = true
				lr.rec.FailedAt = now
				lr.rec.ReasonID = e.reasonID(DropAddrGone)
				lr.nextRetry = now + e.opt.ReconnectDelay
			}
			e.maybeReconnect(lr, now)
			continue
		}

		reason := e.pinnedPathReason(h, d, lr)
		if reason != DropNone {
			if !lr.failed {
				lr.failed = true
				lr.rec.FailedAt = now
				lr.rec.ReasonID = e.reasonID(reason)
				lr.nextRetry = now + e.opt.ReconnectDelay
			}
			e.maybeReconnect(lr, now)
		} else if lr.failed && lr.rec.HealedAt < 0 {
			lr.rec.HealedAt = now
		}
	}
}

func (e *Engine) maybeReconnect(lr *longRT, now int64) {
	if !lr.failed || lr.reconnected || now < lr.nextRetry {
		return
	}
	h := e.t.Hosts[lr.rec.HostIdx]
	d := e.t.Destinations[lr.rec.DestIdx]
	p := e.evalPath(h, d)
	if p.DropReason == DropNone {
		lr.reconnected = true
		lr.rec.ReconnectedAt = now
		lr.src = p.Source
		lr.rec.SrcIdx = e.addrID(p.Source)
		if p.Egress != nil {
			lr.rec.StartRtrIdx = e.rtrIDs[p.Egress.Name]
		}
		return
	}
	lr.nextRetry = now + e.opt.ReconnectDelay
}

// pinnedPathReason applies egress/filter checks to a connection whose source
// address is already pinned, including NUD-gated router failure detection.
func (e *Engine) pinnedPathReason(h topo.Host, d topo.Destination, lr *longRT) string {
	st := e.states[h.Name]
	rtrName := e.routerNameByID(lr.rec.StartRtrIdx)
	rtrEntry := st.Routers[rtrName]
	if rtrEntry == nil {
		return DropNoRoute
	}
	// NUD gate: a locally-down router is only treated as failed once the
	// host's neighbour-unreachability detection would have fired.
	if !e.routerUp[rtrName] {
		if e.now < e.knownDown[h.Name][rtrName] {
			return DropNone // host still believes the path is good
		}
		return DropEgressDown
	}
	carrier := e.t.CarrierByName(rtrEntry.Carrier)
	if carrier != nil && carrier.BCP38 && !carrier.OwnsAddr(lr.src) {
		return DropBCP38
	}
	for _, wl := range d.WhitelistPrefixes {
		if wl.Contains(lr.src) {
			return DropNone
		}
	}
	if len(d.WhitelistPrefixes) > 0 {
		return DropWhitelist
	}
	return DropNone
}

func (e *Engine) addrStillPresent(st *hostnet.State, a netip.Addr) bool {
	for _, x := range st.Addrs {
		if x.Addr == a && x.Valid(e.now) {
			return true
		}
	}
	return false
}

func (e *Engine) routerNameByID(id int16) string {
	if id < 0 || int(id) >= len(e.t.Routers) {
		return ""
	}
	return e.t.Routers[id].Name
}

// applyEventTracked applies an event and immediately snapshots the
// pre-event source baseline (the next probe tick then measures switches).
func (e *Engine) applyEventTracked(ev *topo.Event, active *[]int) {
	out := e.applyEvent(ev)
	e.outcomes = append(e.outcomes, out)
	idx := len(e.outcomes) - 1
	*active = append(*active, idx)
	if e.windowStates == nil {
		e.windowStates = map[int]*windowState{}
	}
	e.windowStates[idx] = e.newWindow(&e.outcomes[idx])
}

// windowState holds per-event incremental measurement state.
type windowState struct {
	outcome  *EventOutcome
	evT      int64
	seg      string
	preSrc   map[uint32]int16 // host-dest key -> last source before event
	preRtr   map[uint32]int16 // host-dest key -> last egress before event
	switched map[uint32]bool
}

// newWindow snapshots the last observed source and egress at event time.
func (e *Engine) newWindow(o *EventOutcome) *windowState {
	rt := e.t.RouterByName(o.Event.Router)
	seg := ""
	if rt != nil {
		seg = rt.Segment
	}
	ws := &windowState{outcome: o, evT: o.Event.T, seg: seg,
		preSrc: map[uint32]int16{}, preRtr: map[uint32]int16{},
		switched: map[uint32]bool{}}
	for key, rec := range e.lastProbe {
		// Probe and event can land on the same second; the probe ran first
		// in the queue ordering, so its values are the legitimate baseline.
		if rec.T <= o.Event.T {
			ws.preSrc[key] = rec.SrcIdx
			ws.preRtr[key] = rec.RtrIdx
		}
	}
	return ws
}

// measureWindowsIdx is the index-based wrapper used by the resumable engine.
func (e *Engine) measureWindowsIdx(activeIdx []int) []int {
	if len(activeIdx) == 0 {
		return activeIdx
	}
	ptrs := make([]*EventOutcome, len(activeIdx))
	for i, idx := range activeIdx {
		ptrs[i] = &e.outcomes[idx]
	}
	kept := e.measureWindows(ptrs)
	if len(kept) == len(ptrs) {
		return activeIdx
	}
	var out []int
	keptSet := map[*EventOutcome]bool{}
	for _, k := range kept {
		keptSet[k] = true
	}
	for i, idx := range activeIdx {
		if keptSet[ptrs[i]] {
			out = append(out, idx)
		} else {
			delete(e.windowStates, idx)
		}
	}
	return out
}

// measureWindows runs once per probe tick over still-open event windows.
func (e *Engine) measureWindows(active []*EventOutcome) []*EventOutcome {
	if len(active) == 0 {
		return active
	}
	var keep []*EventOutcome
	for _, o := range active {
		ws := e.windowStates[e.indexOfOutcome(o)]
		if ws == nil {
			idx := e.indexOfOutcome(o)
			ws = e.newWindow(o)
			e.windowStates[idx] = ws
		}
		hosts := e.sortedHosts()
		for hi, h := range hosts {
			if ws.seg != "" && !h.IfaceOnSegment(ws.seg) {
				continue
			}
			for di := range e.t.Destinations {
				key := uint32(hi)<<16 | uint32(di)
				cur, ok := e.lastProbe[key]
				if !ok || cur.T <= ws.evT {
					continue
				}
				beforeSrc, had := ws.preSrc[key]
				beforeRtr := ws.preRtr[key]
				// A switch is a change of the selected source OR of the
				// egress router: a link failure moves traffic to the other
				// carrier without changing the source, while a withdrawal
				// or deprecation changes the source itself.
				changed := cur.SrcIdx != beforeSrc || cur.RtrIdx != beforeRtr
				if had && !ws.switched[key] && changed && cur.T > ws.evT &&
					(cur.SrcIdx >= 0 || cur.RtrIdx >= 0) {
					dt := cur.T - ws.evT
					ws.switched[key] = true
					if o.NewConnSwitch < 0 || dt < o.NewConnSwitch {
						o.NewConnSwitch = dt
					}
					if dt > o.MaxNewSwitch {
						o.MaxNewSwitch = dt
					}
				}
			}
		}

		// Long-lived connection damage within a 1800s observation window.
		// Only connections that were healthy when the event fired can be
		// blamed on it; sessions already failing from t=0 whitelist/BCP38
		// policy are reported separately in the aggregate totals.
		broken, bhMax, rcMax := 0, int64(-1), int64(-1)
		for _, lr := range e.longs {
			if lr.rec.FailedAt <= ws.evT {
				continue
			}
			if lr.rec.FailedAt > ws.evT+1800 {
				continue
			}
			broken++
			end := int64(-1)
			if lr.rec.HealedAt > 0 {
				end = lr.rec.HealedAt
			} else if lr.rec.ReconnectedAt > 0 {
				end = lr.rec.ReconnectedAt
			}
			if end > 0 {
				bh := end - ws.evT
				if bh > bhMax {
					bhMax = bh
				}
			} else if b := e.now - ws.evT; b > bhMax {
				bhMax = b
			}
			if lr.rec.ReconnectedAt > 0 {
				if rc := lr.rec.ReconnectedAt - ws.evT; rc > rcMax {
					rcMax = rc
				}
			}
		}
		o.OldConnBroken = broken
		o.OldConnBlackholeMax = bhMax
		o.ReconnectMax = rcMax

		if e.now <= ws.evT+1800 {
			keep = append(keep, o)
		} else {
			delete(e.windowStates, e.indexOfOutcome(o))
		}
	}
	return keep
}

// indexOfOutcome returns the slice index of an outcome pointer.
func (e *Engine) indexOfOutcome(o *EventOutcome) int {
	for i := range e.outcomes {
		if &e.outcomes[i] == o {
			return i
		}
	}
	return -1
}

// sortedRouterNames is used by reports for stable ordering.
func sortedRouterNames(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
