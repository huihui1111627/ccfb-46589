// Package hostnet models per-host runtime state: addresses with their
// lifetimes, router-advertisement processing (RFC 4861 §5.5.3 / §6),
// temporary address rotation (RFC 4941) and the default router list.
package hostnet

import (
	"net/netip"

	"srcsel/internal/ipv6x"
	"srcsel/internal/topo"
)

// AddrState is one live address plus its lifecycle timers.
type AddrState struct {
	Addr           netip.Addr
	Prefix         netip.Prefix
	IfIndex        int
	Kind           topo.AddrKind
	PreferredUntil int64 // absolute sim time; <= now means deprecated
	ValidUntil     int64 // absolute sim time; <= now means removed
	TempEpoch      int64
}

// Preferred reports whether the address is still in its preferred lifetime.
func (a AddrState) Preferred(now int64) bool { return now < a.PreferredUntil }

// Deprecated is the RFC 4862 state between preferred and valid expiry.
func (a AddrState) Deprecated(now int64) bool {
	return now >= a.PreferredUntil && now < a.ValidUntil
}

// Valid reports whether the address is still usable.
func (a AddrState) Valid(now int64) bool { return now < a.ValidUntil }

// RouterEntry is one default-router candidate learned from an RA.
type RouterEntry struct {
	Name      string     `json:"name"`
	LinkLocal netip.Addr `json:"link_local"`
	Carrier   string     `json:"carrier"`
	Pref      int        `json:"pref"`
	ExpireAt  int64      `json:"expire_at"`
	Up        bool       `json:"up"`
	IfIndex   int        `json:"if_index"`
}

// TimerKinds identify scheduled internal events.
const (
	TimerAddrPreferred = "addr_preferred_expire"
	TimerAddrValid     = "addr_valid_expire"
	TimerTempRotate    = "temp_rotate"
	TimerRouterExpire  = "router_expire"
)

// PendingTimer is returned by the engine so it can schedule state changes.
type PendingTimer struct {
	At       int64
	Kind     string
	Host     string
	Addr     netip.Addr
	Router   string
	IfIndex  int
	Prefix   netip.Prefix
	TempHost string
}

// State is the full runtime view of one host.
type State struct {
	Host    *topo.Host
	Addrs   []*AddrState
	Routers map[string]*RouterEntry
	// PrivacyMode: none | prefer-public | prefer-temp
	PrivacyMode string
	// DefaultRouterPreference overrides learned prefs when the policy fix
	// installs an administrative preference.
	PolicyOverride bool
}

// New builds runtime state for a host without installing any dynamic
// addresses yet (the engine's initial RA sweep does that). Static address
// configuration is installed immediately with effectively infinite lifetime.
func New(h *topo.Host) *State {
	mode := "none"
	switch h.OS {
	case topo.OSLinux:
		mode = "prefer-temp" // typical modern distro default (use_tempaddr=2)
	case topo.OSWindows:
		mode = "prefer-temp"
	case topo.OSMacOS:
		mode = "prefer-public"
	}
	if h.PrivacyOverride != "" {
		mode = h.PrivacyOverride
	}
	s := &State{
		Host:        h,
		Routers:     map[string]*RouterEntry{},
		PrivacyMode: mode,
	}
	for _, ac := range h.Addrs {
		if ac.Kind != topo.KindStatic || !ac.StaticAddr.IsValid() {
			continue
		}
		s.Addrs = append(s.Addrs, &AddrState{
			Addr: ac.StaticAddr, Prefix: ac.Prefix, IfIndex: ac.IfIndex,
			Kind:           topo.KindStatic,
			PreferredUntil: 1 << 62,
			ValidUntil:     1 << 62,
		})
	}
	return s
}

// TempInUse reports whether at least one temporary address exists, i.e.
// rule 7 has real candidates to act on.
func (s *State) TempInUse() bool {
	for _, a := range s.Addrs {
		if a.Kind == topo.KindTemp {
			return true
		}
	}
	return false
}

// ApplyRA processes one prefix-information option from an incoming RA and
// returns timers that must be scheduled. Stateless SLAAC addresses are
// created/refreshed deterministically.
func (s *State) ApplyRA(now int64, r *topo.Router, pi topo.RASpec,
	tempPref, tempValid int64) []PendingTimer {

	var out []PendingTimer
	iface := s.ifaceForSegment(r.Segment)
	if iface < 0 {
		return nil
	}

	// Valid lifetime 0 means the prefix is withdrawn.
	if pi.ValidLifetime == 0 {
		s.removePrefix(pi.Prefix)
		return nil
	}

	if pi.Autonomous {
		s.ensureSLAAC(now, pi, iface, r)
		s.ensureTemp(now, pi, iface, r, tempPref, tempValid)
	}

	// Refresh timers on every RA for every address under this prefix.
	for _, a := range s.Addrs {
		if pi.Prefix.Contains(a.Addr) && a.IfIndex == iface {
			a.ValidUntil = now + pi.ValidLifetime
			if a.Kind == topo.KindTemp {
				// RFC 4941: temp preferred/valid are host-controlled, but
				// a prefix preferred lifetime of 0 forces deprecation.
				if pi.PreferredLifetime == 0 {
					a.PreferredUntil = now
				} else {
					a.PreferredUntil = now + tempPref
					a.ValidUntil = now + min64(pi.ValidLifetime, tempValid)
				}
			} else {
				a.PreferredUntil = now + pi.PreferredLifetime
			}
			out = append(out,
				PendingTimer{At: a.PreferredUntil, Kind: TimerAddrPreferred,
					Host: s.Host.Name, Addr: a.Addr, IfIndex: iface, Prefix: pi.Prefix},
				PendingTimer{At: a.ValidUntil, Kind: TimerAddrValid,
					Host: s.Host.Name, Addr: a.Addr, IfIndex: iface, Prefix: pi.Prefix},
			)
		}
	}
	return out
}

// LearnRouter records/updates a default router from an RA header.
func (s *State) LearnRouter(now int64, r *topo.Router, raLifetime int64) PendingTimer {
	iface := s.ifaceForSegment(r.Segment)
	entry := &RouterEntry{
		Name: r.Name, LinkLocal: r.LinkLocal, Carrier: r.Carrier,
		Pref: r.RouterPref, ExpireAt: now + raLifetime, Up: r.Up, IfIndex: iface,
	}
	s.Routers[r.Name] = entry
	return PendingTimer{At: entry.ExpireAt, Kind: TimerRouterExpire,
		Host: s.Host.Name, Router: r.Name}
}

// RouterDown marks a router unusable (link event) without deleting it.
func (s *State) RouterDown(name string) {
	if e, ok := s.Routers[name]; ok {
		e.Up = false
	}
}

// RouterUp re-enables a router.
func (s *State) RouterUp(name string) {
	if e, ok := s.Routers[name]; ok {
		e.Up = true
	}
}

// ExpireRouter drops a default router whose RA lifetime elapsed.
func (s *State) ExpireRouter(name string) {
	delete(s.Routers, name)
}

// RotateTemp deprecates current temporary addresses and mints one new
// temporary address per (interface, autonomous prefix). The epoch is derived
// purely from the simulation clock, so the result is deterministic across
// runs regardless of timer delivery order.
func (s *State) RotateTemp(now int64, prefixes map[netip.Prefix]topo.RASpec,
	tempPref, tempValid int64) []PendingTimer {
	if s.PrivacyMode != "prefer-temp" {
		return nil
	}
	var out []PendingTimer
	// Every currently preferred temporary address becomes deprecated.
	for _, a := range s.Addrs {
		if a.Kind == topo.KindTemp && a.Valid(now) && a.Preferred(now) {
			a.PreferredUntil = now
		}
	}
	// One fresh temporary address per distinct (interface, prefix) pair.
	type pair struct {
		ifx int
		p   netip.Prefix
	}
	seen := map[pair]bool{}
	existing := map[netip.Addr]bool{}
	for _, a := range s.Addrs {
		existing[a.Addr] = true
	}
	for _, a := range s.Addrs {
		if a.Kind != topo.KindTemp || !a.Valid(now) {
			continue
		}
		key := pair{a.IfIndex, a.Prefix}
		if seen[key] {
			continue
		}
		seen[key] = true
		pi, ok := prefixes[a.Prefix]
		if !ok || !pi.Autonomous || pi.ValidLifetime == 0 {
			continue
		}
		epoch := now / tempPref
		addr := ipv6x.TempAddr(a.Prefix, s.Host.Name+"#if"+itoa(a.IfIndex), epoch)
		if existing[addr] {
			continue // same epoch already minted (idempotent re-entry)
		}
		existing[addr] = true
		st := &AddrState{
			Addr: addr, Prefix: a.Prefix, IfIndex: a.IfIndex,
			Kind: topo.KindTemp, TempEpoch: epoch,
			PreferredUntil: now + tempPref,
			ValidUntil:     now + min64(pi.ValidLifetime, tempValid),
		}
		s.Addrs = append(s.Addrs, st)
		out = append(out,
			PendingTimer{At: st.ValidUntil, Kind: TimerAddrValid,
				Host: s.Host.Name, Addr: st.Addr, IfIndex: st.IfIndex, Prefix: a.Prefix},
		)
	}
	return out
}

// ExpireAddr removes an address whose valid lifetime elapsed; deprecation
// is a derived state so preferred-expiry needs no mutation.
func (s *State) ExpireAddr(addr netip.Addr) bool {
	for i, a := range s.Addrs {
		if a.Addr == addr {
			s.Addrs = append(s.Addrs[:i], s.Addrs[i+1:]...)
			return true
		}
	}
	return false
}

// DeprecatePrefix forces every address under p into the deprecated state by
// moving its preferred deadline to now.
func (s *State) DeprecatePrefix(now int64, p netip.Prefix) {
	for _, a := range s.Addrs {
		if p.Contains(a.Addr) && a.Preferred(now) {
			a.PreferredUntil = now
		}
	}
}

func (s *State) removePrefix(p netip.Prefix) {
	var kept []*AddrState
	for _, a := range s.Addrs {
		if !(p.Contains(a.Addr) && p.Bits() <= a.Prefix.Bits()) {
			kept = append(kept, a)
		}
	}
	s.Addrs = kept
}

func (s *State) ensureSLAAC(now int64, pi topo.RASpec, iface int, r *topo.Router) {
	addr := ipv6x.SlaacAddr(pi.Prefix, s.Host.Name+"#if"+itoa(iface))
	for _, a := range s.Addrs {
		if a.Addr == addr {
			return
		}
	}
	st := &AddrState{
		Addr: addr, Prefix: pi.Prefix, IfIndex: iface, Kind: topo.KindSLAAC,
		PreferredUntil: now + pi.PreferredLifetime,
		ValidUntil:     now + pi.ValidLifetime,
	}
	s.Addrs = append(s.Addrs, st)
}

func (s *State) ensureTemp(now int64, pi topo.RASpec, iface int, r *topo.Router,
	tempPref, tempValid int64) {
	if s.PrivacyMode != "prefer-temp" {
		return
	}
	epoch := now / tempPref
	addr := ipv6x.TempAddr(pi.Prefix, s.Host.Name+"#if"+itoa(iface), epoch)
	for _, a := range s.Addrs {
		if a.Addr == addr {
			return
		}
	}
	st := &AddrState{
		Addr: addr, Prefix: pi.Prefix, IfIndex: iface, Kind: topo.KindTemp,
		TempEpoch:      epoch,
		PreferredUntil: now + tempPref,
		ValidUntil:     now + min64(pi.ValidLifetime, tempValid),
	}
	s.Addrs = append(s.Addrs, st)
}

func (s *State) ifaceForSegment(seg string) int {
	for _, f := range s.Host.Ifaces {
		if f.Segment == seg {
			return f.Index
		}
	}
	return -1
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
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
