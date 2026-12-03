// Package topo holds the static, user-facing configuration model of the
// simulated network: carriers, routers with RA specifications, hosts with
// their addresses and policy tables, destinations and timed events.
package topo

import (
	"net/netip"

	"srcsel/internal/policy"
)

// Operating-system identifiers for selection-behaviour profiles.
const (
	OSLinux   = "linux"
	OSWindows = "windows"
	OSMacOS   = "macos"
)

// AddrKind classifies how an address was obtained.
type AddrKind string

const (
	KindSLAAC  AddrKind = "slaac"
	KindTemp   AddrKind = "temp"
	KindStatic AddrKind = "static"
)

// Carrier models an ISP. BCP38 makes its egress router drop packets whose
// source address is not inside one of the carrier's own prefixes.
type Carrier struct {
	Name     string         `json:"name"`
	Prefixes []netip.Prefix `json:"prefixes"`
	BCP38    bool           `json:"bcp38"`
}

// OwnsPrefix reports whether p belongs to this carrier (covering-prefix match).
func (c Carrier) OwnsPrefix(p netip.Prefix) bool {
	for _, cp := range c.Prefixes {
		if cp.Contains(p.Addr()) && cp.Bits() <= p.Bits() {
			return true
		}
	}
	return false
}

// OwnsAddr reports whether a belongs to this carrier.
func (c Carrier) OwnsAddr(a netip.Addr) bool {
	for _, cp := range c.Prefixes {
		if cp.Contains(a) {
			return true
		}
	}
	return false
}

// RASpec is one prefix information option as carried in a router
// advertisement (RFC 4861 §4.6.2).
type RASpec struct {
	Prefix            netip.Prefix `json:"prefix"`
	OnLink            bool         `json:"on_link"`
	Autonomous        bool         `json:"autonomous"`
	PreferredLifetime int64        `json:"preferred_lifetime"` // seconds; 0 => deprecated immediately
	ValidLifetime     int64        `json:"valid_lifetime"`     // seconds; 0 => withdraw
}

// RFC 4191 router preference values carried in the RA header (per router,
// not per prefix).
const (
	RPrefHigh   = 3
	RPrefMedium = 0
	RPrefLow    = -1
)

// Router is an RA source and a default-router candidate on one L2 segment,
// attached to one carrier egress.
type Router struct {
	Name         string     `json:"name"`
	Segment      string     `json:"segment"`
	Carrier      string     `json:"carrier"`
	LinkLocal    netip.Addr `json:"link_local"`
	RouterPref   int        `json:"router_pref"`
	Announces    []RASpec   `json:"announces"`
	RAdvInterval int64      `json:"radv_interval"` // seconds between unsolicited RAs
	Up           bool       `json:"up"`            // initial link state
}

// Iface is a host interface attached to one L2 segment.
type Iface struct {
	Name    string `json:"name"`
	Index   int    `json:"index"`
	Segment string `json:"segment"`
}

// AddrConfig declares one configured or SLAAC-derived host address.
type AddrConfig struct {
	Kind        AddrKind     `json:"kind"`
	IfIndex     int          `json:"if_index"`
	Prefix      netip.Prefix `json:"prefix"`
	StaticAddr  netip.Addr   `json:"static_addr,omitempty"`
	TempEnabled bool         `json:"temp_enabled,omitempty"`
}

// Host is one endpoint with interfaces, address configuration and an
// optional override of the RFC 6724 policy table.
type Host struct {
	Name   string         `json:"name"`
	OS     string         `json:"os"`
	Ifaces []Iface        `json:"ifaces"`
	Addrs  []AddrConfig   `json:"addrs"`
	Policy []policy.Entry `json:"policy,omitempty"`
	// PrivacyOverride forces a particular RFC 4941 mode; empty means OS default.
	PrivacyOverride string `json:"privacy_override,omitempty"`
}

// Destination is a reachable service with an optional source-address
// whitelist (peer-side ACL/firewall).
type Destination struct {
	Name              string         `json:"name"`
	Addr              netip.Addr     `json:"addr"`
	Class             string         `json:"class"`
	WhitelistPrefixes []netip.Prefix `json:"whitelist_prefixes"`
}

// EventType enumerates the topology changes the engine can replay.
type EventType string

const (
	EvLinkDown       EventType = "link_down"
	EvLinkUp         EventType = "link_up"
	EvPrefixWithdraw EventType = "prefix_withdraw"
	EvPrefixAdd      EventType = "prefix_add"
	EvLifetimeChange EventType = "lifetime_change"
)

// Event is one timed change. Prefix is zero for router-level link events.
type Event struct {
	T       int64        `json:"t"`
	Type    EventType    `json:"type"`
	Router  string       `json:"router"`
	Prefix  netip.Prefix `json:"prefix,omitempty"`
	NewSpec *RASpec      `json:"new_spec,omitempty"`
}

// Topology is the complete simulation input.
type Topology struct {
	Name          string        `json:"name"`
	Carriers      []Carrier     `json:"carriers"`
	Routers       []Router      `json:"routers"`
	Hosts         []Host        `json:"hosts"`
	Destinations  []Destination `json:"destinations"`
	Events        []Event       `json:"events"`
	TempPreferred int64         `json:"temp_preferred_lifetime"` // default temp addr preferred lifetime, s
	TempValid     int64         `json:"temp_valid_lifetime"`
	SimDuration   int64         `json:"sim_duration"` // seconds
}

// CarrierByName is a convenience lookup.
func (t *Topology) CarrierByName(name string) *Carrier {
	for i := range t.Carriers {
		if t.Carriers[i].Name == name {
			return &t.Carriers[i]
		}
	}
	return nil
}

// RouterByName is a convenience lookup.
func (t *Topology) RouterByName(name string) *Router {
	for i := range t.Routers {
		if t.Routers[i].Name == name {
			return &t.Routers[i]
		}
	}
	return nil
}

// HostByName is a convenience lookup.
func (t *Topology) HostByName(name string) *Host {
	for i := range t.Hosts {
		if t.Hosts[i].Name == name {
			return &t.Hosts[i]
		}
	}
	return nil
}

// IfaceOnSegment reports whether the host has an interface on the L2 segment.
func (h *Host) IfaceOnSegment(seg string) bool {
	for _, f := range h.Ifaces {
		if f.Segment == seg {
			return true
		}
	}
	return false
}

// IfIndexOnSegment returns the interface index on seg, or -1.
func (h *Host) IfIndexOnSegment(seg string) int {
	for _, f := range h.Ifaces {
		if f.Segment == seg {
			return f.Index
		}
	}
	return -1
}
