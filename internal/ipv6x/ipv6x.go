// Package ipv6x contains IPv6 addressing helpers used by the simulation:
// RFC 6724 scope classification, longest-common-prefix math and deterministic
// SLAAC / privacy address generation.
package ipv6x

import (
	"hash/fnv"
	"net/netip"
)

// IPv6 multicast/unicast scope values as used by RFC 4007 / RFC 6724.
const (
	ScopeReserved = 0
	ScopeNode     = 2
	ScopeLink     = 2
	ScopeSite     = 5
	ScopeOrg      = 8
	ScopeGlobal   = 14
)

// ScopeOf implements the scope() helper from RFC 6724 section 3.1.
func ScopeOf(a netip.Addr) int {
	if a.IsLoopback() {
		return ScopeNode
	}
	if a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
		return ScopeLink
	}
	if a.IsMulticast() {
		// Scope is the low 4 bits of the second address byte.
		b := a.As16()[1]
		return int(b & 0x0f)
	}
	// Deprecated site-local fec0::/10 keeps site scope per RFC 6724.
	if pSiteLocal.Contains(a) {
		return ScopeSite
	}
	// ULA fc00::/7: Linux/Windows assign global scope in practice; keep it
	// global here so rule 2 only diverges for link-local/node destinations.
	return ScopeGlobal
}

var (
	pLinkLocal = netip.MustParsePrefix("fe80::/10")
	pSiteLocal = netip.MustParsePrefix("fec0::/10")
	pULA       = netip.MustParsePrefix("fc00::/7")
	pV4Mapped  = netip.MustParsePrefix("::ffff:0:0/96")
)

func IsULA(a netip.Addr) bool      { return pULA.Contains(a) }
func IsV4Mapped(a netip.Addr) bool { return pV4Mapped.Contains(a) }

// CommonPrefixLen returns the number of matching leading bits of two addresses.
// This is the metric used by RFC 6724 rule 8.
func CommonPrefixLen(a, b netip.Addr) int {
	x, y := a.As16(), b.As16()
	n := 0
	for i := 0; i < 16; i++ {
		d := x[i] ^ y[i]
		if d == 0 {
			n += 8
			continue
		}
		for bit := 7; bit >= 0; bit-- {
			if d&(1<<bit) != 0 {
				return n
			}
			n++
		}
	}
	return n
}

// hashSeed derives a stable 64-bit value from an arbitrary string.
func hashSeed(s string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(s))
	return h.Sum64()
}

// SlaacAddr deterministically builds an SLAAC address inside prefix (must be
// /64) for the given stable host identifier. The u-bit is set, mimicking an
// EUI-64-style modified interface identifier.
func SlaacAddr(prefix netip.Prefix, hostID string) netip.Addr {
	base := prefix.Masked().Addr().As16()
	seed := hashSeed("slaac:" + hostID + ":" + prefix.String())
	for i := 8; i < 16; i++ {
		base[i] = byte(seed >> (uint(i-8) * 8))
	}
	base[8] |= 0x02 // modified EUI-64 universal/local bit
	return netip.AddrFrom16(base)
}

// TempAddr deterministically builds an RFC 4941-style temporary address.
// epoch changes on every privacy rotation so the IID changes with it.
func TempAddr(prefix netip.Prefix, hostID string, epoch int64) netip.Addr {
	base := prefix.Masked().Addr().As16()
	seed := hashSeed("temp:" + hostID + ":" + prefix.String() + ":" +
		uintToStr(uint64(epoch)))
	for i := 8; i < 16; i++ {
		base[i] = byte(seed >> (uint(i-8) * 8))
	}
	base[8] &^= 0x02 // random IID: u-bit cleared
	base[8] |= 0x01  // group/individual bit stays 0-ish; mark as locally administered
	base[8] &^= 0x01
	return netip.AddrFrom16(base)
}

func uintToStr(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
