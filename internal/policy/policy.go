// Package policy implements the RFC 6724 address-selection policy table and
// longest-prefix lookup against it.
package policy

import (
	"net/netip"
	"sort"
)

// Entry is one row of an RFC 6724 policy table (precedence + label).
type Entry struct {
	Prefix     netip.Prefix `json:"prefix"`
	Precedence int          `json:"precedence"`
	Label      int          `json:"label"`
}

// DefaultTable returns the policy table defined in RFC 6724 section 2.1.
func DefaultTable() []Entry {
	return []Entry{
		{netip.MustParsePrefix("::1/128"), 50, 0},
		{netip.MustParsePrefix("::/0"), 40, 1},
		{netip.MustParsePrefix("::ffff:0:0/96"), 10, 4},
		{netip.MustParsePrefix("2002::/16"), 30, 2},
		{netip.MustParsePrefix("2001::/32"), 5, 5},
		{netip.MustParsePrefix("fc00::/7"), 3, 13},
		{netip.MustParsePrefix("::/96"), 1, 3},
		{netip.MustParsePrefix("fec0::/10"), 1, 11},
		{netip.MustParsePrefix("3ffe::/16"), 1, 12},
	}
}

// Lookup returns the longest-prefix-match table entry for a.
// RFC 6724 guarantees a ::/0 fallback so ok is always true for a full table.
func Lookup(table []Entry, a netip.Addr) (Entry, bool) {
	best := -1
	for i, e := range table {
		if e.Prefix.Contains(a) && (best == -1 || e.Prefix.Bits() > table[best].Prefix.Bits()) {
			best = i
		}
	}
	if best < 0 {
		return Entry{}, false
	}
	return table[best], true
}

// Clone returns a copy with longer (more specific) prefixes first, which is
// the conventional display order and keeps lookups stable.
func Clone(table []Entry) []Entry {
	out := make([]Entry, len(table))
	copy(out, table)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Prefix.Bits() > out[j].Prefix.Bits()
	})
	return out
}
