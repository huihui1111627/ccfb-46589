package selection

import "srcsel/internal/topo"

// Profile captures the documented source-selection quirks of an OS family.
type Profile struct {
	Name         string
	Rule7Default Rule7Mode
	Rule3Strict  bool
	IfOutWeight  IfOutWeight
	// Rule7WhenTempDisabled: what rule 7 does when RFC 4941 privacy is off.
	Rule7WhenTempDisabled Rule7Mode
}

// Profiles returns the behaviour models used in the simulation.
//
// Sources:
//   - Linux: net/ipv6/addrconf.c (use_tempaddr), RFC 5014 addrlabel;
//     rule 5/6 strictness on the outgoing interface.
//   - Windows: RFC 3484-era implementation; temp addresses held deprecated,
//     rule 3 then picks the public address; label table not user-tunable
//     before netsh/6to4 quirks.
//   - macOS: older stacks skipped rule 7 and preferred stable addresses;
//     deprecated addresses could win because of relaxed rule 3.
func Profiles() map[string]Profile {
	return map[string]Profile{
		topo.OSLinux: {
			Name:                  "linux",
			Rule7Default:          Rule7RFC,
			Rule3Strict:           true,
			IfOutWeight:           IfOutStrong,
			Rule7WhenTempDisabled: Rule7Skip,
		},
		topo.OSWindows: {
			Name:                  "windows",
			Rule7Default:          Rule7RFC,
			Rule3Strict:           true,
			IfOutWeight:           IfOutStandard,
			Rule7WhenTempDisabled: Rule7Skip,
		},
		topo.OSMacOS: {
			Name:                  "macos",
			Rule7Default:          Rule7PreferPublic,
			Rule3Strict:           false,
			IfOutWeight:           IfOutStandard,
			Rule7WhenTempDisabled: Rule7PreferPublic,
		},
	}
}

// ProfileFor resolves a profile by OS name.
func ProfileFor(os string) Profile {
	if p, ok := Profiles()[os]; ok {
		return p
	}
	return Profiles()[topo.OSLinux]
}

// ResolveRule7 picks the effective rule-7 mode given the OS profile and the
// host's privacy configuration.
func (p Profile) ResolveRule7(tempInUse bool) Rule7Mode {
	if !tempInUse {
		return p.Rule7WhenTempDisabled
	}
	return p.Rule7Default
}
