// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package filter

import (
	"net/netip"
	"slices"

	"go4.org/netipx"
	"tailscale.com/types/ipproto"
	"tailscale.com/wgengine/filter/filtertype"
)

// KernelRule is one inbound allow rule, in a form that a kernel packet filter
// can enforce: it accepts new flows from any of Srcs to any of Dsts.
type KernelRule struct {
	Srcs []netip.Prefix
	Dsts []netip.Prefix

	// Proto is the IP protocol, or 0 for any of ICMP, ICMPv6, TCP and UDP.
	Proto ipproto.Proto

	// Ports are the destination ports, or empty for all. They only
	// constrain protocols that have ports, so not the ICMP of Proto 0.
	Ports []PortRange
}

// KernelRules returns the new flows that RunIn accepts, for enforcement by the
// OS kernel along with connection tracking, which must accept replies. No rules
// means to accept no new flows, as with shields up.
//
// As in RunIn, destinations are limited to the filter's local nets, and a rule
// for any port of an IP allows ICMP to it. IngressAllowHooks and
// LinkLocalAllowHooks only accept more packets, so they're ignored, as are
// capability grants, which aren't about packets.
//
// ok is false if a kernel can't enforce the filter: if f is nil, or if a match
// names its sources by node capability or has an unsupported protocol.
func (f *Filter) KernelRules() (rules []KernelRule, ok bool) {
	if f == nil {
		return nil, false
	}
	if f.shieldsUp {
		return nil, true
	}
	for _, m := range slices.Concat(f.matches4, f.matches6) {
		if len(m.SrcCaps) > 0 {
			return nil, false
		}
		var hasTCP, hasUDP bool
		var others []ipproto.Proto // but for ICMP
		for _, p := range m.IPProto.All() {
			switch p {
			case ipproto.TCP:
				hasTCP = true
			case ipproto.UDP:
				hasUDP = true
			case ipproto.SCTP, ipproto.GRE:
				others = append(others, p)
			case ipproto.Unknown, ipproto.ICMPv4, ipproto.ICMPv6:
				// RunIn drops unknown protocols, and accepts
				// ICMP whatever the match's protocols.
			default:
				return nil, false
			}
		}

		add := func(proto ipproto.Proto, dsts []netip.Prefix, ports []PortRange) {
			if len(dsts) > 0 {
				rules = append(rules, KernelRule{Srcs: m.Srcs, Dsts: dsts, Proto: proto, Ports: ports})
			}
		}
		switch {
		case hasTCP && hasUDP:
			others = append(others, ipproto.Unknown) // includes ICMP
		case hasTCP:
			others = append(others, ipproto.TCP)
		case hasUDP:
			others = append(others, ipproto.UDP)
		}
		if !hasTCP || !hasUDP {
			icmp := ipproto.ICMPv4
			if m.Dsts[0].Net.Addr().Is6() {
				icmp = ipproto.ICMPv6
			}
			add(icmp, f.localDsts(m.Dsts, nil), nil)
		}
		groups := f.dstsByPorts(m.Dsts)
		for _, p := range others {
			if p == ipproto.GRE {
				// See matchProtoAndIPsOnlyIfAllPorts.
				add(p, f.localDsts(m.Dsts, &filtertype.AllPorts), nil)
				continue
			}
			for _, g := range groups {
				add(p, g.dsts, g.ports)
			}
		}
	}
	return rules, true
}

// portGroup is destinations that all have the same allowed ports.
type portGroup struct {
	dsts  []netip.Prefix
	ports []PortRange // or empty for all
}

// dstsByPorts groups the local parts of dsts by their ports.
func (f *Filter) dstsByPorts(dsts []NetPortRange) (groups []portGroup) {
	seen := map[PortRange]bool{}
	for _, d := range dsts {
		if seen[d.Ports] {
			continue
		}
		seen[d.Ports] = true
		g := portGroup{dsts: f.localDsts(dsts, &d.Ports)}
		if d.Ports != filtertype.AllPorts {
			g.ports = []PortRange{d.Ports}
			// Extend the group with the same destinations, if any.
			if i := slices.IndexFunc(groups, func(o portGroup) bool {
				return len(o.ports) > 0 && slices.Equal(o.dsts, g.dsts)
			}); i >= 0 {
				groups[i].ports = append(groups[i].ports, d.Ports)
				continue
			}
		}
		groups = append(groups, g)
	}
	return groups
}

// localDsts returns the parts of dsts within the filter's local nets, sorted
// and without overlaps. If ports is non-nil, it only considers those dsts with
// exactly those ports.
func (f *Filter) localDsts(dsts []NetPortRange, ports *PortRange) []netip.Prefix {
	if f.localNets == nil {
		return nil
	}
	var b netipx.IPSetBuilder
	for _, d := range dsts {
		if ports == nil || d.Ports == *ports {
			b.AddPrefix(d.Net)
		}
	}
	b.Intersect(f.localNets)
	s, _ := b.IPSet() // only invalid prefixes are errors, and they match nothing
	return s.Prefixes()
}
