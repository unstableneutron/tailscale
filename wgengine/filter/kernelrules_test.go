// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package filter

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"go4.org/netipx"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
)

func kernelTestPrefixes(ss ...string) (ret []netip.Prefix) {
	for _, s := range ss {
		ret = append(ret, netip.MustParsePrefix(s))
	}
	return ret
}

func kernelTestFilter(t *testing.T, localNets []netip.Prefix, rules ...tailcfg.FilterRule) *Filter {
	t.Helper()
	mm, err := MatchesFromFilterRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	var b netipx.IPSetBuilder
	for _, p := range localNets {
		b.AddPrefix(p)
	}
	local, err := b.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	return New(mm, nil, local, nil, nil, t.Logf)
}

func kernelTestDsts(first, last uint16, ips ...string) (ret []tailcfg.NetPortRange) {
	for _, ip := range ips {
		ret = append(ret, tailcfg.NetPortRange{IP: ip, Ports: tailcfg.PortRange{First: first, Last: last}})
	}
	return ret
}

func TestKernelRules(t *testing.T) {
	const (
		self4, self6 = "100.64.0.1", "fd7a:115c:a1e0::1"
		peer4, peer6 = "100.64.0.2", "fd7a:115c:a1e0::2"
	)
	self := kernelTestPrefixes(self4+"/32", self6+"/128", "192.168.8.0/24")
	everything := kernelTestPrefixes("0.0.0.0/0", "::/0")
	src4, src6 := kernelTestPrefixes(peer4+"/32"), kernelTestPrefixes(peer6+"/128")
	dst4, dst6 := kernelTestPrefixes(self4+"/32"), kernelTestPrefixes(self6+"/128")
	srcs := []string{peer4, peer6}
	protos := func(ps ...ipproto.Proto) (ret []int) {
		for _, p := range ps {
			ret = append(ret, int(p))
		}
		return ret
	}

	tests := []struct {
		name   string
		local  []netip.Prefix
		rules  []tailcfg.FilterRule
		want   []KernelRule
		wantOK bool
	}{
		{
			name:   "no-rules",
			local:  self,
			wantOK: true,
		},
		{
			name:  "default-protos-merge-ports",
			local: self,
			rules: []tailcfg.FilterRule{{
				SrcIPs:   srcs,
				DstPorts: slices.Concat(kernelTestDsts(22, 22, self4, self6), kernelTestDsts(8000, 8999, self4, self6)),
			}},
			want: []KernelRule{
				{Srcs: src4, Dsts: dst4, Ports: []PortRange{{First: 22, Last: 22}, {First: 8000, Last: 8999}}},
				{Srcs: src6, Dsts: dst6, Ports: []PortRange{{First: 22, Last: 22}, {First: 8000, Last: 8999}}},
			},
			wantOK: true,
		},
		{
			name:  "one-proto-implies-icmp",
			local: self,
			rules: []tailcfg.FilterRule{{
				SrcIPs:   srcs,
				DstPorts: kernelTestDsts(443, 443, self4, self6),
				IPProto:  protos(ipproto.TCP),
			}},
			want: []KernelRule{
				{Srcs: src4, Dsts: dst4, Proto: ipproto.ICMPv4},
				{Srcs: src4, Dsts: dst4, Proto: ipproto.TCP, Ports: []PortRange{{First: 443, Last: 443}}},
				{Srcs: src6, Dsts: dst6, Proto: ipproto.ICMPv6},
				{Srcs: src6, Dsts: dst6, Proto: ipproto.TCP, Ports: []PortRange{{First: 443, Last: 443}}},
			},
			wantOK: true,
		},
		{
			name:  "gre-only-with-all-ports",
			local: self,
			rules: []tailcfg.FilterRule{{
				SrcIPs:   []string{peer4},
				DstPorts: slices.Concat(kernelTestDsts(0, 65535, self4), kernelTestDsts(5, 5, "192.168.8.0/24")),
				IPProto:  protos(ipproto.GRE),
			}},
			want: []KernelRule{
				{Srcs: src4, Dsts: kernelTestPrefixes("100.64.0.1/32", "192.168.8.0/24"), Proto: ipproto.ICMPv4},
				{Srcs: src4, Dsts: dst4, Proto: ipproto.GRE},
			},
			wantOK: true,
		},
		{
			name:   "exit-node",
			local:  everything,
			rules:  []tailcfg.FilterRule{{SrcIPs: srcs, DstPorts: kernelTestDsts(0, 65535, "*")}},
			want:   []KernelRule{{Srcs: src4, Dsts: everything[:1]}, {Srcs: src6, Dsts: everything[1:]}},
			wantOK: true,
		},
		{
			name:  "wildcard-limited-to-local-nets",
			local: self,
			rules: []tailcfg.FilterRule{{SrcIPs: srcs, DstPorts: kernelTestDsts(0, 65535, "*")}},
			want: []KernelRule{
				{Srcs: src4, Dsts: kernelTestPrefixes("100.64.0.1/32", "192.168.8.0/24")},
				{Srcs: src6, Dsts: dst6},
			},
			wantOK: true,
		},
		{
			name:   "not-local",
			local:  self,
			rules:  []tailcfg.FilterRule{{SrcIPs: srcs, DstPorts: kernelTestDsts(0, 65535, "10.0.0.0/8")}},
			wantOK: true,
		},
		{
			name:  "capability-grant-ignored",
			local: self,
			rules: []tailcfg.FilterRule{
				{SrcIPs: srcs, CapGrant: []tailcfg.CapGrant{{Dsts: dst4, CapMap: tailcfg.PeerCapMap{"example.com/cap/x": nil}}}},
				{SrcIPs: []string{peer4}, DstPorts: kernelTestDsts(0, 65535, self4)},
			},
			want:   []KernelRule{{Srcs: src4, Dsts: dst4}},
			wantOK: true,
		},
		{
			name:  "source-capability",
			local: self,
			rules: []tailcfg.FilterRule{
				{SrcIPs: []string{peer4}, DstPorts: kernelTestDsts(0, 65535, self4)},
				{SrcIPs: []string{"cap:example.com/cap/x"}, DstPorts: kernelTestDsts(0, 65535, self4)},
			},
			wantOK: false,
		},
		{
			name:   "unsupported-proto",
			local:  self,
			rules:  []tailcfg.FilterRule{{SrcIPs: srcs, DstPorts: kernelTestDsts(0, 65535, self4), IPProto: []int{6, 50}}},
			wantOK: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := kernelTestFilter(t, tt.local, tt.rules...).KernelRules()
			if ok != tt.wantOK {
				t.Fatalf("ok = %v; want %v", ok, tt.wantOK)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestKernelRulesNilAndShieldsUp(t *testing.T) {
	if _, ok := (*Filter)(nil).KernelRules(); ok {
		t.Error("nil filter: ok = true; want false")
	}
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("100.64.0.1/32"))
	local, err := b.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	rules, ok := NewShieldsUpFilter(local, nil, nil, t.Logf).KernelRules()
	if len(rules) != 0 || !ok {
		t.Errorf("shields up: got %v, %v; want no rules, true", rules, ok)
	}
}

// TestKernelRulesMatchRunIn checks that KernelRules allows what RunIn does, on
// an exit node with a peer that may reach everything, one only the internet,
// one only a single port, and one nothing.
func TestKernelRulesMatchRunIn(t *testing.T) {
	const self4, self6 = "100.64.0.1", "fd7a:115c:a1e0::1"
	srcs := []string{
		"100.64.0.2", "fd7a:115c:a1e0::2",
		"100.64.0.3", "fd7a:115c:a1e0::3",
		"100.64.0.4", "fd7a:115c:a1e0::4",
		"100.64.0.5", "fd7a:115c:a1e0::5",
	}
	f := kernelTestFilter(t, kernelTestPrefixes("0.0.0.0/1", self4+"/32", self6+"/128", "2000::/3"),
		tailcfg.FilterRule{SrcIPs: srcs[0:2], DstPorts: kernelTestDsts(0, 65535, "*")},
		tailcfg.FilterRule{SrcIPs: srcs[2:4], DstPorts: kernelTestDsts(0, 65535, "0.0.0.0/5", "192.0.0.0/9", "2000::/3")},
		tailcfg.FilterRule{SrcIPs: srcs[4:6], DstPorts: kernelTestDsts(443, 443, self4, self6), IPProto: []int{int(ipproto.TCP)}},
	)
	rules, ok := f.KernelRules()
	if !ok {
		t.Fatal("ok = false")
	}
	contains := func(ps []netip.Prefix, ip netip.Addr) bool {
		return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(ip) })
	}
	allows := func(src, dst netip.Addr, port uint16, proto ipproto.Proto) bool {
		return slices.ContainsFunc(rules, func(r KernelRule) bool {
			return (r.Proto == proto || r.Proto == 0) && contains(r.Srcs, src) && contains(r.Dsts, dst) &&
				(len(r.Ports) == 0 || slices.ContainsFunc(r.Ports, func(pr PortRange) bool { return pr.Contains(port) }))
		})
	}
	for _, s := range srcs {
		src := netip.MustParseAddr(s)
		for _, d := range []string{self4, self6, "1.1.1.1", "192.0.2.1", "2606:4700::1111", "fd7a:115c:a1e0::9"} {
			dst := netip.MustParseAddr(d)
			if src.Is4() != dst.Is4() {
				continue
			}
			for _, port := range []uint16{22, 443} {
				for _, proto := range []ipproto.Proto{ipproto.TCP, ipproto.UDP, ipproto.SCTP} {
					want := f.Check(src, dst, port, proto) == Accept
					if got := allows(src, dst, port, proto) && proto != ipproto.SCTP; got != want {
						t.Errorf("%v -> %v port %d proto %v: got %v, want %v", src, dst, port, proto, got, want)
					}
				}
			}
		}
	}
}
