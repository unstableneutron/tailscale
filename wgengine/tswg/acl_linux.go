// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tswg

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
	"tailscale.com/types/ipproto"
	"tailscale.com/wgengine/filter"
)

// aclTableName is the nftables table (family inet) that enforces the tailnet
// policy on packets from a tswg device. It's separate from the tables of
// linuxfw's NetfilterRunner and of the OS's own firewall, which reload theirs
// on their own schedule. A drop in any table is final, so nothing they accept
// can override it.
const aclTableName = "ts-acl"

// aclPriority puts the ACL before the usual filter chains (priority 0), so
// that they neither count nor mark packets it drops.
var aclPriority = nftables.ChainPriorityRef(*nftables.ChainPriorityFilter - 10)

const (
	// aclMaxSetRanges bounds the size of each set, whose elements must fit
	// in one netlink attribute (64 KB). Larger ones become several rules.
	aclMaxSetRanges = 800

	// aclSocketBuffer is the limit for the socket's buffers. The kernel
	// gets a whole ACL as one message, and acknowledges each of its parts.
	aclSocketBuffer = 8 << 20
)

// SyncACL atomically replaces the ACL for packets from the tswg device named
// ifname. If it fails, any previous ACL stays in place.
//
// The ACL drops everything but replies, TSMP, and new flows that rules allow.
// Of the packets to this host itself, whatever address they're to, rules only
// allow those to local4 and local6, which must be this node's Tailscale
// addresses: a rule for the internet, for exit node use, must not open this
// host's own public or LAN addresses.
func SyncACL(ifname string, local4, local6 []netip.Prefix, rules []filter.KernelRule) error {
	conn, err := nftables.New(nftables.WithSockOptions(func(c *netlink.Conn) error {
		return errors.Join(c.SetWriteBuffer(aclSocketBuffer), c.SetReadBuffer(aclSocketBuffer))
	}))
	if err != nil {
		return fmt.Errorf("tswg: ACL: %w", err)
	}
	b := aclBuilder{conn: conn, table: conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: aclTableName})}
	conn.FlushTable(b.table) // also frees the old rules' anonymous sets

	input := b.addChain("input", nftables.ChainHookInput, ifname)
	forward := b.addChain("forward", nftables.ChainHookForward, ifname)
	locals := slices.Concat(local4, local6)
	for _, r := range rules {
		b.addAllow(input, r, intersectPrefixes(r.Dsts, locals))
		b.addAllow(forward, r, r.Dsts)
	}
	for _, c := range []*nftables.Chain{input, forward} {
		b.addRule(c, []expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop}})
	}
	if b.err != nil {
		return fmt.Errorf("tswg: ACL: %w", b.err)
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("tswg: installing ACL: %w", err)
	}
	return nil
}

// RemoveACL removes the ACL, if any. Its device must be gone first, else that
// would be left open.
func RemoveACL() error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("tswg: removing ACL: %w", err)
	}
	conn.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: aclTableName})
	if err := conn.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("tswg: removing ACL: %w", err)
	}
	return nil
}

// intersectPrefixes returns the addresses that are in both a and b.
func intersectPrefixes(a, b []netip.Prefix) (ret []netip.Prefix) {
	for _, x := range a {
		for _, y := range b {
			if !x.Overlaps(y) {
				continue
			}
			// One contains the other.
			if x.Bits() >= y.Bits() {
				ret = append(ret, x)
			} else {
				ret = append(ret, y)
			}
		}
	}
	return ret
}

// aclFamily is what differs between IPv4 and IPv6 rules.
type aclFamily struct {
	nfproto        byte
	bits           int // of an address
	srcOff, dstOff uint32
	setType        nftables.SetDatatype
	icmp           ipproto.Proto
}

var aclFamilies = []aclFamily{
	{unix.NFPROTO_IPV4, 32, 12, 16, nftables.TypeIPAddr, ipproto.ICMPv4},
	{unix.NFPROTO_IPV6, 128, 8, 24, nftables.TypeIP6Addr, ipproto.ICMPv6},
}

// ranges returns the addresses of ps that are of family fam, as sorted ranges
// that neither overlap nor touch, as an nftables set needs.
func (fam aclFamily) ranges(ps []netip.Prefix) ([]netipx.IPRange, error) {
	var sb netipx.IPSetBuilder
	for _, p := range ps {
		if p.Addr().BitLen() == fam.bits {
			sb.AddPrefix(p)
		}
	}
	s, err := sb.IPSet()
	if err != nil {
		return nil, err
	}
	return s.Ranges(), nil
}

// aclBuilder adds the parts of the ACL to a transaction.
type aclBuilder struct {
	conn  *nftables.Conn
	table *nftables.Table
	err   error // first error
}

func (b *aclBuilder) setErr(err error) {
	if b.err == nil {
		b.err = err
	}
}

func (b *aclBuilder) addRule(c *nftables.Chain, exprs ...[]expr.Any) {
	b.conn.AddRule(&nftables.Rule{Table: b.table, Chain: c, Exprs: slices.Concat(exprs...)})
}

// addChain adds a base chain that ignores packets that aren't from ifname, and
// accepts replies and TSMP.
func (b *aclBuilder) addChain(name string, hook *nftables.ChainHook, ifname string) *nftables.Chain {
	policy := nftables.ChainPolicyAccept
	c := b.conn.AddChain(&nftables.Chain{
		Name:     name,
		Table:    b.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  hook,
		Priority: aclPriority,
		Policy:   &policy,
	})
	// Zero-padded, to not match longer names such as the service TUN's.
	ifnameData := make([]byte, unix.IFNAMSIZ)
	copy(ifnameData, ifname)
	b.addRule(c, []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifnameData},
	}, aclAccept)
	zero := make([]byte, 4)
	b.addRule(c, []expr.Any{
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4,
			Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
			Xor:            zero,
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: zero},
	}, aclAccept)
	b.addRule(c, matchProto(ipproto.TSMP), aclAccept)
	return c
}

var aclAccept = []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}}

// addAllow adds rules to c that accept what r does, but to dsts.
func (b *aclBuilder) addAllow(c *nftables.Chain, r filter.KernelRule, dsts []netip.Prefix) {
	for _, fam := range aclFamilies {
		srcRanges, err := fam.ranges(r.Srcs)
		if err != nil {
			b.setErr(err)
			return
		}
		dstRanges, err := fam.ranges(dsts)
		if err != nil {
			b.setErr(err)
			return
		}
		protos := []ipproto.Proto{r.Proto}
		switch r.Proto {
		case ipproto.Unknown:
			protos = []ipproto.Proto{fam.icmp, ipproto.TCP, ipproto.UDP}
		case ipproto.ICMPv4, ipproto.ICMPv6:
			if r.Proto != fam.icmp {
				continue
			}
		}
		// These loop zero times if there are no sources or destinations.
		for srcs := range slices.Chunk(srcRanges, aclMaxSetRanges) {
			for dsts := range slices.Chunk(dstRanges, aclMaxSetRanges) {
				for _, proto := range protos {
					// Each rule needs its own sets, as they're anonymous.
					b.addRule(c,
						[]expr.Any{
							&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
							&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{fam.nfproto}},
						},
						b.matchAddr(fam, fam.srcOff, srcs),
						b.matchAddr(fam, fam.dstOff, dsts),
						matchProto(proto),
						b.matchPorts(proto, r.Ports),
						aclAccept)
				}
			}
		}
	}
}

func matchProto(p ipproto.Proto) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(p)}},
	}
}

// matchAddr matches packets whose address at offset off of the IP header is in
// ranges. If those are all addresses, it's no expressions.
func (b *aclBuilder) matchAddr(fam aclFamily, off uint32, ranges []netipx.IPRange) []expr.Any {
	if p, ok := ranges[0].Prefix(); ok && p.Bits() == 0 {
		return nil
	}
	elems := make([]nftables.SetElement, 0, 2*len(ranges))
	for _, r := range ranges {
		elems = append(elems, nftables.SetElement{Key: r.From().AsSlice()})
		if end := r.To().Next(); end.IsValid() { // else it's open-ended
			elems = append(elems, nftables.SetElement{Key: end.AsSlice(), IntervalEnd: true})
		}
	}
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: uint32(fam.bits / 8)},
		b.lookup(fam.setType, elems),
	}
}

// matchPorts matches packets of protocol proto to any of ports. If proto has no
// ports or ports is empty, it's no expressions.
func (b *aclBuilder) matchPorts(proto ipproto.Proto, ports []filter.PortRange) []expr.Any {
	hasPorts := proto == ipproto.TCP || proto == ipproto.UDP || proto == ipproto.SCTP
	if !hasPorts || len(ports) == 0 {
		return nil
	}
	ports = slices.SortedFunc(slices.Values(ports), func(a, b filter.PortRange) int { return cmp.Compare(a.First, b.First) })
	var merged []filter.PortRange // as ranges in a set must neither overlap nor touch
	for _, p := range ports {
		if n := len(merged); n > 0 && int(p.First) <= int(merged[n-1].Last)+1 {
			merged[n-1].Last = max(merged[n-1].Last, p.Last)
		} else {
			merged = append(merged, p)
		}
	}
	var elems []nftables.SetElement
	for _, p := range merged {
		elems = append(elems, nftables.SetElement{Key: binaryutil.BigEndian.PutUint16(p.First)})
		if p.Last < 65535 { // else it's open-ended
			elems = append(elems, nftables.SetElement{Key: binaryutil.BigEndian.PutUint16(p.Last + 1), IntervalEnd: true})
		}
	}
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		b.lookup(nftables.TypeInetService, elems),
	}
}

// lookup matches if register 1 is in a new anonymous interval set of elems.
func (b *aclBuilder) lookup(typ nftables.SetDatatype, elems []nftables.SetElement) expr.Any {
	set := &nftables.Set{Table: b.table, Anonymous: true, Constant: true, Interval: true, KeyType: typ}
	if err := b.conn.AddSet(set, elems); err != nil {
		b.setErr(err)
	}
	return &expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID}
}
