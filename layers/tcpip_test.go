// Copyright 2014, Google, Inc. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"sync"
	"testing"

	"github.com/gopacket/gopacket"
)

const (
	ipv4UDPChecksum                = uint16(0xbc5f) // Wireshark
	ipv6UDPChecksumWithIPv6DstOpts = uint16(0x4d21) // Wireshark
	ipv6UDPChecksumJumbogram       = uint16(0xcda8)
)

func createIPv4ChecksumTestLayer() (ip4 *IPv4) {
	ip4 = &IPv4{}
	ip4.Version = 4
	ip4.TTL = 64
	ip4.SrcIP = net.ParseIP("192.0.2.1")
	ip4.DstIP = net.ParseIP("198.51.100.1")
	return
}

func createIPv6ChecksumTestLayer() (ip6 *IPv6) {
	ip6 = &IPv6{}
	ip6.Version = 6
	ip6.NextHeader = IPProtocolNoNextHeader
	ip6.HopLimit = 64
	ip6.SrcIP = net.ParseIP("2001:db8::1")
	ip6.DstIP = net.ParseIP("2001:db8::2")
	return
}

func createIPv6DestinationChecksumTestLayer() (dst *IPv6Destination) {
	tlv := &IPv6DestinationOption{}
	tlv.OptionType = 0x01 //PadN
	tlv.OptionData = []byte{0x00, 0x00, 0x00, 0x00}
	dst = &IPv6Destination{}
	dst.Options = append(dst.Options, tlv)
	dst.NextHeader = IPProtocolNoNextHeader
	return
}

func createUDPChecksumTestLayer() (udp *UDP) {
	udp = &UDP{}
	udp.SrcPort = UDPPort(12345)
	udp.DstPort = UDPPort(9999)
	return
}

func TestIPv4UDPChecksum(t *testing.T) {
	ip4 := createIPv4ChecksumTestLayer()
	ip4.Protocol = IPProtocolUDP

	udp := createUDPChecksumTestLayer()
	if err := udp.SetNetworkLayerForChecksum(ip4); err != nil {
		t.Fatal(err)
	}

	raw := serializeChecksumPacket(t, ip4, udp)
	p := gopacket.NewPacket(raw, LinkTypeRaw, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Fatal("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeIPv4, LayerTypeUDP}, t)

	u, ok := p.Layer(LayerTypeUDP).(*UDP)
	if !ok {
		t.Fatal("No UDP layer type found in packet")
	}
	if u.Checksum != ipv4UDPChecksum {
		t.Errorf("Bad checksum:\ngot:\n%#v\n\nwant:\n%#v\n\n", u.Checksum, ipv4UDPChecksum)
	}
}

func TestIPv6UDPChecksumWithIPv6DstOpts(t *testing.T) {
	ip6 := createIPv6ChecksumTestLayer()
	ip6.NextHeader = IPProtocolIPv6Destination

	dst := createIPv6DestinationChecksumTestLayer()
	dst.NextHeader = IPProtocolUDP

	udp := createUDPChecksumTestLayer()
	if err := udp.SetNetworkLayerForChecksum(ip6); err != nil {
		t.Fatal(err)
	}

	raw := serializeChecksumPacket(t, ip6, dst, udp)
	p := gopacket.NewPacket(raw, LinkTypeRaw, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Fatal("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeIPv6, LayerTypeIPv6Destination, LayerTypeUDP}, t)

	u, ok := p.Layer(LayerTypeUDP).(*UDP)
	if !ok {
		t.Fatal("No UDP layer type found in packet")
	}
	if u.Checksum != ipv6UDPChecksumWithIPv6DstOpts {
		t.Errorf("Bad checksum:\ngot:\n%#v\n\nwant:\n%#v\n\n", u.Checksum, ipv6UDPChecksumWithIPv6DstOpts)
	}
}

func TestIPv6JumbogramUDPChecksum(t *testing.T) {
	ip6 := createIPv6ChecksumTestLayer()
	ip6.NextHeader = IPProtocolUDP

	udp := createUDPChecksumTestLayer()
	if err := udp.SetNetworkLayerForChecksum(ip6); err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte{0xfe}, ipv6MaxPayloadLength+1)
	raw := serializeChecksumPacket(t, ip6, udp, gopacket.Payload(payload))
	p := gopacket.NewPacket(raw, LinkTypeRaw, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Fatal("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeIPv6, LayerTypeIPv6HopByHop, LayerTypeUDP, gopacket.LayerTypePayload}, t)

	u, ok := p.Layer(LayerTypeUDP).(*UDP)
	if !ok {
		t.Fatal("No UDP layer type found in packet")
	}
	if u.Checksum != ipv6UDPChecksumJumbogram {
		t.Errorf("Bad checksum:\ngot:\n%#v\n\nwant:\n%#v\n\n", u.Checksum, ipv6UDPChecksumJumbogram)
	}
}

// TestIPv6LargeJumbogramUDPChecksum serializes a UDP jumbogram of more than
// 128 KiB, where the checksum sum overflows 32 bits.
func TestIPv6LargeJumbogramUDPChecksum(t *testing.T) {
	ip6 := createIPv6ChecksumTestLayer()
	ip6.NextHeader = IPProtocolUDP
	udp := &UDP{SrcPort: 40000, DstPort: 40001}
	if err := udp.SetNetworkLayerForChecksum(ip6); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0xff}, 131200)

	raw := serializeChecksumPacket(t, ip6, udp, gopacket.Payload(payload))
	if udp.Checksum != 0x6b6d {
		t.Errorf("checksum %#x, want 0x6b6d", udp.Checksum)
	}

	p, _ := decodeLayerWithChecksum(t, raw, LayerTypeIPv6, LayerTypeUDP)
	if err, mismatches := p.VerifyChecksums(); err != nil || len(mismatches) != 0 {
		t.Errorf("verify: err %v, mismatches %v", err, mismatches)
	}
}

// TestVerifyChecksumAllOnes checks every VerifyChecksum with a packet whose
// computed checksum is 0x0000: a field of 0xffff is then equally valid
// (RFC 1071), 0x1234 is not.
func TestVerifyChecksumAllOnes(t *testing.T) {
	ip4 := createIPv4ChecksumTestLayer()
	ip6 := createIPv6ChecksumTestLayer()
	decode := func(l gopacket.DecodingLayer, data []byte) {
		if err := l.DecodeFromBytes(data, gopacket.NilDecodeFeedback); err != nil {
			t.Fatalf("%T: %v", l, err)
		}
	}
	cases := []struct {
		layer   gopacket.LayerWithChecksum
		data    []byte
		free    int // offset of a 16-bit word the sender may choose
		csum    int // offset of the checksum field
		prepare func()
	}{
		{&IPv4{}, []byte{0x45, 0, 0, 0x2a, 0, 0, 0, 0, 0x40, 0x11, 0, 0, 0xcb, 0, 0x71, 0x42, 0xc0, 0, 2, 1}, 4, 10, nil},
		{&TCP{}, []byte{0x9c, 0x40, 0x9c, 0x41, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0, 0, 0}, 20, 16, nil},
		{&UDP{}, []byte{0x9c, 0x40, 0x9c, 0x41, 0, 10, 0, 0, 0, 0}, 8, 6, nil},
		{&ICMPv4{}, []byte{8, 0, 0, 0, 0, 1, 0, 1, 0, 0}, 8, 2, nil},
		{&ICMPv6{}, []byte{0x80, 0, 0, 0, 0, 1, 0, 1, 0, 0}, 8, 2, nil},
		{&GRE{}, []byte{0x80, 0, 0x08, 0, 0, 0, 0, 0, 0, 0}, 8, 4, nil},
	}
	cases[1].prepare = func() { cases[1].layer.(*TCP).SetNetworkLayerForChecksum(ip4) }
	cases[2].prepare = func() { cases[2].layer.(*UDP).SetNetworkLayerForChecksum(ip4) }
	cases[4].prepare = func() { cases[4].layer.(*ICMPv6).SetNetworkLayerForChecksum(ip6) }

	for _, c := range cases {
		dl := c.layer.(gopacket.DecodingLayer)
		if c.prepare != nil {
			c.prepare()
		}
		// With the free word 0, Correct is ^S for sum S; writing it into the
		// free word makes the sum all ones and the computed checksum 0.
		decode(dl, c.data)
		err, res := c.layer.VerifyChecksum()
		if err != nil {
			t.Fatalf("%T: %v", c.layer, err)
		}
		c.data[c.free], c.data[c.free+1] = byte(res.Correct>>8), byte(res.Correct)

		for field, valid := range map[uint16]bool{0x0000: true, 0xffff: true, 0x1234: false} {
			c.data[c.csum], c.data[c.csum+1] = byte(field>>8), byte(field)
			decode(dl, c.data)
			err, res := c.layer.VerifyChecksum()
			if err != nil {
				t.Fatalf("%T: %v", c.layer, err)
			}
			if res.Valid != valid {
				t.Errorf("%T: checksum %#04x: got %+v, want Valid:%v", c.layer, field, res, valid)
			}
		}
	}
}

// TestChecksumSourceRoute computes the pseudo-header over the final
// destination of a source-routed packet, which is in the option or the
// routing header while the route is not used up (RFC 791, RFC 8200 8.1).
func TestChecksumSourceRoute(t *testing.T) {
	// IPv4 with LSRR to 192.0.2.11 via 192.0.2.10, UDP checksum over .11
	ip4Data := []byte{
		0x47, 0x00, 0x00, 0x27, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x61, 0xf0, 0xc0, 0x00, 0x02, 0x01, 0xc0, 0x00, 0x02, 0x0a,
		0x83, 0x07, 0x04, 0xc0, 0x00, 0x02, 0x0b, 0x00,
		0x9c, 0x40, 0x9c, 0x41, 0x00, 0x0b, 0x5f, 0xd1, 0x74, 0x77, 0x6f,
	}
	_, udp := decodeLayerWithChecksum(t, ip4Data, LayerTypeIPv4, LayerTypeUDP)
	if err, res := udp.VerifyChecksum(); err != nil || !res.Valid {
		t.Errorf("IPv4 LSRR: err %v, result %+v, want valid", err, res)
	}
	ip4Data[35] = 0xd2 // checksum over the waypoint
	_, udp = decodeLayerWithChecksum(t, ip4Data, LayerTypeIPv4, LayerTypeUDP)
	if err, res := udp.VerifyChecksum(); err != nil || res.Valid {
		t.Errorf("IPv4 LSRR: err %v, result %+v, want invalid", err, res)
	}

	// IPv6 echo request for ::b via ::a, ICMPv6 checksum over ::b
	hdr := []byte{0x60, 0, 0, 0, 0, 0x3c, 43, 64}
	hdr = append(hdr, net.ParseIP("2001:db8::1").To16()...)
	hdr = append(hdr, net.ParseIP("2001:db8::a").To16()...)
	icmp := []byte{0x80, 0x00, 0x21, 0xf7, 0x12, 0x34, 0x00, 0x02, 'p', 'i', 'n', 'g', ' ', 'd', 'a', 't', 'a', '.', '.', '.'}
	for _, c := range []struct {
		name    string
		routing []byte
	}{
		{"type 4 segment list", append(append([]byte{0x3a, 0x04, 0x04, 0x01, 0x01, 0x00, 0x00, 0x00},
			net.ParseIP("2001:db8::b").To16()...), net.ParseIP("2001:db8::a").To16()...)},
		{"type 0 address list", append(append([]byte{0x3a, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00},
			net.ParseIP("2001:db8::a").To16()...), net.ParseIP("2001:db8::b").To16()...)},
	} {
		data := append(append(append([]byte{}, hdr...), c.routing...), icmp...)
		ip6 := &IPv6{}
		if err := ip6.DecodeFromBytes(data, gopacket.NilDecodeFeedback); err != nil {
			t.Fatal(err)
		}
		i := &ICMPv6{}
		if err := i.DecodeFromBytes(data[80:], gopacket.NilDecodeFeedback); err != nil {
			t.Fatal(err)
		}
		i.SetNetworkLayerForChecksum(ip6)
		if err, res := i.VerifyChecksum(); err != nil || !res.Valid {
			t.Errorf("%s: err %v, result %+v, want valid", c.name, err, res)
		}

		// With no segments left, DstIP is the final destination.
		data[43] = 0
		if err := ip6.DecodeFromBytes(data, gopacket.NilDecodeFeedback); err != nil {
			t.Fatal(err)
		}
		if err, res := i.VerifyChecksum(); err != nil || res.Valid {
			t.Errorf("%s, segments left 0: err %v, result %+v, want invalid", c.name, err, res)
		}
	}
}

func makeTestPayload(size int) []byte {
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	return payload
}

func serializeChecksumPacket(tb testing.TB, ls ...gopacket.SerializableLayer) []byte {
	tb.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		tb.Fatal(err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

func decodeLayerWithChecksum(
	tb testing.TB,
	raw []byte,
	first gopacket.LayerType,
	target gopacket.LayerType,
) (gopacket.Packet, gopacket.LayerWithChecksum) {
	tb.Helper()
	p := gopacket.NewPacket(raw, first, gopacket.NoCopy)
	if p.ErrorLayer() != nil {
		tb.Fatal(p.ErrorLayer().Error())
	}
	l := p.Layer(target)
	if l == nil {
		tb.Fatalf("layer %v not found", target)
	}
	if setter, ok := l.(interface {
		SetNetworkLayerForChecksum(gopacket.NetworkLayer) error
	}); ok {
		if err := setter.SetNetworkLayerForChecksum(p.NetworkLayer()); err != nil {
			tb.Fatal(err)
		}
	}
	lwc, ok := l.(gopacket.LayerWithChecksum)
	if !ok {
		tb.Fatalf("layer %v (%T) does not implement LayerWithChecksum", target, l)
	}
	return p, lwc
}

func decodeLayerAs[T gopacket.LayerWithChecksum](
	tb testing.TB,
	raw []byte,
	first gopacket.LayerType,
	target gopacket.LayerType,
) (gopacket.Packet, T) {
	tb.Helper()
	p, l := decodeLayerWithChecksum(tb, raw, first, target)
	typed, ok := l.(T)
	if !ok {
		tb.Fatalf("layer %v has type %T, want %T", target, l, typed)
	}
	return p, typed
}

type checksumTestLayers struct {
	rawTCP4 []byte
	ip4     *IPv4
	tcp4    *TCP
	tcp6    *TCP
	udp4    *UDP
	udp6    *UDP
	icmp4   *ICMPv4
	icmp6   *ICMPv6
	gre     *GRE
	greOdd  *GRE
}

// makeChecksumTestLayers builds decoded checksum-verifiable layers with valid
// checksums and a payload of payloadSize bytes. When clip is true, each layer's
// Contents slice is clipped to its length so appending Payload would force an
// allocation.
func makeChecksumTestLayers(tb testing.TB, payloadSize int, clip bool) checksumTestLayers {
	tb.Helper()
	payload := gopacket.Payload(makeTestPayload(payloadSize))

	ip4TCP := createIPv4ChecksumTestLayer()
	ip4TCP.Protocol = IPProtocolTCP
	tcp4Ser := &TCP{SrcPort: 443, DstPort: 54321, Seq: 1, ACK: true, Window: 65535}
	if err := tcp4Ser.SetNetworkLayerForChecksum(ip4TCP); err != nil {
		tb.Fatal(err)
	}
	rawTCP4 := serializeChecksumPacket(tb, ip4TCP, tcp4Ser, payload)
	pTCP4, tcp4 := decodeLayerAs[*TCP](tb, rawTCP4, LayerTypeIPv4, LayerTypeTCP)
	ip4, ok := pTCP4.NetworkLayer().(*IPv4)
	if !ok {
		tb.Fatalf("network layer has type %T, want *IPv4", pTCP4.NetworkLayer())
	}

	ip6TCP := createIPv6ChecksumTestLayer()
	ip6TCP.NextHeader = IPProtocolTCP
	tcp6Ser := &TCP{SrcPort: 443, DstPort: 54321, Seq: 1, ACK: true, Window: 65535}
	if err := tcp6Ser.SetNetworkLayerForChecksum(ip6TCP); err != nil {
		tb.Fatal(err)
	}
	rawTCP6 := serializeChecksumPacket(tb, ip6TCP, tcp6Ser, payload)
	_, tcp6 := decodeLayerAs[*TCP](tb, rawTCP6, LayerTypeIPv6, LayerTypeTCP)

	ip4UDP := createIPv4ChecksumTestLayer()
	ip4UDP.Protocol = IPProtocolUDP
	udp4Ser := createUDPChecksumTestLayer()
	if err := udp4Ser.SetNetworkLayerForChecksum(ip4UDP); err != nil {
		tb.Fatal(err)
	}
	rawUDP4 := serializeChecksumPacket(tb, ip4UDP, udp4Ser, payload)
	_, udp4 := decodeLayerAs[*UDP](tb, rawUDP4, LayerTypeIPv4, LayerTypeUDP)

	ip6UDP := createIPv6ChecksumTestLayer()
	ip6UDP.NextHeader = IPProtocolUDP
	udp6Ser := createUDPChecksumTestLayer()
	if err := udp6Ser.SetNetworkLayerForChecksum(ip6UDP); err != nil {
		tb.Fatal(err)
	}
	rawUDP6 := serializeChecksumPacket(tb, ip6UDP, udp6Ser, payload)
	_, udp6 := decodeLayerAs[*UDP](tb, rawUDP6, LayerTypeIPv6, LayerTypeUDP)

	ip6ICMP := createIPv6ChecksumTestLayer()
	ip6ICMP.NextHeader = IPProtocolICMPv6
	icmp6Ser := &ICMPv6{TypeCode: CreateICMPv6TypeCode(ICMPv6TypeEchoRequest, 0)}
	if err := icmp6Ser.SetNetworkLayerForChecksum(ip6ICMP); err != nil {
		tb.Fatal(err)
	}
	rawICMP6 := serializeChecksumPacket(tb, ip6ICMP, icmp6Ser, payload)
	_, icmp6 := decodeLayerAs[*ICMPv6](tb, rawICMP6, LayerTypeIPv6, LayerTypeICMPv6)

	var icmp4 ICMPv4
	rawICMP4 := serializeChecksumPacket(
		tb,
		&ICMPv4{TypeCode: CreateICMPv4TypeCode(ICMPv4TypeEchoRequest, 0), Id: 1, Seq: 2},
		payload,
	)
	if err := icmp4.DecodeFromBytes(rawICMP4, gopacket.NilDecodeFeedback); err != nil {
		tb.Fatal(err)
	}

	var gre GRE
	rawGRE := serializeChecksumPacket(tb, &GRE{ChecksumPresent: true, Protocol: EthernetTypeIPv4}, payload)
	if err := gre.DecodeFromBytes(rawGRE, gopacket.NilDecodeFeedback); err != nil {
		tb.Fatal(err)
	}

	var greOdd GRE
	rawGREOdd := serializeChecksumPacket(tb, &GRE{
		ChecksumPresent: true,
		RoutingPresent:  true,
		Protocol:        EthernetTypeIPv4,
		GRERouting:      &GRERouting{AddressFamily: 0x0800, SRELength: 3, RoutingInformation: []byte{1, 2, 3}},
	}, payload)
	if err := greOdd.DecodeFromBytes(rawGREOdd, gopacket.NilDecodeFeedback); err != nil {
		tb.Fatal(err)
	}

	if clip {
		tcp4.Contents = slices.Clip(tcp4.Contents)
		tcp6.Contents = slices.Clip(tcp6.Contents)
		udp4.Contents = slices.Clip(udp4.Contents)
		udp6.Contents = slices.Clip(udp6.Contents)
		icmp4.Contents = slices.Clip(icmp4.Contents)
		icmp6.Contents = slices.Clip(icmp6.Contents)
		gre.Contents = slices.Clip(gre.Contents)
		greOdd.Contents = slices.Clip(greOdd.Contents)
	}

	return checksumTestLayers{
		rawTCP4: rawTCP4,
		ip4:     ip4,
		tcp4:    tcp4,
		tcp6:    tcp6,
		udp4:    udp4,
		udp6:    udp6,
		icmp4:   &icmp4,
		icmp6:   icmp6,
		gre:     &gre,
		greOdd:  &greOdd,
	}
}

// TestVerifyChecksumNoMutationAndConcurrent verifies that checksum verification
// does not mutate IPv4.SrcIP/DstIP or overwrite the backing buffer past
// Contents, and is safe to call concurrently on shared NoCopy packets.
func TestVerifyChecksumNoMutationAndConcurrent(t *testing.T) {
	ls := makeChecksumTestLayers(t, 1460, false)

	// 16-byte v4-mapped net.ParseIP slices must stay 16 bytes after VerifyChecksum.
	ip4Mapped := createIPv4ChecksumTestLayer()
	ip4Mapped.Protocol = IPProtocolTCP
	var tcpOnly TCP
	if err := tcpOnly.DecodeFromBytes(ls.rawTCP4[20:], gopacket.NilDecodeFeedback); err != nil {
		t.Fatal(err)
	}
	if err := tcpOnly.SetNetworkLayerForChecksum(ip4Mapped); err != nil {
		t.Fatal(err)
	}
	if err, res := tcpOnly.VerifyChecksum(); err != nil || !res.Valid {
		t.Fatalf("VerifyChecksum(16-byte IPv4): err=%v res=%+v", err, res)
	}
	if len(ip4Mapped.SrcIP) != net.IPv6len || len(ip4Mapped.DstIP) != net.IPv6len {
		t.Fatalf("VerifyChecksum mutated IPv4 address lengths to %d/%d", len(ip4Mapped.SrcIP), len(ip4Mapped.DstIP))
	}

	// Replacing Payload must not overwrite the backing slice past Contents.
	buf := append([]byte(nil), ls.rawTCP4[20:]...)
	origAfterHdr := append([]byte(nil), buf[20:]...)
	var tcpSep TCP
	if err := tcpSep.DecodeFromBytes(buf, gopacket.NilDecodeFeedback); err != nil {
		t.Fatal(err)
	}
	if err := tcpSep.SetNetworkLayerForChecksum(ip4Mapped); err != nil {
		t.Fatal(err)
	}
	tcpSep.Payload = bytes.Repeat([]byte{0xAA}, len(tcpSep.Payload))
	if err, res := tcpSep.VerifyChecksum(); err != nil || res.Valid {
		t.Fatalf("VerifyChecksum(replaced payload): err=%v res=%+v, want invalid", err, res)
	}
	if !bytes.Equal(buf[20:], origAfterHdr) {
		t.Fatal("VerifyChecksum overwrote backing buffer past Contents")
	}

	verifiers := []gopacket.LayerWithChecksum{
		ls.tcp4,
		&tcpOnly,
		ls.tcp6,
		ls.udp4,
		ls.udp6,
		ls.icmp6,
		ls.icmp4,
		ls.gre,
	}

	var wg sync.WaitGroup
	for id := range 8 {
		wg.Go(func() {
			for range 200 {
				for _, l := range verifiers {
					if err, res := l.VerifyChecksum(); err != nil || !res.Valid {
						t.Errorf("%T.VerifyChecksum: err=%v res=%+v", l, err, res)
						return
					}
				}
				if c, err := ls.tcp4.ComputeChecksum(); err != nil || c != 0 {
					t.Errorf("TCP.ComputeChecksum: c=%#x err=%v", c, err)
					return
				}
				// Concurrent reads of IPv4 fields and payload bytes catch any in-place writes under -race.
				_ = ls.ip4.SrcIP[0] ^ ls.ip4.DstIP[0] ^
					ip4Mapped.SrcIP[0] ^ ip4Mapped.DstIP[0] ^
					ls.tcp4.Payload[id%len(ls.tcp4.Payload)]
			}
		})
	}
	wg.Wait()
}

// TestComputeChecksum2AndOddGRE checks two-slice summing against concatenated
// bytes for odd/even/empty splits, >128 KiB payloads, and GRE headers with an
// odd-length SRE.
func TestComputeChecksum2AndOddGRE(t *testing.T) {
	t.Parallel()
	splits := [][2]int{
		{0, 0}, {0, 1}, {0, 33},
		{1, 0}, {1, 1}, {1, 2}, {1, 33},
		{2, 0}, {2, 1}, {3, 2}, {20, 1460}, {21, 1461},
		{13, 131200},
	}
	for _, s := range splits {
		a := makeTestPayload(s[0])
		b := makeTestPayload(s[1])
		combined := append(append([]byte(nil), a...), b...)
		for _, init := range []uint32{0, 0x1234, 0xffff, math.MaxUint32 - 1} {
			got := gopacket.FoldChecksum(computeChecksum2(a, b, init))
			want := gopacket.FoldChecksum(gopacket.ComputeChecksum(combined, init))
			if got != want {
				t.Fatalf("lens=(%d,%d) init=%#x: got %#x, want %#x", s[0], s[1], init, got, want)
			}
		}
	}

	// All-0xff buffers >128 KiB exceed math.MaxUint32 (65537*0xffff == MaxUint32),
	// exercising the 32-bit overflow folding path across both even and odd splits.
	for _, s := range [][2]int{{13, 131200}, {131200, 13}, {131201, 13}} {
		a := bytes.Repeat([]byte{0xff}, s[0])
		b := bytes.Repeat([]byte{0xff}, s[1])
		a[0], b[len(b)-1] = 0x12, 0x34
		combined := append(append([]byte(nil), a...), b...)
		sum := computeChecksum2(a, b, 0)
		if sum < 0xffff {
			t.Fatalf("overflow lens=(%d,%d): sum %#x < 0xffff", s[0], s[1], sum)
		}
		got := gopacket.FoldChecksum(sum)
		want := gopacket.FoldChecksum(gopacket.ComputeChecksum(combined, 0))
		if got != want {
			t.Fatalf("overflow lens=(%d,%d): got %#x, want %#x", s[0], s[1], got, want)
		}
	}

	gre := &GRE{
		ChecksumPresent: true,
		RoutingPresent:  true,
		Protocol:        EthernetTypeIPv4,
		GRERouting: &GRERouting{
			AddressFamily:      0x0800,
			SRELength:          3, // odd SRE length -> odd len(Contents)
			RoutingInformation: []byte{0x11, 0x22, 0x33},
		},
	}
	raw := serializeChecksumPacket(t, gre, gopacket.Payload([]byte("hello odd gre payload")))
	var decoded GRE
	if err := decoded.DecodeFromBytes(raw, gopacket.NilDecodeFeedback); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Contents)%2 != 1 {
		t.Fatalf("expected odd GRE Contents length, got %d", len(decoded.Contents))
	}
	decoded.Contents = slices.Clip(decoded.Contents)
	if err, res := decoded.VerifyChecksum(); err != nil || !res.Valid {
		t.Fatalf("valid odd-header GRE: err=%v res=%+v", err, res)
	}
	decoded.Payload = append([]byte(nil), decoded.Payload...)
	decoded.Payload[0] ^= 0xff
	if err, res := decoded.VerifyChecksum(); err != nil || res.Valid {
		t.Fatalf("corrupted odd-header GRE unexpectedly valid: err=%v res=%+v", err, res)
	}
}

func FuzzComputeChecksum2(f *testing.F) {
	f.Add([]byte{}, []byte{}, uint32(0))
	f.Add([]byte{0x12}, []byte{0x34}, uint32(0))
	f.Add([]byte{0x12, 0x34, 0x56}, []byte{0x78, 0x9a}, uint32(0xffff))
	f.Add([]byte{0xff}, []byte{0xff, 0xff}, uint32(math.MaxUint32-1))

	f.Fuzz(func(t *testing.T, a, b []byte, init uint32) {
		combined := make([]byte, 0, len(a)+len(b))
		combined = append(combined, a...)
		combined = append(combined, b...)

		got := gopacket.FoldChecksum(computeChecksum2(a, b, init))
		want := gopacket.FoldChecksum(gopacket.ComputeChecksum(combined, init))
		if got != want {
			t.Fatalf("lens=(%d,%d) init=%#x: got %#x, want %#x", len(a), len(b), init, got, want)
		}
	})
}

// TestComputeChecksumMissingNetworkLayer verifies that checksum computation
// and verification return errNoNetworkLayerForChecksum without panicking when
// no network layer or a typed nil *IPv4/*IPv6 is set.
func TestComputeChecksumMissingNetworkLayer(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		set  func(t *testing.T, fn func(gopacket.NetworkLayer) error)
	}{
		{name: "unset", set: nil},
		{name: "nil ipv4", set: func(t *testing.T, fn func(gopacket.NetworkLayer) error) {
			if err := fn((*IPv4)(nil)); err != nil {
				t.Fatalf("SetNetworkLayerForChecksum((*IPv4)(nil)): %v", err)
			}
		}},
		{name: "nil ipv6", set: func(t *testing.T, fn func(gopacket.NetworkLayer) error) {
			if err := fn((*IPv6)(nil)); err != nil {
				t.Fatalf("SetNetworkLayerForChecksum((*IPv6)(nil)): %v", err)
			}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tcp := &TCP{BaseLayer: BaseLayer{Contents: make([]byte, 20)}}
			udp := &UDP{BaseLayer: BaseLayer{Contents: make([]byte, 8)}}
			icmp6 := &ICMPv6{BaseLayer: BaseLayer{Contents: make([]byte, 8)}}
			if tc.set != nil {
				tc.set(t, tcp.SetNetworkLayerForChecksum)
				tc.set(t, udp.SetNetworkLayerForChecksum)
				tc.set(t, icmp6.SetNetworkLayerForChecksum)
			}
			if _, err := tcp.ComputeChecksum(); !errors.Is(err, errNoNetworkLayerForChecksum) {
				t.Errorf("TCP.ComputeChecksum: err=%v, want %v", err, errNoNetworkLayerForChecksum)
			}
			for _, l := range []gopacket.LayerWithChecksum{tcp, udp, icmp6} {
				if err, _ := l.VerifyChecksum(); !errors.Is(err, errNoNetworkLayerForChecksum) {
					t.Errorf("%T.VerifyChecksum: err=%v, want %v", l, err, errNoNetworkLayerForChecksum)
				}
			}
		})
	}
}

// TestVerifyChecksumZeroAllocs verifies that clipped Contents (forcing a heap
// allocation under the old append implementation) allocate 0 bytes across all
// checksummed layers.
func TestVerifyChecksumZeroAllocs(t *testing.T) {
	ls := makeChecksumTestLayers(t, 1460, true)

	cases := []struct {
		name  string
		layer gopacket.LayerWithChecksum
	}{
		{name: "IPv4_TCP", layer: ls.tcp4},
		{name: "IPv6_TCP", layer: ls.tcp6},
		{name: "IPv4_UDP", layer: ls.udp4},
		{name: "IPv6_UDP", layer: ls.udp6},
		{name: "ICMPv4", layer: ls.icmp4},
		{name: "ICMPv6", layer: ls.icmp6},
		{name: "GRE_odd", layer: ls.greOdd},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			allocs := testing.AllocsPerRun(100, func() {
				if err, res := tc.layer.VerifyChecksum(); err != nil || !res.Valid {
					t.Fatalf("%s: err=%v res=%+v", tc.name, err, res)
				}
			})
			if allocs != 0 {
				t.Errorf("%s.VerifyChecksum: got %v allocs/run, want 0", tc.name, allocs)
			}
		})
	}
	t.Run("TCP_ComputeChecksum", func(t *testing.T) {
		allocs := testing.AllocsPerRun(100, func() {
			if c, err := ls.tcp4.ComputeChecksum(); err != nil || c != 0 {
				t.Fatalf("TCP.ComputeChecksum: c=%#x err=%v", c, err)
			}
		})
		if allocs != 0 {
			t.Errorf("TCP.ComputeChecksum: got %v allocs/run, want 0", allocs)
		}
	})
}

func BenchmarkVerifyChecksum(b *testing.B) {
	for _, payloadSize := range []int{64, 1460} {
		ls := makeChecksumTestLayers(b, payloadSize, true)
		cases := []struct {
			name  string
			layer gopacket.LayerWithChecksum
			size  int
		}{
			{name: "IPv4_TCP", layer: ls.tcp4, size: len(ls.tcp4.Contents) + len(ls.tcp4.Payload)},
			{name: "IPv6_TCP", layer: ls.tcp6, size: len(ls.tcp6.Contents) + len(ls.tcp6.Payload)},
			{name: "IPv4_UDP", layer: ls.udp4, size: len(ls.udp4.Contents) + len(ls.udp4.Payload)},
			{name: "IPv6_UDP", layer: ls.udp6, size: len(ls.udp6.Contents) + len(ls.udp6.Payload)},
			{name: "ICMPv4", layer: ls.icmp4, size: len(ls.icmp4.Contents) + len(ls.icmp4.Payload)},
			{name: "ICMPv6", layer: ls.icmp6, size: len(ls.icmp6.Contents) + len(ls.icmp6.Payload)},
			{name: "GRE", layer: ls.gre, size: len(ls.gre.Contents) + len(ls.gre.Payload)},
			{name: "GRE_odd", layer: ls.greOdd, size: len(ls.greOdd.Contents) + len(ls.greOdd.Payload)},
		}
		for _, tc := range cases {
			b.Run(fmt.Sprintf("%s_%d", tc.name, payloadSize), func(b *testing.B) {
				b.SetBytes(int64(tc.size))
				b.ReportAllocs()
				for b.Loop() {
					err, res := tc.layer.VerifyChecksum()
					if err != nil || !res.Valid {
						b.Fatalf("err=%v res=%+v", err, res)
					}
				}
			})
		}
		b.Run(fmt.Sprintf("TCP_ComputeChecksum_%d", payloadSize), func(b *testing.B) {
			b.SetBytes(int64(len(ls.tcp4.Contents) + len(ls.tcp4.Payload)))
			b.ReportAllocs()
			for b.Loop() {
				c, err := ls.tcp4.ComputeChecksum()
				if err != nil || c != 0 {
					b.Fatalf("c=%#x err=%v", c, err)
				}
			}
		})
	}
}
