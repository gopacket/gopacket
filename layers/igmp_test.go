// Copyright 2016, Google, Inc. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"reflect"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
)

// igmpv1MembershipReportPacket is the packet:
//
//	02:45:36.033916 IP 10.60.0.132 > 224.0.1.60: igmp v1 report 224.0.1.60
//		0x0000:  0100 5e00 013c 0030 c1bf 5755 0800 4500  ..^..<.0..WU..E.
//		0x0010:  001c 6a7f 0000 0102 6365 0a3c 0084 e000  ..j.....ce.<....
//		0x0020:  013c 1200 0cc3 e000 013c 0000 0000 0000  .<.......<......
//		0x0030:  ffff ffff ffff 0452 0000 0000            .......R....
var igmpv1MembershipReportPacket = []byte{
	0x01, 0x00, 0x5e, 0x00, 0x01, 0x3c, 0x00, 0x30, 0xc1, 0xbf, 0x57, 0x55, 0x08, 0x00, 0x45, 0x00,
	0x00, 0x1c, 0x6a, 0x7f, 0x00, 0x00, 0x01, 0x02, 0x63, 0x65, 0x0a, 0x3c, 0x00, 0x84, 0xe0, 0x00,
	0x01, 0x3c, 0x12, 0x00, 0x0c, 0xc3, 0xe0, 0x00, 0x01, 0x3c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x04, 0x52, 0x00, 0x00, 0x00, 0x00,
}

func TestIGMPv1MembershipReportPacket(t *testing.T) {
	p := gopacket.NewPacket(igmpv1MembershipReportPacket, LinkTypeEthernet, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Error("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeEthernet, LayerTypeIPv4, LayerTypeIGMP}, t)

	igmp := p.Layer(LayerTypeIGMP).(*IGMPv1or2)
	if igmp.Type != IGMPMembershipReportV1 {
		t.Fatal("Invalid IGMP type")
	}
}

func BenchmarkDecodeigmpv1MembershipReportPacket(b *testing.B) {
	for i := 0; i < b.N; i++ {
		gopacket.NewPacket(igmpv1MembershipReportPacket, LinkTypeEthernet, gopacket.NoCopy)
	}
}

// igmpv2MembershipQueryPacket is the packet:
//
//	02:45:28.071636 IP 10.60.0.189 > 224.0.0.1: igmp query v2
//		0x0000:  0100 5e00 0001 0001 636f c800 0800 45c0  ..^.....co....E.
//		0x0010:  001c 0153 0000 0102 ccd3 0a3c 00bd e000  ...S.......<....
//		0x0020:  0001 1164 ee9b 0000 0000 0000 0000 0000  ...d............
//		0x0030:  0000 0000 0000 0000 0000 0000            ............
var igmpv2MembershipQueryPacket = []byte{
	0x01, 0x00, 0x5e, 0x00, 0x00, 0x01, 0x00, 0x01, 0x63, 0x6f, 0xc8, 0x00, 0x08, 0x00, 0x45, 0xc0,
	0x00, 0x1c, 0x01, 0x53, 0x00, 0x00, 0x01, 0x02, 0xcc, 0xd3, 0x0a, 0x3c, 0x00, 0xbd, 0xe0, 0x00,
	0x00, 0x01, 0x11, 0x64, 0xee, 0x9b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

func TestIGMPv2MembershipQuery(t *testing.T) {
	p := gopacket.NewPacket(igmpv2MembershipQueryPacket, LinkTypeEthernet, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Error("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeEthernet, LayerTypeIPv4, LayerTypeIGMP}, t)

	igmp := p.Layer(LayerTypeIGMP).(*IGMPv1or2)
	if igmp.Type != IGMPMembershipQuery {
		t.Fatal("Invalid IGMP type")
	}
}
func BenchmarkDecodeigmpv2MembershipQueryPacket(b *testing.B) {
	for i := 0; i < b.N; i++ {
		gopacket.NewPacket(igmpv2MembershipQueryPacket, LinkTypeEthernet, gopacket.NoCopy)
	}
}

// igmpv2MembershipReportPacket is the packet:
//
//	02:47:32.417288 IP 10.60.5.103 > 239.255.255.253: igmp v2 report 239.255.255.253
//		0x0000:  0100 5e7f fffd 0015 58dc d9f6 0800 4600  ..^.....X.....F.
//		0x0010:  0020 79f0 0000 0102 ab47 0a3c 0567 efff  ..y......G.<.g..
//		0x0020:  fffd 9404 0000 1600 fa01 efff fffd 0000  ................
//		0x0030:  0000 0000 0000 0000 0000 0000            ............
var igmpv2MembershipReportPacket = []byte{
	0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfd, 0x00, 0x15, 0x58, 0xdc, 0xd9, 0xf6, 0x08, 0x00, 0x46, 0x00,
	0x00, 0x20, 0x79, 0xf0, 0x00, 0x00, 0x01, 0x02, 0xab, 0x47, 0x0a, 0x3c, 0x05, 0x67, 0xef, 0xff,
	0xff, 0xfd, 0x94, 0x04, 0x00, 0x00, 0x16, 0x00, 0xfa, 0x01, 0xef, 0xff, 0xff, 0xfd, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

func TestIGMPv2MembershipReport(t *testing.T) {
	p := gopacket.NewPacket(igmpv2MembershipReportPacket, LinkTypeEthernet, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Error("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeEthernet, LayerTypeIPv4, LayerTypeIGMP}, t)

	igmp := p.Layer(LayerTypeIGMP).(*IGMPv1or2)
	if igmp.Type != IGMPMembershipReportV2 {
		t.Fatal("Invalid IGMP type")
	}
}
func BenchmarkDecodeigmpv2MembershipReportPacket(b *testing.B) {
	for i := 0; i < b.N; i++ {
		gopacket.NewPacket(igmpv2MembershipReportPacket, LinkTypeEthernet, gopacket.NoCopy)
	}
}

// igmp3v3MembershipQueryPacket is the packet:
//
//	10:07:30.488511 IP 192.168.1.254 > 224.0.0.1: igmp query v3 [max resp time 2.4s]
//	   0x0000:  0100 5e00 0001 0026 446c 1eda 0800 46c0  ..^....&Dl....F.
//	   0x0010:  0024 17f1 4000 0102 297b c0a8 01fe e000  .$..@...){......
//	   0x0020:  0001 9404 0000 1118 ecd3 0000 0000 0214  ................
//	   0x0030:  0000 0000 0000 0000 0000 0000            ............
var igmp3v3MembershipQueryPacket = []byte{
	0x01, 0x00, 0x5e, 0x00, 0x00, 0x01, 0x00, 0x26, 0x44, 0x6c, 0x1e, 0xda, 0x08, 0x00, 0x46, 0xc0,
	0x00, 0x24, 0x17, 0xf1, 0x40, 0x00, 0x01, 0x02, 0x29, 0x7b, 0xc0, 0xa8, 0x01, 0xfe, 0xe0, 0x00,
	0x00, 0x01, 0x94, 0x04, 0x00, 0x00, 0x11, 0x18, 0xec, 0xd3, 0x00, 0x00, 0x00, 0x00, 0x02, 0x14,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

func TestIGMPv3MembershipQuery(t *testing.T) {
	p := gopacket.NewPacket(igmp3v3MembershipQueryPacket, LinkTypeEthernet, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Error("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeEthernet, LayerTypeIPv4, LayerTypeIGMP}, t)

	igmp := p.Layer(LayerTypeIGMP).(*IGMP)
	if igmp.Type != IGMPMembershipQuery {
		t.Fatal("Invalid IGMP type")
	}
}

func BenchmarkDecodeigmp3v3MembershipQueryPacket(b *testing.B) {
	for i := 0; i < b.N; i++ {
		gopacket.NewPacket(igmp3v3MembershipQueryPacket, LinkTypeEthernet, gopacket.NoCopy)
	}
}

// igmpv3MembershipReport2Records is the packet:
//
//	10:07:29.756202 IP 192.168.1.66 > 224.0.0.22: igmp v3 report, 2 group record(s)
//	   0x0000:  0100 5e00 0016 0025 2e51 c381 0800 4658  ..^....%.Q....FX
//	   0x0010:  0030 013c 0000 0102 8133 c0a8 0142 e000  .0.<.....3...B..
//	   0x0020:  0016 9404 0000 2200 f33c 0000 0002 0200  ......"..<......
//	   0x0030:  0000 efc3 0702 0200 0000 efff fffa       ..............
var igmpv3MembershipReport2Records = []byte{
	0x01, 0x00, 0x5e, 0x00, 0x00, 0x16, 0x00, 0x25, 0x2e, 0x51, 0xc3, 0x81, 0x08, 0x00, 0x46, 0x58,
	0x00, 0x30, 0x01, 0x3c, 0x00, 0x00, 0x01, 0x02, 0x81, 0x33, 0xc0, 0xa8, 0x01, 0x42, 0xe0, 0x00,
	0x00, 0x16, 0x94, 0x04, 0x00, 0x00, 0x22, 0x00, 0xf3, 0x3c, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00,
	0x00, 0x00, 0xef, 0xc3, 0x07, 0x02, 0x02, 0x00, 0x00, 0x00, 0xef, 0xff, 0xff, 0xfa,
}

func TestIGMPv3MembershipReport2Records(t *testing.T) {
	p := gopacket.NewPacket(igmpv3MembershipReport2Records, LinkTypeEthernet, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Error("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeEthernet, LayerTypeIPv4, LayerTypeIGMP}, t)

	igmp := p.Layer(LayerTypeIGMP).(*IGMP)
	if igmp.Type != IGMPMembershipReportV3 {
		t.Fatal("Invalid IGMP type")
	}
}

// TestIGMPv3DecodeFromBytesReuse checks that a reused IGMP layer, as in a
// DecodingLayerParser, does not accumulate records across packets.
func TestIGMPv3DecodeFromBytesReuse(t *testing.T) {
	var igmp IGMP
	query := igmp3v3MembershipQueryPacket[38:]
	report := igmpv3MembershipReport2Records[38:]
	for n := 0; n < 3; n++ {
		if err := igmp.DecodeFromBytes(query, gopacket.NilDecodeFeedback); err != nil {
			t.Fatal("Failed to decode query:", err)
		}
		if err := igmp.DecodeFromBytes(report, gopacket.NilDecodeFeedback); err != nil {
			t.Fatal("Failed to decode report:", err)
		}
		if len(igmp.GroupRecords) != 2 {
			t.Fatalf("Expected 2 group records after decode %d, got %d", n, len(igmp.GroupRecords))
		}
		if len(igmp.SourceAddresses) != 0 || igmp.GroupAddress != nil {
			t.Fatal("Query state leaked into report decode")
		}
	}
}

// TestIGMPv3DecodeFromBytesKeptRecords checks that decoding into a reused
// IGMP leaves the group records a caller kept from the previous decode as
// they were.
func TestIGMPv3DecodeFromBytesKeptRecords(t *testing.T) {
	var igmp IGMP
	report := igmpv3MembershipReport2Records[38:]
	if err := igmp.DecodeFromBytes(report, gopacket.NilDecodeFeedback); err != nil {
		t.Fatal("Failed to decode report:", err)
	}
	kept := igmp.GroupRecords
	want := append([]IGMPv3GroupRecord(nil), kept...)

	other := append([]byte(nil), report...)
	other[8] ^= 0xff // record type of the first group record
	if err := igmp.DecodeFromBytes(other, gopacket.NilDecodeFeedback); err != nil {
		t.Fatal("Failed to decode report:", err)
	}
	if !reflect.DeepEqual(kept, want) {
		t.Errorf("Kept group records changed by the next decode:\ngot  %+v\nwant %+v", kept, want)
	}
}

func BenchmarkDecodeigmpv3MembershipReport2Records(b *testing.B) {
	for i := 0; i < b.N; i++ {
		gopacket.NewPacket(igmpv3MembershipReport2Records, LinkTypeEthernet, gopacket.NoCopy)
	}
}

// TestIGMPv3MembershipReportAuxData steps over the auxiliary data of a group
// record (RFC 3376 4.2.6) instead of decoding it as the next record.
func TestIGMPv3MembershipReportAuxData(t *testing.T) {
	data := []byte{
		0x22, 0x00, 0xbf, 0x6e, 0x00, 0x00, 0x00, 0x02, // report, 2 records
		0x04, 0x02, 0x00, 0x00, 0xef, 0x01, 0x01, 0x01, // record 1, aux data len 2
		0x04, 0x00, 0x00, 0x00, 0xef, 0x02, 0x02, 0x02, // 8 bytes of aux data
		0x04, 0x00, 0x00, 0x00, 0xef, 0x42, 0x42, 0x42, // record 2
	}
	igmp := &IGMP{}
	if err := igmp.DecodeFromBytes(data, gopacket.NilDecodeFeedback); err != nil {
		t.Fatal(err)
	}
	want := []string{"239.1.1.1", "239.66.66.66"}
	if len(igmp.GroupRecords) != len(want) {
		t.Fatalf("got %d group records, want %d", len(igmp.GroupRecords), len(want))
	}
	for i, w := range want {
		if got := igmp.GroupRecords[i].MulticastAddress.String(); got != w {
			t.Errorf("record %d: got %s, want %s", i, got, w)
		}
	}
}

func TestIGMPv3MembershipQueryTimers(t *testing.T) {
	// RFC 3376 4.1.1 and 4.1.7: both codes use the same encoding, the
	// first counts tenths of a second and the second whole seconds.
	for _, test := range []struct {
		code  uint8
		value time.Duration
	}{
		{0, 0},
		{10, 10},
		{125, 125}, // default Query Interval
		{127, 127},
		{0x80, 128},   // exp 0, mant 0
		{0x81, 136},   // exp 0, mant 1
		{0x8f, 248},   // exp 0, mant 15
		{0x90, 256},   // exp 1, mant 0
		{0xab, 864},   // exp 2, mant 11
		{0xf0, 16384}, // exp 7, mant 0
		{0xff, 31744}, // exp 7, mant 15
	} {
		data := []byte{
			0x11, test.code, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x02, test.code, 0x00, 0x00,
		}
		p := gopacket.NewPacket(data, LayerTypeIGMP, gopacket.Default)
		igmp, ok := p.Layer(LayerTypeIGMP).(*IGMP)
		if !ok {
			t.Fatalf("code %#x: no IGMPv3 layer: %v", test.code, p.ErrorLayer())
		}
		if want := test.value * 100 * time.Millisecond; igmp.MaxResponseTime != want {
			t.Errorf("code %#x: got MaxResponseTime %v, want %v", test.code, igmp.MaxResponseTime, want)
		}
		if want := test.value * time.Second; igmp.IntervalTime != want {
			t.Errorf("code %#x: got IntervalTime %v, want %v", test.code, igmp.IntervalTime, want)
		}
	}
}

func TestIGMPv2MaxResponseTime(t *testing.T) {
	// RFC 2236 2.2: tenths of a second over the whole range
	for _, code := range []uint8{0, 100, 127, 128, 200, 255} {
		data := []byte{0x11, code, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		p := gopacket.NewPacket(data, LayerTypeIGMP, gopacket.Default)
		igmp, ok := p.Layer(LayerTypeIGMP).(*IGMPv1or2)
		if !ok {
			t.Fatalf("code %d: no IGMPv2 layer: %v", code, p.ErrorLayer())
		}
		if want := time.Duration(code) * 100 * time.Millisecond; igmp.MaxResponseTime != want {
			t.Errorf("code %d: got MaxResponseTime %v, want %v", code, igmp.MaxResponseTime, want)
		}
	}
}
