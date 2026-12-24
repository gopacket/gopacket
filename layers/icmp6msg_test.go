// Copyright 2012, Google, Inc. All rights reserved.
// Copyright 2009-2011 Andreas Krennmair. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"bytes"
	"net"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
)

// testPacketICMPv6RouterAdvertisement is the packet:
// 23:34:40.014307 IP6 (class 0xe0, hlim 255, next-header ICMPv6 (58) payload length: 64) fe80::c000:54ff:fef5:0 > ip6-allnodes: [icmp6 sum ok] ICMP6, router advertisement, length 64
//
//	hop limit 64, Flags [none], pref medium, router lifetime 1800s, reachable time 0s, retrans time 0s
//	  source link-address option (1), length 8 (1): c2:00:54:f5:00:00
//	    0x0000:  c200 54f5 0000
//	  mtu option (5), length 8 (1):  1500
//	    0x0000:  0000 0000 05dc
//	  prefix info option (3), length 32 (4): 2001:db8:0:1::/64, Flags [onlink, auto], valid time 2592000s, pref. time 604800s
//	    0x0000:  40c0 0027 8d00 0009 3a80 0000 0000 2001
//	    0x0010:  0db8 0000 0001 0000 0000 0000 0000
//	0x0000:  3333 0000 0001 c200 54f5 0000 86dd 6e00  33......T.....n.
//	0x0010:  0000 0040 3aff fe80 0000 0000 0000 c000  ...@:...........
//	0x0020:  54ff fef5 0000 ff02 0000 0000 0000 0000  T...............
//	0x0030:  0000 0000 0001 8600 c4fe 4000 0708 0000  ..........@.....
//	0x0040:  0000 0000 0000 0101 c200 54f5 0000 0501  ..........T.....
//	0x0050:  0000 0000 05dc 0304 40c0 0027 8d00 0009  ........@..'....
//	0x0060:  3a80 0000 0000 2001 0db8 0000 0001 0000  :...............
//	0x0070:  0000 0000 0000
var testPacketICMPv6RouterAdvertisement = []byte{
	0x33, 0x33, 0x00, 0x00, 0x00, 0x01, 0xc2, 0x00, 0x54, 0xf5, 0x00, 0x00, 0x86, 0xdd, 0x6e, 0x00,
	0x00, 0x00, 0x00, 0x40, 0x3a, 0xff, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
	0x54, 0xff, 0xfe, 0xf5, 0x00, 0x00, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x86, 0x00, 0xc4, 0xfe, 0x40, 0x00, 0x07, 0x08, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0xc2, 0x00, 0x54, 0xf5, 0x00, 0x00, 0x05, 0x01,
	0x00, 0x00, 0x00, 0x00, 0x05, 0xdc, 0x03, 0x04, 0x40, 0xc0, 0x00, 0x27, 0x8d, 0x00, 0x00, 0x09,
	0x3a, 0x80, 0x00, 0x00, 0x00, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

func TestPacketICMPv6RouterAdvertisement(t *testing.T) {
	p := gopacket.NewPacket(testPacketICMPv6RouterAdvertisement, LinkTypeEthernet, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Error("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeEthernet, LayerTypeIPv6, LayerTypeICMPv6, LayerTypeICMPv6RouterAdvertisement}, t)
}

func TestICMPv6RouterAdvertisementCaptivePortal(t *testing.T) {
	for _, tt := range []struct {
		name, uri   string
		lengthUnits byte
	}{
		{"padded", "https://example.com/%00", 4},
		{"already aligned", "https://example.com/ab", 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const raHeaderLength = 12
			wire := make([]byte, raHeaderLength+int(tt.lengthUnits)*8)
			option := wire[raHeaderLength:]
			option[0], option[1] = 37, tt.lengthUnits
			copy(option[2:], tt.uri)

			var decoded ICMPv6RouterAdvertisement
			if err := decoded.DecodeFromBytes(wire, gopacket.NilDecodeFeedback); err != nil {
				t.Fatal(err)
			}
			if len(decoded.Options) != 1 || decoded.Options[0].Type != ICMPv6OptCaptivePortal {
				t.Fatalf("expected one Captive Portal option, got %v", decoded.Options)
			}
			portal := decoded.Options[0]
			if !bytes.Equal(portal.Data, option[2:]) {
				t.Error("decoded Captive Portal option lost its raw payload")
			}
			if got := portal.String(); got != "ICMPv6Option(CaptivePortal:"+tt.uri+")" {
				t.Errorf("Captive Portal option string = %q", got)
			}

			buf := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{}, &decoded); err != nil {
				t.Fatal(err)
			}
			if got := buf.Bytes(); !bytes.Equal(got, wire) {
				t.Errorf("serialized RA = %x, want %x", got, wire)
			}
		})
	}
}

// testPacketICMPv6NeighborSolicitation is the packet:
// 23:34:39.647300 IP6 (hlim 255, next-header ICMPv6 (58) payload length: 24) :: > ff02::1:ff0e:4c67: [icmp6 sum ok] ICMP6, neighbor solicitation, length 24, who has fe80::20c:29ff:fe0e:4c67
//
//	0x0000:  3333 ff0e 4c67 000c 290e 4c67 86dd 6000  33..Lg..).Lg..`.
//	0x0010:  0000 0018 3aff 0000 0000 0000 0000 0000  ....:...........
//	0x0020:  0000 0000 0000 ff02 0000 0000 0000 0000  ................
//	0x0030:  0001 ff0e 4c67 8700 b930 0000 0000 fe80  ....Lg...0......
//	0x0040:  0000 0000 0000 020c 29ff fe0e 4c67       ........)...Lg
var testPacketICMPv6NeighborSolicitation = []byte{
	0x33, 0x33, 0xff, 0x0e, 0x4c, 0x67, 0x00, 0x0c, 0x29, 0x0e, 0x4c, 0x67, 0x86, 0xdd, 0x60, 0x00,
	0x00, 0x00, 0x00, 0x18, 0x3a, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x01, 0xff, 0x0e, 0x4c, 0x67, 0x87, 0x00, 0xb9, 0x30, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x80,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x0c, 0x29, 0xff, 0xfe, 0x0e, 0x4c, 0x67,
}

func TestPacketICMPv6NeighborSolicitation(t *testing.T) {
	p := gopacket.NewPacket(testPacketICMPv6NeighborSolicitation, LinkTypeEthernet, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Error("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeEthernet, LayerTypeIPv6, LayerTypeICMPv6, LayerTypeICMPv6NeighborSolicitation}, t)
}

// testPacketICMPv6EchoRequest is the packet:
// 00:00:00.000000 IP6 (hlim 64, next-header ICMPv6 (58) payload length: 16) 2001:db8::1 > 2001:db8::2: [icmp6 sum ok] ICMP6, echo request, id 4660, seq 1
//
//	0x0000:  0200 0000 0002 0200 0000 0001 86dd 6000  ..............`.
//	0x0010:  0000 0010 3a40 2001 0db8 0000 0000 0000  ....:@..........
//	0x0020:  0000 0000 0001 2001 0db8 0000 0000 0000  ................
//	0x0030:  0000 0000 0002 8000 8075 1234 0001 6162  .........u.4..ab
//	0x0040:  6364 6566 6768                           cdefgh
var testPacketICMPv6EchoRequest = []byte{
	0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x86, 0xdd, 0x60, 0x00,
	0x00, 0x00, 0x00, 0x10, 0x3a, 0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x80, 0x00, 0x80, 0x75, 0x12, 0x34, 0x00, 0x01, 0x61, 0x62,
	0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
}

func TestPacketICMPv6EchoRequest(t *testing.T) {
	p := gopacket.NewPacket(testPacketICMPv6EchoRequest, LinkTypeEthernet, gopacket.Default)
	if p.ErrorLayer() != nil {
		t.Error("Failed to decode packet:", p.ErrorLayer().Error())
	}
	checkLayers(p, []gopacket.LayerType{LayerTypeEthernet, LayerTypeIPv6, LayerTypeICMPv6, LayerTypeICMPv6Echo, gopacket.LayerTypePayload}, t)
	if got, ok := p.Layer(LayerTypeICMPv6Echo).(*ICMPv6Echo); ok {
		want := &ICMPv6Echo{
			BaseLayer: BaseLayer{
				Contents: []byte{0x12, 0x34, 0x00, 0x01},
				Payload:  []byte("abcdefgh"),
			},
			Identifier: 0x1234,
			SeqNumber:  1,
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ICMPv6Echo layer mismatch, \nwant  %#v\ngot %#v\n", want, got)
		}
	} else {
		t.Error("No ICMPv6Echo layer type found in packet")
	}
	if app := p.ApplicationLayer(); app == nil || string(app.Payload()) != "abcdefgh" {
		t.Errorf("Echo data not decoded as application layer, got %v", app)
	}
	testSerialization(t, p, testPacketICMPv6EchoRequest)
}

// TestICMPv6OptionsSerializeOrder checks that the options of every NDP message
// are written in the order they are listed, so that they decode back in the
// same order.
func TestICMPv6OptionsSerializeOrder(t *testing.T) {
	opts := ICMPv6Options{
		{Type: ICMPv6OptSourceAddress, Data: []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}},
		{Type: ICMPv6OptMTU, Data: []byte{0x00, 0x00, 0x00, 0x00, 0x05, 0xdc}},
		{Type: ICMPv6OptTargetAddress, Data: []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}},
	}
	target := net.ParseIP("fe80::1")
	cases := []struct {
		name  string
		lt    gopacket.LayerType
		layer func(ICMPv6Options) gopacket.SerializableLayer
		got   func(gopacket.Layer) ICMPv6Options
	}{
		{"RouterSolicitation", LayerTypeICMPv6RouterSolicitation,
			func(o ICMPv6Options) gopacket.SerializableLayer { return &ICMPv6RouterSolicitation{Options: o} },
			func(l gopacket.Layer) ICMPv6Options { return l.(*ICMPv6RouterSolicitation).Options }},
		{"RouterAdvertisement", LayerTypeICMPv6RouterAdvertisement,
			func(o ICMPv6Options) gopacket.SerializableLayer { return &ICMPv6RouterAdvertisement{Options: o} },
			func(l gopacket.Layer) ICMPv6Options { return l.(*ICMPv6RouterAdvertisement).Options }},
		{"NeighborSolicitation", LayerTypeICMPv6NeighborSolicitation,
			func(o ICMPv6Options) gopacket.SerializableLayer {
				return &ICMPv6NeighborSolicitation{TargetAddress: target, Options: o}
			},
			func(l gopacket.Layer) ICMPv6Options { return l.(*ICMPv6NeighborSolicitation).Options }},
		{"NeighborAdvertisement", LayerTypeICMPv6NeighborAdvertisement,
			func(o ICMPv6Options) gopacket.SerializableLayer {
				return &ICMPv6NeighborAdvertisement{TargetAddress: target, Options: o}
			},
			func(l gopacket.Layer) ICMPv6Options { return l.(*ICMPv6NeighborAdvertisement).Options }},
		{"Redirect", LayerTypeICMPv6Redirect,
			func(o ICMPv6Options) gopacket.SerializableLayer {
				return &ICMPv6Redirect{TargetAddress: target, DestinationAddress: target, Options: o}
			},
			func(l gopacket.Layer) ICMPv6Options { return l.(*ICMPv6Redirect).Options }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf := gopacket.NewSerializeBuffer()
			if err := tc.layer(opts).SerializeTo(buf, gopacket.SerializeOptions{}); err != nil {
				t.Fatal(err)
			}
			p := gopacket.NewPacket(buf.Bytes(), tc.lt, gopacket.Default)
			if p.ErrorLayer() != nil {
				t.Fatal("Failed to decode packet:", p.ErrorLayer().Error())
			}
			got := tc.got(p.Layers()[0])
			if len(got) != len(opts) {
				t.Fatalf("got %d options, want %d", len(got), len(opts))
			}
			for i := range opts {
				if got[i].Type != opts[i].Type || !bytes.Equal(got[i].Data, opts[i].Data) {
					t.Errorf("option %d: got type %v data %x, want type %v data %x", i, got[i].Type, got[i].Data, opts[i].Type, opts[i].Data)
				}
			}
		})
	}
}
