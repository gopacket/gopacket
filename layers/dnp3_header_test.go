// Copyright 2026 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/gopacket/gopacket"
)

// dnp3App decodes application bytes sent in one frame by master 3.
func dnp3App(t *testing.T, app ...byte) (*DNP3Application, error) {
	t.Helper()

	var d DNP3
	err := d.DecodeFromBytes(dnp3Master(0xc0, app...), gopacket.NilDecodeFeedback)
	if d.Application == nil {
		t.Fatalf("%x: no application: %v", app, err)
	}
	return d.Application, err
}

func TestDNP3RequestValues(t *testing.T) {
	// An aggressive mode READ: g120v3 with its sequence and user, the
	// class 0 header that is read, then the g120v9 MAC.
	a, err := dnp3App(t, 0xc0, 0x01,
		0x78, 0x03, 0x07, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00,
		0x3c, 0x01, 0x06,
		0x78, 0x09, 0x5b, 0x01, 0x04, 0x00, 0xaa, 0xbb, 0xcc, 0xdd,
	)
	if err != nil {
		t.Fatal(err)
	}

	if got := dnp3ObjectList(a); got != "0x7803,0x3c01,0x7809" || len(a.Unparsed) != 0 {
		t.Fatalf("aggressive mode read: objects %s unparsed %x", got, a.Unparsed)
	}

	if v, err := a.Objects[0].Value(0); err != nil || v != (DNP3AuthAggressive{Seq: 2, User: 1}) {
		t.Errorf("g120v3: %+v, %v", v, err)
	}

	if v, err := a.Objects[2].Value(0); err != nil || !bytes.Equal(v.(DNP3AuthMAC).MAC, []byte{0xaa, 0xbb, 0xcc, 0xdd}) {
		t.Errorf("g120v9: %+v, %v", v, err)
	}

	// The same objects lead a freeze, which also lists headers only.
	a, err = dnp3App(t, 0xc0, 0x07,
		0x78, 0x03, 0x07, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00,
		0x14, 0x00, 0x06,
	)
	if got := dnp3ObjectList(a); err != nil || got != "0x7803,0x1400" {
		t.Errorf("aggressive mode freeze: %v, objects %s", err, got)
	}

	// A file READ names the block it wants in a sized g70v5: handle
	// 0x12345678, block 3.
	a, err = dnp3App(t, 0xc0, 0x01,
		0x46, 0x05, 0x5b, 0x01, 0x08, 0x00, 0x78, 0x56, 0x34, 0x12, 0x03, 0x00, 0x00, 0x00,
		0x3c, 0x02, 0x06,
	)
	if err != nil {
		t.Fatal(err)
	}

	if got := dnp3ObjectList(a); got != "0x4605,0x3c02" || len(a.Unparsed) != 0 {
		t.Fatalf("file read: objects %s unparsed %x", got, a.Unparsed)
	}

	v, err := a.Objects[0].Value(0)
	if ft, ok := v.(DNP3FileTransport); err != nil || !ok || ft.Handle != 0x12345678 || ft.Block != 3 || ft.Last || len(ft.Data) != 0 {
		t.Errorf("g70v5: %+v, %v", v, err)
	}

	// Index lists of a READ still carry no values.
	a, err = dnp3App(t, 0xc0, 0x01, 0x1e, 0x01, 0x17, 0x02, 0x05, 0x09, 0x3c, 0x01, 0x06)
	if got := dnp3ObjectList(a); err != nil || got != "0x1e01,0x3c01" || a.Objects[0].Objects[1].Index != 9 {
		t.Errorf("index list: %v, objects %s", err, got)
	}

	// A sized object cut short in a READ is malformed.
	a, err = dnp3App(t, 0xc0, 0x01, 0x46, 0x05, 0x5b, 0x01, 0x08, 0x00, 0x78, 0x56)
	if !errors.Is(err, ErrDNP3ObjTruncated) || len(a.Unparsed) != 8 {
		t.Errorf("cut g70v5: %v, unparsed %x", err, a.Unparsed)
	}
}

func TestDNP3FreezeAtTime(t *testing.T) {
	// g50v2: time 0 and a 60 s interval, then the points to freeze.
	timed := []byte{0x32, 0x02, 0x07, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60, 0xea, 0x00, 0x00}
	tests := []struct {
		name    string
		fc      byte
		points  []byte
		objects string
		count   uint64
		data    int
		indexes []uint32
	}{
		{"range", 0x0b, []byte{0x14, 0x00, 0x00, 0x00, 0x03}, "0x3202,0x1400", 4, 0, nil},
		{"count", 0x0b, []byte{0x14, 0x00, 0x07, 0x04}, "0x3202,0x1400", 4, 0, nil},
		{"index list", 0x0b, []byte{0x14, 0x00, 0x17, 0x02, 0x00, 0x03}, "0x3202,0x1400", 2, 2, []uint32{0, 3}},
		{"wide index list", 0x0b, []byte{0x14, 0x00, 0x28, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00}, "0x3202,0x1400", 2, 4, []uint32{0, 3}},
		{"no ack", 0x0c, []byte{0x14, 0x00, 0x00, 0x00, 0x03}, "0x3202,0x1400", 4, 0, nil},
		{"more follows", 0x0c, []byte{0x14, 0x00, 0x01, 0x00, 0x00, 0x03, 0x00, 0x1e, 0x00, 0x06}, "0x3202,0x1400,0x1e00", 4, 0, nil},
	}

	for _, tc := range tests {
		a, err := dnp3App(t, slices.Concat([]byte{0xc1, tc.fc}, timed, tc.points)...)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}

		if got := dnp3ObjectList(a); got != tc.objects || len(a.Unparsed) != 0 {
			t.Errorf("%s: objects %q unparsed %x, want %q", tc.name, got, a.Unparsed, tc.objects)
			continue
		}

		v, err := a.Objects[0].Value(0)
		if td, ok := v.(DNP3TimeDate); err != nil || !ok || td.Interval != 60000 {
			t.Errorf("%s: g50v2 %+v, %v", tc.name, v, err)
		}

		h := a.Objects[1]
		var indexes []uint32
		for _, o := range h.Objects {
			indexes = append(indexes, o.Index)
		}
		if h.State != DNP3HeaderDecoded || h.Count != tc.count || len(h.Data) != tc.data || !reflect.DeepEqual(indexes, tc.indexes) {
			t.Errorf("%s: g20v0 state %v count %d data %x indexes %v", tc.name, h.State, h.Count, h.Data, indexes)
		}

		// The points read as in an immediate freeze.
		frz, err := dnp3App(t, slices.Concat([]byte{0xc1, 0x07}, tc.points)...)
		if err != nil || !reflect.DeepEqual(frz.Objects[0], h) {
			t.Errorf("%s: immediate freeze %+v, %v, want %+v", tc.name, frz.Objects[0], err, h)
		}
	}

	// A READ of the time carries no value.
	a, err := dnp3App(t, 0xc1, 0x01, 0x32, 0x01, 0x07, 0x01, 0x3c, 0x01, 0x06)
	if got := dnp3ObjectList(a); err != nil || got != "0x3201,0x3c01" || len(a.Objects[0].Data) != 0 {
		t.Errorf("time read: %v, objects %s data %x", err, got, a.Objects[0].Data)
	}

	// A bad header past an aggressive mode request stops the parse.
	a, err = dnp3App(t, 0xc1, 0x0b,
		0x78, 0x03, 0x07, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00,
		0x14, 0x00, 0x00, 0x05, 0x03,
	)
	if err != nil || !bytes.Equal(a.Unparsed, []byte{0x14, 0x00, 0x00, 0x05, 0x03}) || a.Objects[len(a.Objects)-1].State != DNP3HeaderBadRange {
		t.Errorf("aggressive mode freeze at time: %v, objects %s unparsed %x", err, dnp3ObjectList(a), a.Unparsed)
	}
}

func TestDNP3HeaderStates(t *testing.T) {
	tests := []struct {
		name     string
		app      []byte
		objects  string
		state    DNP3HeaderState
		count    uint64
		unparsed int
	}{
		// Frame 154 of testdata/dnp3.pcap ends in g60v4 with qualifier
		// 0xed: range code 0xd is reserved.
		{"reserved range", []byte{0xc1, 0x15, 0x3c, 0x02, 0x06, 0x3c, 0x03, 0x06, 0x3c, 0x04, 0xed}, "0x3c02,0x3c03,0x3c04", DNP3HeaderReserved, 0, 3},
		{"reserved range, more follows", []byte{0xc1, 0x15, 0x3c, 0x04, 0xed, 0x3c, 0x02, 0x06}, "0x3c04", DNP3HeaderReserved, 0, 6},
		{"reserved prefix", []byte{0xc0, 0x81, 0x00, 0x00, 0x1e, 0x02, 0x70, 0x00, 0x00}, "0x1e02", DNP3HeaderReserved, 0, 5},
		{"unknown variation", []byte{0xc0, 0x81, 0x00, 0x00, 0x1e, 0x63, 0x00, 0x02, 0x04, 0xaa}, "0x1e63", DNP3HeaderUnsized, 3, 6},
		{"free format without size", []byte{0xc0, 0x81, 0x00, 0x00, 0x1e, 0x01, 0x0b, 0x01, 0x00}, "0x1e01", DNP3HeaderUnsized, 1, 5},
		{"packed with index", []byte{0xc0, 0x81, 0x00, 0x00, 0x01, 0x01, 0x17, 0x01, 0x00, 0x01}, "0x0101", DNP3HeaderUnsized, 1, 6},

		// Bit 7 of the qualifier is reserved, but the codes are defined:
		// the header reads as with 0x07.
		{"reserved bit", []byte{0xc0, 0x81, 0x00, 0x00, 0x1e, 0x04, 0x87, 0x01, 0x05, 0x00}, "0x1e04", DNP3HeaderDecoded, 1, 0},
	}

	for _, tc := range tests {
		a, err := dnp3App(t, tc.app...)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}

		if got := dnp3ObjectList(a); got != tc.objects || len(a.Unparsed) != tc.unparsed {
			t.Errorf("%s: objects %q unparsed %x, want %q and %d bytes", tc.name, got, a.Unparsed, tc.objects, tc.unparsed)
			continue
		}

		last := a.Objects[len(a.Objects)-1]
		if last.State != tc.state || last.Count != tc.count {
			t.Errorf("%s: state %v count %d, want %v and %d", tc.name, last.State, last.Count, tc.state, tc.count)
		}

		if _, err := last.Value(0); tc.state != DNP3HeaderDecoded && !errors.Is(err, ErrDNP3BadObject) {
			t.Errorf("%s: value of an undecoded header: %v", tc.name, err)
		}
	}

	a, err := dnp3App(t, 0xc0, 0x81, 0x00, 0x00, 0x1e, 0x04, 0x87, 0x01, 0x05, 0x00)
	if err != nil {
		t.Fatal(err)
	}

	h := a.Objects[0]
	if !h.ReservedBit() || h.Prefix != DNP3PrefixNone || h.Range != DNP3RangeCount1 {
		t.Errorf("reserved bit header %+v", h)
	}

	if v, err := h.Value(0); err != nil || v.(DNP3Analog).Value != 5 {
		t.Errorf("reserved bit value %+v, %v", v, err)
	}

	for _, tc := range []struct {
		got, want string
	}{
		{DNP3HeaderDecoded.String(), "Decoded"},
		{DNP3HeaderReserved.String(), "Reserved Qualifier"},
		{DNP3HeaderUnsized.String(), "Unsized Objects"},
		{DNP3HeaderState(9).String(), "Unknown(9)"},
	} {
		if tc.got != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}

func TestDNP3VirtualRange(t *testing.T) {
	// Range codes 3 to 5 hold start and stop virtual addresses (IEEE
	// 1815-2012 table 4-6), so g30v4 at addresses 2..3 is two objects.
	// Wireshark reads one address and one object here.
	a, err := dnp3App(t, 0xc0, 0x81, 0x00, 0x00, 0x1e, 0x04, 0x03, 0x02, 0x03, 0x05, 0x00, 0x06, 0x00, 0x3c, 0x01, 0x06)
	if err != nil {
		t.Fatal(err)
	}

	if got := dnp3ObjectList(a); got != "0x1e04,0x3c01" {
		t.Fatalf("objects %s", got)
	}

	h := a.Objects[0]
	want := []DNP3Object{{Index: 2, Data: []byte{0x05, 0x00}}, {Index: 3, Data: []byte{0x06, 0x00}}}
	if h.Range != DNP3RangeVirtual1 || h.Start != 2 || h.Stop != 3 || h.Count != 2 || !reflect.DeepEqual(h.Objects, want) {
		t.Errorf("virtual range header %+v", h)
	}

	if !h.Range.IsVirtual() || !h.Range.IsStartStop() || DNP3RangeStartStop1.IsVirtual() || DNP3RangeCount1.IsVirtual() {
		t.Error("DNP3RangeCode.IsVirtual")
	}

	// Each width, a range cut short and a stop below the start.
	for _, tc := range []struct {
		app []byte
		err error
	}{
		{[]byte{0xc0, 0x01, 0x1e, 0x04, 0x04, 0x02, 0x00, 0x03, 0x00}, nil},
		{[]byte{0xc0, 0x01, 0x1e, 0x04, 0x05, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00}, nil},
		{[]byte{0xc0, 0x01, 0x1e, 0x04, 0x05, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00}, ErrDNP3ObjTruncated},
		{[]byte{0xc0, 0x01, 0x1e, 0x04, 0x03, 0x03, 0x02}, ErrDNP3BadRange},
	} {
		a, err := dnp3App(t, tc.app...)
		if !errors.Is(err, tc.err) {
			t.Errorf("%x: %v, want %v", tc.app, err, tc.err)
		}

		if tc.err == nil && (len(a.Objects) != 1 || a.Objects[0].Count != 2) {
			t.Errorf("%x: objects %+v", tc.app, a.Objects)
		}
	}
}

// SELECT, OPERATE and DIRECT_OPERATE_NR of g41v2, with 1 and 2 octet
// index prefixes, and the echo of a response.
func TestDNP3AnalogOutputCommands(t *testing.T) {
	q17 := []byte{0x29, 0x02, 0x17, 0x01, 0x05, 0xe8, 0x03, 0x00}
	q28 := []byte{0x29, 0x02, 0x28, 0x02, 0x00, 0x0a, 0x01, 0x64, 0x00, 0x00, 0x0b, 0x01, 0x9c, 0xff, 0x00}
	tests := []struct {
		name    string
		app     []byte
		prefix  DNP3PrefixCode
		indexes []uint32
		values  []DNP3AnalogCommand
	}{
		{"select", slices.Concat([]byte{0xc0, 0x03}, q17), DNP3PrefixIndex1, []uint32{5}, []DNP3AnalogCommand{{Value: 1000, Format: DNP3NumInt16}}},
		{"operate", slices.Concat([]byte{0xc1, 0x04}, q28), DNP3PrefixIndex2, []uint32{266, 267},
			[]DNP3AnalogCommand{{Value: 100, Format: DNP3NumInt16}, {Value: -100, Format: DNP3NumInt16}}},
		{"direct operate no ack", slices.Concat([]byte{0xc2, 0x06}, q28), DNP3PrefixIndex2, []uint32{266, 267},
			[]DNP3AnalogCommand{{Value: 100, Format: DNP3NumInt16}, {Value: -100, Format: DNP3NumInt16}}},
		{"response", []byte{0xc0, 0x81, 0x00, 0x00, 0x29, 0x02, 0x17, 0x01, 0x05, 0xe8, 0x03, 0x04}, DNP3PrefixIndex1, []uint32{5},
			[]DNP3AnalogCommand{{Value: 1000, Format: DNP3NumInt16, Status: DNP3StatusNotSupported}}},
	}

	for _, tc := range tests {
		a, err := dnp3App(t, tc.app...)
		if err != nil || dnp3ObjectList(a) != "0x2902" || len(a.Unparsed) != 0 {
			t.Errorf("%s: %v, objects %s unparsed %x", tc.name, err, dnp3ObjectList(a), a.Unparsed)
			continue
		}

		h := a.Objects[0]
		if h.Prefix != tc.prefix || h.Count != uint64(len(tc.indexes)) || len(h.Objects) != len(tc.indexes) {
			t.Errorf("%s: header %+v", tc.name, h)
			continue
		}

		for i, want := range tc.values {
			v, err := h.Value(i)
			if err != nil || v != want || h.Objects[i].Index != tc.indexes[i] {
				t.Errorf("%s: object %d at %d: %+v, %v; want %+v at %d", tc.name, i, h.Objects[i].Index, v, err, want, tc.indexes[i])
			}
		}
	}
}

// Requests that list headers only: READs limited by a count, the freeze
// functions, and functions with no objects at all.
func TestDNP3HeaderOnlyRequests(t *testing.T) {
	tests := []struct {
		name    string
		app     []byte
		objects string
		counts  []uint64
	}{
		{"read events, 1 octet count", []byte{0xc0, 0x01, 0x02, 0x00, 0x07, 0x05}, "0x0200", []uint64{5}},
		{"read events, 2 octet count", []byte{0xc0, 0x01, 0x16, 0x00, 0x08, 0x2c, 0x01, 0x04, 0x01, 0x08, 0x02, 0x00}, "0x1600,0x0401", []uint64{300, 2}},
		{"read class 1, limited", []byte{0xc0, 0x01, 0x3c, 0x02, 0x07, 0x0a, 0x3c, 0x03, 0x08, 0x10, 0x00}, "0x3c02,0x3c03", []uint64{10, 16}},
		{"immediate freeze no ack", []byte{0xc0, 0x08, 0x14, 0x00, 0x06}, "0x1400", []uint64{0}},
		{"freeze and clear", []byte{0xc0, 0x09, 0x14, 0x00, 0x00, 0x00, 0x03}, "0x1400", []uint64{4}},
		{"freeze and clear no ack", []byte{0xc0, 0x0a, 0x14, 0x00, 0x07, 0x02, 0x3c, 0x01, 0x06}, "0x1400,0x3c01", []uint64{2, 0}},
		{"delay measurement", []byte{0xc0, 0x17}, "", nil},
		{"record current time", []byte{0xc0, 0x18}, "", nil},
	}

	for _, tc := range tests {
		a, err := dnp3App(t, tc.app...)
		if err != nil || dnp3ObjectList(a) != tc.objects || len(a.Unparsed) != 0 {
			t.Errorf("%s: %v, objects %s unparsed %x", tc.name, err, dnp3ObjectList(a), a.Unparsed)
			continue
		}

		for i, h := range a.Objects {
			if h.State != DNP3HeaderDecoded || h.Count != tc.counts[i] || len(h.Data) != 0 || h.Objects != nil {
				t.Errorf("%s: header %d %+v, want count %d and no data", tc.name, i, h, tc.counts[i])
			}
		}
	}
}

// g21v2, 16-bit frozen counters with flags, at 2 octet start and stop
// indexes 256 and 257.
func TestDNP3FrozenCounterRange(t *testing.T) {
	a, err := dnp3App(t, 0xc0, 0x81, 0x00, 0x00, 0x15, 0x02, 0x01, 0x00, 0x01, 0x01, 0x01, 0x01, 0x09, 0x00, 0x21, 0xff, 0xff)
	if err != nil || dnp3ObjectList(a) != "0x1502" || len(a.Unparsed) != 0 {
		t.Fatalf("%v, objects %s unparsed %x", err, dnp3ObjectList(a), a.Unparsed)
	}

	h := a.Objects[0]
	if h.Range != DNP3RangeStartStop2 || h.Start != 256 || h.Stop != 257 || h.Count != 2 {
		t.Fatalf("header %+v", h)
	}

	for i, want := range []DNP3Counter{
		{Flags: dnp3Fl(DNP3FlagsCounter, 0x01), Value: 9, Format: DNP3NumUint16},
		{Flags: dnp3Fl(DNP3FlagsCounter, 0x21), Value: 65535, Format: DNP3NumUint16},
	} {
		v, err := h.Value(i)
		if err != nil || v != want || h.Objects[i].Index != uint32(256+i) {
			t.Errorf("object %d at %d: %+v, %v; want %+v", i, h.Objects[i].Index, v, err, want)
		}
	}
}
