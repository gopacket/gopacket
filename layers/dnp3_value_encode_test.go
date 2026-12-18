// Copyright 2026 The GoPacket Authors. All rights reserved.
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
	"reflect"
	"testing"
	"time"
)

func TestDNP3SetValueVectors(t *testing.T) {
	vectors := append(append([]testDNP3Vector{}, testDNP3Vectors...), testDNP3MoreVectors...)
	for _, tc := range vectors {
		t.Run(fmt.Sprintf("g%dv%d", tc.g, tc.v), func(t *testing.T) {
			h := DNP3ObjectHeader{Group: tc.g, Variation: tc.v, Count: 1, Objects: []DNP3Object{{Index: 99}}}
			if err := h.SetValue(0, tc.want); err != nil {
				t.Fatal(err)
			}
			got, err := h.Value(0)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, %v; want %+v", got, err, tc.want)
			}
			// A cut object must not need decoding/repair before replacement.
			h.Objects[0].Data = bytes.Clone(tc.data[:1])
			if err := h.SetValue(0, tc.want); err != nil {
				t.Fatalf("replacing cut object: %v", err)
			}
			got, err = h.Value(0)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("cut replacement got %+v, %v; want %+v", got, err, tc.want)
			}
			if h.Count != 1 || h.Objects[0].Index != 99 || h.Group != tc.g || h.Variation != tc.v {
				t.Fatal("setter changed header or index")
			}
			// The original records include reserved status bits and offsets.
			raw := bytes.Clone(tc.data)
			h.Objects[0].Data = raw
			value, err := h.Value(0)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.SetValue(0, value); err != nil || !bytes.Equal(raw, tc.data) {
				t.Fatalf("unchanged write lost raw bytes: %x, %v", raw, err)
			}
		})
	}
}

func TestDNP3SetValueUnsupportedVariations(t *testing.T) {
	for _, tc := range []struct {
		g     DNP3Group
		v     uint8
		value DNP3Value
	}{
		{1, 3, DNP3Binary{}},
		{50, 5, DNP3TimeDate{}},
		{70, 9, DNP3FileSpec{Name: "file"}},
		{120, 16, DNP3AuthMAC{MAC: []byte{1}}},
		{100, 1, DNP3Analog{}},
	} {
		t.Run(fmt.Sprintf("g%dv%d", tc.g, tc.v), func(t *testing.T) {
			raw := []byte{0xde, 0xad}
			h := DNP3ObjectHeader{Group: tc.g, Variation: tc.v, Objects: []DNP3Object{{Data: raw}}}
			if err := h.SetValue(0, tc.value); !errors.Is(err, ErrDNP3UnknownValue) || !bytes.Equal(raw, []byte{0xde, 0xad}) {
				t.Fatalf("unsupported write: %v, bytes %x", err, raw)
			}
		})
	}
}

func TestDNP3SetValueNumericEdges(t *testing.T) {
	tests := []struct {
		g        DNP3Group
		v        uint8
		f        DNP3NumFormat
		min, max float64
	}{
		{30, 4, DNP3NumInt16, math.MinInt16, math.MaxInt16},
		{30, 3, DNP3NumInt32, math.MinInt32, math.MaxInt32},
		{34, 1, DNP3NumUint16, 0, math.MaxUint16},
		{34, 2, DNP3NumUint32, 0, math.MaxUint32},
		{102, 1, DNP3NumUint8, 0, math.MaxUint8},
	}
	for _, tc := range tests {
		h := DNP3ObjectHeader{Group: tc.g, Variation: tc.v, Objects: []DNP3Object{{}}}
		for _, value := range []float64{tc.min, tc.max} {
			v := DNP3Analog{Format: tc.f, Value: value}
			if err := h.SetValue(0, v); err != nil {
				t.Fatalf("%+v: %v", v, err)
			}
			got, _ := h.Value(0)
			if got.(DNP3Analog).Value != value {
				t.Fatalf("value %v became %+v", value, got)
			}
		}
		for _, value := range []float64{tc.min - 1, tc.max + 1, 0.5, math.NaN(), math.Inf(1), math.Copysign(0, -1)} {
			before := bytes.Clone(h.Objects[0].Data)
			if err := h.SetValue(0, DNP3Analog{Format: tc.f, Value: value}); !errors.Is(err, ErrDNP3ValueRange) || !bytes.Equal(before, h.Objects[0].Data) {
				t.Fatalf("g%dv%d value %v: %v, data %x", tc.g, tc.v, value, err, h.Objects[0].Data)
			}
		}
	}
	for _, value := range []float64{math.MaxFloat32, math.SmallestNonzeroFloat32, math.Inf(-1), math.Copysign(0, -1)} {
		h := DNP3ObjectHeader{Group: 34, Variation: 3, Objects: []DNP3Object{{}}}
		if err := h.SetValue(0, DNP3Analog{Format: DNP3NumFloat32, Value: value}); err != nil {
			t.Fatalf("float32 %v: %v", value, err)
		}
		got, _ := h.Value(0)
		if math.Float64bits(got.(DNP3Analog).Value) != math.Float64bits(value) {
			t.Fatalf("float32 bits changed for %v", value)
		}
	}
	for _, value := range []float64{0.1, math.MaxFloat64, math.SmallestNonzeroFloat64} {
		h := DNP3ObjectHeader{Group: 34, Variation: 3, Objects: []DNP3Object{{Data: []byte{1, 2, 3, 4}}}}
		if err := h.SetValue(0, DNP3Analog{Format: DNP3NumFloat32, Value: value}); !errors.Is(err, ErrDNP3ValueRange) {
			t.Fatalf("float32 precision %v: %v", value, err)
		}
	}
	h := DNP3ObjectHeader{Group: 20, Variation: 6, Objects: []DNP3Object{{}}}
	if err := h.SetValue(0, DNP3Counter{Format: DNP3NumUint16, Value: math.MaxUint16}); err != nil {
		t.Fatal(err)
	}
	if err := h.SetValue(0, DNP3Counter{Format: DNP3NumUint16, Value: math.MaxUint16 + 1}); !errors.Is(err, ErrDNP3ValueRange) {
		t.Fatal(err)
	}
}

func TestDNP3SetValueFloat32NaNs(t *testing.T) {
	raw := []byte{0, 0, 0, 0}
	h := DNP3ObjectHeader{Group: 34, Variation: 3, Objects: []DNP3Object{{Data: raw}}}
	ptr := &raw[0]
	value := DNP3Analog{Format: DNP3NumFloat32, Value: math.Float64frombits(0x7ff8000000000001)}
	if err := h.SetValue(0, value); !errors.Is(err, ErrDNP3ValueRange) ||
		!bytes.Equal(raw, []byte{0, 0, 0, 0}) || ptr != &h.Objects[0].Data[0] {
		t.Fatalf("unrepresentable NaN write: %v, bytes %x", err, h.Objects[0].Data)
	}
	for _, bits := range []uint32{0x7fc12345, 0xffc12345} {
		value.Value = float64(math.Float32frombits(bits))
		if err := h.SetValue(0, value); err != nil {
			t.Fatalf("representable NaN %#x: %v", bits, err)
		}
		got, err := h.Value(0)
		if err != nil || math.Float64bits(got.(DNP3Analog).Value) != math.Float64bits(value.Value) {
			t.Fatalf("NaN payload changed: %+v, %v", got, err)
		}
	}
	// Updating a different field must retain the original signaling NaN.
	h = DNP3ObjectHeader{Group: 30, Variation: 5, Objects: []DNP3Object{{Data: dnp3Cat(1, dnp3LE32(0x7f800001))}}}
	decoded, err := h.Value(0)
	if err != nil {
		t.Fatal(err)
	}
	value = decoded.(DNP3Analog)
	if err := h.SetValue(0, value); err != nil || !bytes.Equal(h.Objects[0].Data, dnp3Cat(1, dnp3LE32(0x7f800001))) {
		t.Fatalf("unchanged signaling NaN: %v, bytes %x", err, h.Objects[0].Data)
	}
	value.Flags.Raw = 3
	if err := h.SetValue(0, value); err != nil || !bytes.Equal(h.Objects[0].Data, dnp3Cat(3, dnp3LE32(0x7f800001))) {
		t.Fatalf("edited signaling NaN: %v, bytes %x", err, h.Objects[0].Data)
	}
}

func TestDNP3SetValuePacked(t *testing.T) {
	for _, tc := range []struct {
		g       DNP3Group
		v, bits uint8
	}{{1, 1, 1}, {10, 1, 1}, {12, 3, 1}, {80, 1, 1}, {3, 1, 2}} {
		raw := []byte{0xa5, 0x5a}
		h := DNP3ObjectHeader{Group: tc.g, Variation: tc.v, Count: uint64(16 / tc.bits), BitsPerObject: tc.bits, Data: raw}
		for _, i := range []int{0, int(8/tc.bits) - 1, int(8 / tc.bits), int(16/tc.bits) - 1} {
			before := bytes.Clone(raw)
			var value DNP3Value = DNP3Binary{State: true}
			state := uint8(1)
			if tc.bits == 2 {
				value = DNP3DoubleBitInput{State: DNP3DoubleBitIndeterminate}
				state = 3
			}
			if err := h.SetValue(i, value); err != nil {
				t.Fatal(err)
			}
			mask := byte((1<<tc.bits)-1) << (uint8(i) * tc.bits % 8)
			offset := i * int(tc.bits) / 8
			before[offset] = before[offset]&^mask | state<<(uint8(i)*tc.bits%8)
			if !bytes.Equal(before, raw) {
				t.Fatalf("neighbors changed: %x => %x", before, raw)
			}
		}
		before := bytes.Clone(raw)
		for _, i := range []int{-1, int(h.Count)} {
			if err := h.SetValue(i, DNP3Binary{}); !errors.Is(err, ErrDNP3BadObject) || !bytes.Equal(raw, before) {
				t.Fatal("bad index was not atomic")
			}
		}
		if err := h.SetValue(0, DNP3DoubleBitInput{State: 4}); err == nil || !bytes.Equal(raw, before) {
			t.Fatal("invalid packed value was not atomic")
		}
	}
	h := DNP3ObjectHeader{Group: 1, Variation: 1, BitsPerObject: 1, Count: 9, Data: []byte{0}}
	if err := h.SetValue(8, DNP3Binary{}); !errors.Is(err, ErrDNP3ValueShort) {
		t.Fatal(err)
	}
}

func TestDNP3SetValueAtomicErrors(t *testing.T) {
	tests := []struct {
		name      string
		g         DNP3Group
		variation uint8
		v         DNP3Value
		err       error
	}{
		{"wrong type", 30, 1, DNP3Counter{}, ErrDNP3ValueType},
		{"nil value", 30, 1, nil, ErrDNP3ValueType},
		{"pointer value", 30, 1, &DNP3Analog{}, ErrDNP3ValueType},
		{"wrong format", 30, 1, DNP3Analog{Format: DNP3NumInt16}, ErrDNP3ValueType},
		{"wrong flags", 30, 1, DNP3Analog{Format: DNP3NumInt32, Flags: dnp3Fl(DNP3FlagsCounter, 1)}, ErrDNP3ValueType},
		{"absent flags", 30, 3, DNP3Analog{Format: DNP3NumInt32, Flags: DNP3Flags{Raw: 1}}, ErrDNP3ValueType},
		{"unexpected time", 30, 3, DNP3Analog{Format: DNP3NumInt32, Time: testDNP3Abs}, ErrDNP3ValueType},
		{"timestamp extra fields", 2, 2, DNP3Binary{Flags: dnp3Fl(DNP3FlagsBinaryInput, 1), Time: DNP3Timestamp{Kind: DNP3TimeAbsolute, Time: testDNP3Time, Relative: 1}}, ErrDNP3ValueType},
		{"relative overflow", 2, 3, DNP3Binary{Flags: dnp3Fl(DNP3FlagsBinaryInput, 1), Time: DNP3Timestamp{Kind: DNP3TimeRelative, Relative: 65536 * time.Millisecond}}, ErrDNP3ValueRange},
		{"relative fraction", 2, 3, DNP3Binary{Flags: dnp3Fl(DNP3FlagsBinaryInput, 1), Time: DNP3Timestamp{Kind: DNP3TimeRelative, Relative: time.Microsecond}}, ErrDNP3ValueRange},
		{"status overflow", 41, 1, DNP3AnalogCommand{Format: DNP3NumInt32, Status: 128}, ErrDNP3ValueRange},
		{"state overflow", 3, 2, DNP3DoubleBitInput{Flags: dnp3Fl(DNP3FlagsDoubleBit, 1), State: 4}, ErrDNP3ValueRange},
		{"unexpected interval", 51, 1, DNP3TimeDate{Time: testDNP3Time, Interval: 1}, ErrDNP3ValueType},
		{"interval units", 50, 2, DNP3TimeDate{Time: testDNP3Time, Units: DNP3IntervalSeconds}, ErrDNP3ValueType},
		{"delay fraction", 52, 1, DNP3TimeDelay{Delay: time.Millisecond}, ErrDNP3ValueRange},
		{"delay negative", 52, 2, DNP3TimeDelay{Delay: -time.Millisecond}, ErrDNP3ValueRange},
		{"octet length", 110, 3, DNP3OctetString("ab"), ErrDNP3ValueRange},
		{"attribute length", 0, 1, DNP3Attribute{Type: DNP3AttrOctets, Data: make([]byte, 256)}, ErrDNP3ValueRange},
		{"attribute width", 0, 1, DNP3Attribute{Type: DNP3AttrFloat, Data: []byte{0}}, ErrDNP3AttrType},
		{"vendor width", 83, 1, DNP3PrivateObject{Vendor: "abc"}, ErrDNP3ValueRange},
		{"file name length", 70, 3, DNP3FileCommand{Created: testDNP3Time, Name: string(make([]byte, 65536))}, ErrDNP3ValueRange},
		{"block high bit", 70, 5, DNP3FileTransport{Block: dnp3LastBlockBit}, ErrDNP3ValueRange},
		{"percent overflow", 81, 1, DNP3BufferFill{Percent: 128}, ErrDNP3ValueRange},
		{"descriptor length", 85, 1, DNP3DataSetDescriptor{Elements: []DNP3DescriptorElement{{Ancillary: make([]byte, 253)}}}, ErrDNP3ValueRange},
		{"element length", 87, 1, DNP3DataSet{Elements: [][]byte{make([]byte, 256)}}, ErrDNP3ValueRange},
		{"status length", 91, 1, DNP3ActivateStatus{Statuses: []DNP3OperationStatus{{Ancillary: make([]byte, 255)}}}, ErrDNP3ValueRange},
		{"status count", 91, 1, DNP3ActivateStatus{Statuses: make([]DNP3OperationStatus, 256)}, ErrDNP3ValueRange},
		{"BCD width", 101, 1, DNP3BCD{Digits: 8}, ErrDNP3ValueType},
		{"BCD overflow", 101, 1, DNP3BCD{Digits: 4, Raw: 0x10000}, ErrDNP3ValueRange},
		{"challenge length", 120, 12, DNP3AuthUpdateKeyReply{Challenge: make([]byte, 65536)}, ErrDNP3ValueRange},
		{"unknown variation", 70, 9, DNP3FileSpec{}, ErrDNP3UnknownValue},
		{"empty name", 90, 1, DNP3AppID{}, ErrDNP3NoValue},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte{0xfe, 0xed, 0x12}
			h := DNP3ObjectHeader{Group: tc.g, Variation: tc.variation, Count: 7, Data: raw, Objects: []DNP3Object{{Index: 9, Data: raw}}}
			before := bytes.Clone(raw)
			err := h.SetValue(0, tc.v)
			if !errors.Is(err, tc.err) || !bytes.Equal(raw, before) || !bytes.Equal(h.Objects[0].Data, before) || h.Count != 7 || h.Objects[0].Index != 9 {
				t.Fatalf("error %v (want %v), bytes %x", err, tc.err, h.Objects[0].Data)
			}
		})
	}
}

func TestDNP3SetValueAbsoluteTimeEdges(t *testing.T) {
	const max = int64(1)<<48 - 1
	h := DNP3ObjectHeader{Group: 50, Variation: 1, Objects: []DNP3Object{{}}}
	for _, ms := range []int64{0, max} {
		v := DNP3TimeDate{Time: time.UnixMilli(ms).UTC()}
		if err := h.SetValue(0, v); err != nil {
			t.Fatal(err)
		}
		got, _ := h.Value(0)
		if !got.(DNP3TimeDate).Time.Equal(v.Time) {
			t.Fatal("time changed")
		}
	}
	for _, tm := range []time.Time{time.UnixMilli(-1), time.UnixMilli(max + 1), testDNP3Time.Add(time.Nanosecond), time.Time{}, time.Date(1000000000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		before := bytes.Clone(h.Objects[0].Data)
		if err := h.SetValue(0, DNP3TimeDate{Time: tm}); !errors.Is(err, ErrDNP3ValueRange) || !bytes.Equal(before, h.Objects[0].Data) {
			t.Fatalf("time %v: %v", tm, err)
		}
	}
}

func TestDNP3SetValueAliasAndRaw(t *testing.T) {
	userData := []byte{0xaa, 0x80, 0, 0xbb}
	h := DNP3ObjectHeader{Group: 30, Variation: 4, Count: 1, Data: userData[1:3], Objects: []DNP3Object{{Index: 17, Data: userData[1:3]}}}
	ptr := &h.Objects[0].Data[0]
	if err := h.SetValue(0, DNP3Analog{Format: DNP3NumInt16, Value: 32767}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(userData, []byte{0xaa, 0xff, 0x7f, 0xbb}) || ptr != &h.Objects[0].Data[0] {
		t.Fatal("same-size write broke UserData alias")
	}
	h.Group, h.Variation = 90, 1
	if err := h.SetValue(0, DNP3AppID{Name: "longer"}); err != nil {
		t.Fatal(err)
	}
	if ptr == &h.Objects[0].Data[0] || !bytes.Equal(userData, []byte{0xaa, 0xff, 0x7f, 0xbb}) || string(h.Objects[0].Data) != "longer" || h.Objects[0].Index != 17 || h.Count != 1 {
		t.Fatal("resizing mutated old storage or metadata")
	}
	// Preserve reserved status bits on edits, not only unchanged writes.
	h = DNP3ObjectHeader{Group: 41, Variation: 2, Objects: []DNP3Object{{Data: []byte{1, 0, 0x87, 0xaa}}}}
	if err := h.SetValue(0, DNP3AnalogCommand{Format: DNP3NumInt16, Value: 2, Status: DNP3StatusTimeout}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.Objects[0].Data, []byte{2, 0, 0x81, 0xaa}) {
		t.Fatalf("raw bits/padding lost: %x", h.Objects[0].Data)
	}
	// Offsets are ignored by the decoder: an unchanged record retains them.
	raw := dnp3Cat(dnp3LE16(0xbeef), dnp3LE16(1), dnp3LE16(0x1234), dnp3LE16(1), dnp3LE32(7), "up", 0xaa)
	h = DNP3ObjectHeader{Group: 70, Variation: 2, Objects: []DNP3Object{{Data: bytes.Clone(raw)}}}
	v, err := h.Value(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.SetValue(0, v); err != nil || !bytes.Equal(h.Objects[0].Data, raw) {
		t.Fatalf("record padding changed: %x, %v", h.Objects[0].Data, err)
	}
}
