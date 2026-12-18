// Copyright 2026 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
)

var _ gopacket.SerializableLayer = (*DNP3)(nil)

// testDNP3SerializeOpts are every combination of serialize options.
var testDNP3SerializeOpts = []gopacket.SerializeOptions{
	{},
	{FixLengths: true},
	{ComputeChecksums: true},
	{FixLengths: true, ComputeChecksums: true},
}

// dnp3Serialize serializes layers with opts and returns a copy of the bytes.
func dnp3Serialize(t *testing.T, opts gopacket.SerializeOptions, ds ...*DNP3) []byte {
	t.Helper()

	sls := make([]gopacket.SerializableLayer, len(ds))
	for i, d := range ds {
		sls[i] = d
	}

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, opts, sls...); err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(buf.Bytes())
}

// dnp3DecodeApp decodes app as a whole fragment, or as the first segment
// of one when more follow.
func dnp3DecodeApp(app []byte, end dnp3SegmentEnd) (*DNP3Application, error) {
	a := &DNP3Application{}
	return a, a.decode(app, end)
}

// dnp3AppendTo encodes a and fails the test on error.
func dnp3AppendTo(t *testing.T, a *DNP3Application) []byte {
	t.Helper()

	b, err := a.AppendTo(nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// dnp3RespApp returns the application bytes of a response carrying objs.
func dnp3RespApp(objs ...byte) []byte {
	return append([]byte{0xc0, 0x81, 0x00, 0x00}, objs...)
}

// Every frame of the DNP3 captures serializes to its own bytes, with any
// options, and every fragment encodes to its own bytes and, where its
// segments are full, to its own frames. Each packet is decoded alone, as
// layers, and its connection's stream cut into frames, which may span
// packets, and assembled.
func TestDNP3SerializePcap(t *testing.T) {
	registerDNP3Decoders()
	paths, err := filepath.Glob("testdata/dnp3*.pcap")
	if err != nil || len(paths) != 8 {
		t.Fatalf("%d DNP3 captures: %v", len(paths), err)
	}

	for _, path := range paths {
		packets, lt := readOTFrames(t, filepath.Base(path))
		decoded, frames, fragments := 0, 0, 0
		var asm DNP3Assembler
		streams := map[gopacket.Flow][]byte{}
		segments := map[dnp3StreamKey][]*DNP3{}
		for i, pkt := range packets {
			p := gopacket.NewPacket(pkt, lt, testDNP3Opts)
			var ds []*DNP3
			var wire []byte
			for _, l := range p.Layers() {
				if d, ok := l.(*DNP3); ok {
					ds = append(ds, d)
					wire = append(wire, d.Contents...)
				}
			}
			decoded += len(ds)
			if len(ds) > 0 {
				for _, opts := range testDNP3SerializeOpts {
					if got := dnp3Serialize(t, opts, ds...); !bytes.Equal(got, wire) {
						t.Errorf("%s packet %d %+v:\n got %x\nwant %x", path, i+1, opts, got, wire)
					}
				}
			}

			tl := p.TransportLayer()
			if tl == nil {
				continue
			}
			flow := tl.TransportFlow()
			stream := append(streams[flow], tl.LayerPayload()...)
			for {
				n, frame, _ := ScanDNP3(stream, false)
				stream = stream[n:]
				if frame == nil {
					break
				}

				d := &DNP3{}
				_ = d.DecodeFromBytes(frame, gopacket.NilDecodeFeedback)
				frames++
				if got := dnp3Serialize(t, gopacket.SerializeOptions{}, d); !bytes.Equal(got, frame) {
					t.Errorf("%s packet %d: frame\n got %x\nwant %x", path, i+1, got, frame)
				}
				if d.Application != nil {
					if got := dnp3AppendTo(t, d.Application); !bytes.Equal(got, d.UserData[1:]) {
						t.Errorf("%s packet %d: frame application\n got %x\nwant %x", path, i+1, got, d.UserData[1:])
					}
				}

				key := dnp3StreamKey{d.Link.Source, d.Link.Destination, d.Link.Dir}
				if d.Transport.FIR {
					segments[key] = nil
				}
				segments[key] = append(segments[key], d)

				f, err := asm.Add(d)
				if err != nil || f == nil {
					continue
				}

				fragments++
				app := dnp3AppendTo(t, f.Application)
				if !bytes.Equal(app, f.Data) {
					t.Errorf("%s packet %d: fragment\n got %x\nwant %x", path, i+1, app, f.Data)
				}
				dnp3CheckResegment(t, segments[key], app)
			}
			streams[flow] = stream
		}

		if decoded == 0 || frames < decoded || fragments == 0 {
			t.Errorf("%s: %d layers, %d frames, %d fragments", path, decoded, frames, fragments)
		}
	}
}

// dnp3CheckResegment checks that cutting app with DNP3Segment gives the
// frames it came in, when those were cut the same way.
func dnp3CheckResegment(t *testing.T, orig []*DNP3, app []byte) {
	t.Helper()

	var want []byte
	for i, d := range orig {
		if i < len(orig)-1 && len(d.UserData) != dnp3MaxUserData || d.Link.Control != orig[0].Link.Control || !d.CRCValid() {
			return
		}
		want = append(want, d.Contents...)
	}

	got := dnp3Serialize(t, gopacket.SerializeOptions{}, DNP3Segment(orig[0].Link, orig[0].Transport.Seq, app)...)
	if !bytes.Equal(got, want) {
		t.Errorf("resegmented\n got %x\nwant %x", got, want)
	}
}

func TestDNP3SerializeFrames(t *testing.T) {
	app := []byte{0xc0, 0x01, 0x3c, 0x02, 0x06}
	good := dnp3Master(0xc0, app...)

	badHeader := bytes.Clone(good)
	badHeader[dnp3HeaderCRCOff] ^= 0xff

	badBlock := bytes.Clone(good)
	badBlock[len(badBlock)-1] ^= 0xff

	tests := []struct {
		name string
		in   []byte
		want []byte // with ComputeChecksums, when it differs from in
	}{
		{"request", good, nil},
		{"secondary ACK with bit 5 set", dnp3Frame(0x20, 3, 4, nil), nil},
		{"secondary with DFC", dnp3Frame(0x1b, 3, 4, nil), nil},
		{"ACK carrying user data", dnp3Frame(0x00, 3, 4, []byte{0xc0, 0xc0, 0x00}), nil},
		{"unknown primary function", dnp3Frame(0xf5, 3, 4, nil), nil},
		{"bad header CRC", badHeader, good},
		{"FIR only segment", dnp3Master(0x40, 0xc0, 0x01, 0x3c), nil},
		{"user data of 250 bytes", dnp3Outstation(0xc0, make([]byte, dnp3MaxSegment)), nil},
	}
	for _, f := range testDNP3Frames() {
		tests = append(tests, struct {
			name string
			in   []byte
			want []byte
		}{"embedded frame", f, nil})
	}

	for _, tc := range tests {
		for _, opts := range testDNP3SerializeOpts {
			var d DNP3
			_ = d.DecodeFromBytes(tc.in, gopacket.NilDecodeFeedback)
			want := tc.in
			if opts.ComputeChecksums && tc.want != nil {
				want = tc.want
			}

			if got := dnp3Serialize(t, opts, &d); !bytes.Equal(got, want) {
				t.Errorf("%s %+v:\n got %x\nwant %x", tc.name, opts, got, want)
			}
		}
	}

	// Block CRCs are always computed: a bad one comes out good.
	var d DNP3
	_ = d.DecodeFromBytes(badBlock, gopacket.NilDecodeFeedback)
	if d.BadBlocks != 1 {
		t.Fatalf("bad blocks %d", d.BadBlocks)
	}
	if got := dnp3Serialize(t, gopacket.SerializeOptions{}, &d); !bytes.Equal(got, good) {
		t.Errorf("bad block CRC:\n got %x\nwant %x", got, good)
	}

	// ComputeChecksums and FixLengths write back what they compute.
	_ = d.DecodeFromBytes(badHeader, gopacket.NilDecodeFeedback)
	d.Link.Length = 0
	dnp3Serialize(t, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &d)
	if d.Link.Length != good[2] || d.Link.CRC != DNP3CRC(good[:dnp3HeaderCRCOff]) {
		t.Errorf("length %d CRC %#x not written back", d.Link.Length, d.Link.CRC)
	}
}

// Frames serialize from their fields: the decoded control octet is read
// only for the reserved bit of a secondary frame.
func TestDNP3SerializeFields(t *testing.T) {
	var d DNP3
	if err := d.DecodeFromBytes(dnp3Master(0xc0, 0xc0, 0x01, 0x3c, 0x02, 0x06), gopacket.NilDecodeFeedback); err != nil {
		t.Fatal(err)
	}

	d.Link.Destination, d.Link.Source = 0x1234, 0xfffc
	d.Link.Dir, d.Link.Primary = false, false
	d.Link.Function, d.Link.FCB, d.Link.FCV = DNP3LinkConfirmedData, true, true
	d.Link.Control = 0
	d.Transport = DNP3Transport{FIR: true, FIN: true, Seq: 63}
	got := dnp3Serialize(t, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &d)

	var e DNP3
	if err := e.DecodeFromBytes(got, gopacket.NilDecodeFeedback); err != nil || !e.CRCValid() {
		t.Fatalf("%v, CRC valid %v", err, e.CRCValid())
	}
	if e.Link.Control != 0x73 || e.Link.Destination != 0x1234 || e.Link.Source != 0xfffc || e.Transport != d.Transport {
		t.Errorf("control %#x dst %#x src %#x transport %+v", e.Link.Control, e.Link.Destination, e.Link.Source, e.Transport)
	}

	// The PRM bit follows Function, not Primary; DFC is written for a
	// secondary function only.
	d.Link.Function, d.Link.Primary, d.Link.DFC = DNP3LinkAck, true, true
	if c := d.Link.control(); c != 0x10 {
		t.Errorf("secondary control %#x", c)
	}

	// Several frames serialize in order.
	two := dnp3Serialize(t, gopacket.SerializeOptions{}, &e, &e)
	if !bytes.Equal(two, append(bytes.Clone(got), got...)) {
		t.Errorf("two frames %x", two)
	}

	e.UserData = make([]byte, dnp3MaxUserData+1)
	if err := gopacket.SerializeLayers(gopacket.NewSerializeBuffer(), gopacket.SerializeOptions{FixLengths: true}, &e); !errors.Is(err, ErrDNP3UserDataTooLong) {
		t.Errorf("long user data: %v", err)
	}

	// An application without user data is encoded automatically.
	e.UserData = nil
	if err := gopacket.SerializeLayers(gopacket.NewSerializeBuffer(), gopacket.SerializeOptions{FixLengths: true}, &e); err != nil {
		t.Errorf("application without user data: %v", err)
	}
	e.Application = nil
	if err := gopacket.SerializeLayers(gopacket.NewSerializeBuffer(), gopacket.SerializeOptions{FixLengths: true}, &e); err != nil {
		t.Errorf("link frame: %v", err)
	}
}

func TestDNP3SerializeApplication(t *testing.T) {
	a := &DNP3Application{
		Control:  DNP3AppControl{FIR: true, FIN: true, Seq: 3},
		Function: DNP3FuncRead,
		Objects:  []DNP3ObjectHeader{{Group: DNP3GroupClassData, Variation: 2, Range: DNP3RangeAll}},
	}
	app := dnp3AppendTo(t, a)
	for _, transport := range []DNP3Transport{
		{FIR: true, FIN: true, Seq: 63}, {FIR: true, Seq: 1},
		{FIN: true, Seq: 2}, {Seq: 3},
	} {
		for _, opts := range testDNP3SerializeOpts {
			d := DNP3{
				Link:      DNP3Link{Function: DNP3LinkConfirmedData, Destination: 3, Source: 4, Length: 9, CRC: 0x1234},
				Transport: transport, Application: a,
			}
			want := dnp3Frame(d.Link.control(), 3, 4, append([]byte{transport.octet()}, app...))
			if !opts.FixLengths {
				want[2] = d.Link.Length
			}
			crc := d.Link.CRC
			if opts.ComputeChecksums {
				crc = DNP3CRC(want[:dnp3HeaderCRCOff])
			}
			binary.LittleEndian.PutUint16(want[dnp3HeaderCRCOff:], crc)
			if got := dnp3Serialize(t, opts, &d); !bytes.Equal(got, want) {
				t.Errorf("transport %+v options %+v: got %x, want %x", transport, opts, got, want)
			}
			if d.UserData != nil || d.Transport != transport || d.Link.Length != want[2] || d.Link.CRC != crc {
				t.Errorf("unexpected mutation: %+v", d)
			}
		}
	}

	t.Run("raw data takes precedence", func(t *testing.T) {
		invalid := &DNP3Application{Short: true, Unparsed: []byte{0xc0, 1}}
		for _, raw := range [][]byte{{}, {0xff, 0xab}} {
			d := DNP3{UserData: raw, Application: invalid, Transport: DNP3Transport{FIR: true, FIN: true}}
			wantData := bytes.Clone(raw)
			if len(wantData) > 0 {
				wantData[0] = d.Transport.octet()
			}
			want := dnp3Frame(0, 0, 0, wantData)
			if got := dnp3Serialize(t, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &d); !bytes.Equal(got, want) {
				t.Errorf("raw %x: got %x, want %x", raw, got, want)
			}
		}
	})

	for _, tc := range []struct {
		name string
		app  *DNP3Application
		want error
	}{
		{"maximum frame", &DNP3Application{Function: DNP3FuncRead, Unparsed: make([]byte, dnp3MaxSegment-2)}, nil},
		{"too long", &DNP3Application{Function: DNP3FuncRead, Unparsed: make([]byte, dnp3MaxSegment-1)}, ErrDNP3UserDataTooLong},
		{"invalid application", &DNP3Application{Function: DNP3FuncRead, Objects: []DNP3ObjectHeader{{Range: 0x0a}}}, ErrDNP3BadQualifier},
		{"invalid short", &DNP3Application{Short: true, Unparsed: []byte{0xc0, 1}}, ErrDNP3AppTooShort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := DNP3{Link: DNP3Link{Length: 7, CRC: 0x1234}, Application: tc.app}
			before := d
			buf := gopacket.NewSerializeBuffer()
			prev, _ := buf.AppendBytes(2)
			copy(prev, []byte{0xaa, 0xbb})
			err := d.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if err != nil {
				if !reflect.DeepEqual(d, before) || !bytes.Equal(buf.Bytes(), []byte{0xaa, 0xbb}) {
					t.Errorf("failed encoding modified layer or buffer")
				}
			} else if d.Link.Length != 255 || len(buf.Bytes()) != dnp3FrameLen(dnp3MaxUserData)+2 {
				t.Errorf("maximum frame: length %d, bytes %d", d.Link.Length, len(buf.Bytes()))
			}
		})
	}
}

func TestDNP3AppendToEmptyObjects(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
	}{
		{"start-stop request", []byte{0xc0, 1, 1, 2, 0, 3, 5}},
		{"count request", []byte{0xc0, 1, 1, 2, 7, 3}},
		{"all request", []byte{0xc0, 1, 1, 2, 6}},
		{"zero response", dnp3RespApp(30, 1, 7, 0)},
		{"packed zero response", dnp3RespApp(1, 1, 7, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := dnp3DecodeApp(tc.wire, dnp3LastSegment)
			if err != nil {
				t.Fatal(err)
			}
			for _, objects := range [][]DNP3Object{nil, {}} {
				a.Objects[0].Objects = objects
				if got := dnp3AppendTo(t, a); !bytes.Equal(got, tc.wire) {
					t.Errorf("objects %#v: got %x, want %x", objects, got, tc.wire)
				}
			}
		})
	}
	for _, tc := range []struct {
		name string
		wire []byte
	}{
		{"start-stop values", dnp3RespApp(1, 2, 0, 3, 3, 0x81)},
		{"count values", dnp3RespApp(1, 2, 7, 1, 0x81)},
		{"indexed request", []byte{0xc0, 1, 1, 2, 0x17, 1, 3}},
		{"packed values", dnp3RespApp(1, 1, 7, 1, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := dnp3DecodeApp(tc.wire, dnp3LastSegment)
			if err != nil {
				t.Fatal(err)
			}
			a.Objects[0].BitsPerObject, a.Objects[0].Data = 0, nil
			for _, objects := range [][]DNP3Object{nil, {}} {
				a.Objects[0].Objects = objects
				if _, err := a.AppendTo(nil); !errors.Is(err, ErrDNP3ObjectSize) {
					t.Errorf("objects %#v: %v", objects, err)
				}
			}
		})
	}
	t.Run("packed count cannot overflow", func(t *testing.T) {
		a, _ := dnp3DecodeApp(dnp3RespApp(3, 1, 7, 1, 1), dnp3LastSegment)
		a.Objects[0].Count = ^uint64(0)
		a.Objects[0].Data = nil
		if _, err := a.AppendTo(nil); !errors.Is(err, ErrDNP3ObjectSize) {
			t.Errorf("packed overflow: %v", err)
		}
	})
}

func TestDNP3AppendToShortValidation(t *testing.T) {
	for _, raw := range [][]byte{nil, {}, {0xc0}, {0xc0, 0x81}, {0xc0, 0x82, 0xab}} {
		a := DNP3Application{Short: true, Function: DNP3FuncRead, Unparsed: raw}
		if got := dnp3AppendTo(t, &a); !bytes.Equal(got, raw) {
			t.Errorf("short %x: got %x", raw, got)
		}
	}
	for _, raw := range [][]byte{{0xc0, 1}, {0xc0, 0x81, 0, 0}, {0xc0, 0x82, 0, 0, 0xff}} {
		a := DNP3Application{Short: true, Unparsed: raw}
		prev := []byte{0xaa}
		got, err := a.AppendTo(prev)
		if !errors.Is(err, ErrDNP3AppTooShort) || !strings.Contains(err.Error(), "complete header") || !bytes.Equal(got, prev) {
			t.Errorf("inconsistent short %x: got %x, error %v", raw, got, err)
		}
	}
	a := DNP3Application{Function: DNP3FuncRead, Unparsed: []byte{0xff, 0xfe, 0xfd, 0xfc}}
	if got := dnp3AppendTo(t, &a); !bytes.Equal(got, []byte{0, 1, 0xff, 0xfe, 0xfd, 0xfc}) {
		t.Errorf("non-short trailing bytes: %x", got)
	}
}

// Decoding then encoding an application gives its bytes back, whatever
// the decode made of them.
func TestDNP3AppendToEdges(t *testing.T) {
	tests := []struct {
		name  string
		app   []byte
		end   dnp3SegmentEnd
		state DNP3HeaderState // of the last header, when there is one
	}{
		{"read class data", []byte{0xc0, 0x01, 0x3c, 0x02, 0x06, 0x3c, 0x03, 0x06}, dnp3LastSegment, DNP3HeaderDecoded},
		{"read start-stop", []byte{0xc0, 0x01, 0x01, 0x02, 0x00, 0x00, 0x09}, dnp3LastSegment, DNP3HeaderDecoded},
		{"read index list", []byte{0xc0, 0x01, 0x1e, 0x01, 0x17, 0x02, 0x05, 0x09}, dnp3LastSegment, DNP3HeaderDecoded},
		{"virtual range 0x03", dnp3RespApp(0x1e, 0x01, 0x03, 0x01, 0x01, 0x01, 1, 0, 0, 0), dnp3LastSegment, DNP3HeaderDecoded},
		{"virtual range 0x04", dnp3RespApp(0x1e, 0x02, 0x04, 0x01, 0x00, 0x01, 0x00, 0x01, 7, 0), dnp3LastSegment, DNP3HeaderDecoded},
		{"virtual range 0x05", dnp3RespApp(0x01, 0x02, 0x05, 2, 0, 0, 0, 3, 0, 0, 0, 0x81, 0x01), dnp3LastSegment, DNP3HeaderDecoded},
		{"reserved qualifier bit", []byte{0xc0, 0x01, 0x3c, 0x01, 0x86}, dnp3LastSegment, DNP3HeaderDecoded},
		{"reserved bit with values", dnp3RespApp(0x1e, 0x02, 0xa8, 0x01, 0x00, 0x05, 0x00, 0x01, 0x10, 0x00), dnp3LastSegment, DNP3HeaderDecoded},
		{"count zero", dnp3RespApp(0x1e, 0x01, 0x07, 0x00, 0x3c, 0x01, 0x06), dnp3LastSegment, DNP3HeaderDecoded},
		{"size prefixed", dnp3RespApp(0x46, 0x05, 0x5b, 0x02, 0x03, 0x00, 1, 2, 3, 0x01, 0x00, 9), dnp3LastSegment, DNP3HeaderDecoded},
		{"size prefixed class data", []byte{0xc0, 0x01, 0x3c, 0x01, 0x5b, 0x01, 0x02, 0x00, 0xaa, 0xbb}, dnp3LastSegment, DNP3HeaderDecoded},
		{"attributes", dnp3RespApp(0x00, 0xfc, 0x00, 0xfc, 0xfc, 0x01, 0x02, 'A', 'B', 0x00, 0xf0, 0x17, 0x01, 0x07, 0x02, 0x01, 0x05), dnp3LastSegment, DNP3HeaderDecoded},
		{"packed padding bits", dnp3RespApp(0x01, 0x01, 0x00, 0x00, 0x02, 0xff), dnp3LastSegment, DNP3HeaderDecoded},
		{"double-bit packed", dnp3RespApp(0x03, 0x01, 0x00, 0x00, 0x04, 0xe4, 0xfd), dnp3LastSegment, DNP3HeaderDecoded},
		{"CTO and relative events", dnp3RespApp(0x33, 0x01, 0x07, 0x01, 1, 2, 3, 4, 5, 6, 0x02, 0x03, 0x28, 0x01, 0x00, 0x04, 0x00, 0x81, 0x10, 0x00), dnp3LastSegment, DNP3HeaderDecoded},
		{"late sized aggressive mode", []byte{0xc0, 0x01, 0x78, 0x03, 0x07, 0x01, 1, 2, 3, 4, 5, 0, 0x3c, 0x01, 0x06}, dnp3LastSegment, DNP3HeaderDecoded},
		{"freeze at time", []byte{0xc0, 0x0b, 0x32, 0x02, 0x07, 0x01, 1, 2, 3, 4, 5, 6, 0x10, 0x27, 0, 0, 0x14, 0x00, 0x06}, dnp3LastSegment, DNP3HeaderDecoded},
		{"reserved qualifier code", dnp3RespApp(0x1e, 0x02, 0x0a, 0x00), dnp3LastSegment, DNP3HeaderReserved},
		{"unknown object", dnp3RespApp(0x1e, 0x02, 0x00, 0x00, 0x00, 0x01, 0x05, 0x00, 0xc8, 0x01, 0x00, 0x00, 0x00, 0xaa), dnp3LastSegment, DNP3HeaderUnsized},
		{"free format without size", dnp3RespApp(0x6e, 0x03, 0x0b, 0x01, 'a', 'b', 'c'), dnp3LastSegment, DNP3HeaderUnsized},
		{"stop below start", dnp3RespApp(0x1e, 0x01, 0x00, 0x05, 0x04), dnp3LastSegment, DNP3HeaderBadRange},
		{"size past data", dnp3RespApp(0x46, 0x05, 0x5b, 0x01, 0xff, 0xff, 1), dnp3LastSegment, DNP3HeaderTruncated},
		{"FIR only segment", dnp3RespApp(0x1e, 0x01, 0x00, 0x00, 0x03, 0x01, 0x05), dnp3MoreSegments, DNP3HeaderTruncated},
		{"tail shorter than a header", []byte{0xc0, 0x01, 0x3c, 0x02, 0x06, 0x3c, 0x03}, dnp3MoreSegments, DNP3HeaderDecoded},
		{"empty", nil, dnp3LastSegment, DNP3HeaderDecoded},
		{"control octet only", []byte{0xc0}, dnp3LastSegment, DNP3HeaderDecoded},
		{"response without IIN", []byte{0xc0, 0x81}, dnp3LastSegment, DNP3HeaderDecoded},
		{"response with half its IIN", []byte{0xc0, 0x82, 0x10}, dnp3LastSegment, DNP3HeaderDecoded},
		{"size prefixed class data, sized", []byte{0xc0, 0x01, 0x3c, 0x02, 0x47, 0x01, 0x01, 0xaa, 0x3c, 0x03, 0x06}, dnp3LastSegment, DNP3HeaderDecoded},
		{"size prefixed class data past data", []byte{0xc0, 0x01, 0x3c, 0x02, 0x47, 0x01, 0x05}, dnp3LastSegment, DNP3HeaderUnsized},
		{"size prefixed class data in a first segment", []byte{0xc0, 0x01, 0x3c, 0x02, 0x47, 0x01, 0x05}, dnp3MoreSegments, DNP3HeaderUnsized},
		{"headers misread past size prefixed class data", []byte{0xc1, 0x02, 0x3c, 0x04, 0x47, 0x01, 0x02, 0x01, 0x00, 0x46, 0x04, 0x5b, 0x03, 0x02, 0x03, 0x02, 0x00, 0x17, 0x03, 0x00, 0x03, 0x30}, dnp3LastSegment, DNP3HeaderTruncated},
	}

	for _, tc := range tests {
		a, err := dnp3DecodeApp(tc.app, tc.end)
		if n := len(a.Objects); n > 0 && a.Objects[n-1].State != tc.state {
			t.Errorf("%s: state %v, want %v (%v)", tc.name, a.Objects[n-1].State, tc.state, err)
		}

		got, err := a.AppendTo([]byte{0xee})
		if err != nil || !bytes.Equal(got, append([]byte{0xee}, tc.app...)) {
			t.Errorf("%s: %v\n got %x\nwant ee%x", tc.name, err, got, tc.app)
		}
	}

	// A fragment too short for its header is Short and kept whole in
	// Unparsed, which alone is written.
	for _, tc := range []struct {
		app []byte
		fn  DNP3AppFunc
	}{
		{nil, 0},
		{[]byte{}, 0},
		{[]byte{0xc0}, 0},
		{[]byte{0xc0, 0x81}, DNP3FuncResponse},
		{[]byte{0xc3, 0x82, 0x10}, DNP3FuncUnsolicited},
	} {
		a, err := dnp3DecodeApp(tc.app, dnp3LastSegment)
		if !errors.Is(err, ErrDNP3AppTooShort) || !a.Short || a.Function != tc.fn || !bytes.Equal(a.Unparsed, tc.app) || (a.Unparsed == nil) != (len(tc.app) == 0) {
			t.Errorf("short %x: %v %+v", tc.app, err, a)
		}

		a.Function, a.Control.Seq, a.IIN = DNP3FuncRead, 5, DNP3IINNeedTime
		if got := dnp3AppendTo(t, a); !bytes.Equal(got, tc.app) {
			t.Errorf("short %x edited: %x", tc.app, got)
		}
	}
}

// An application edited after decoding encodes the edit.
func TestDNP3AppendToEdits(t *testing.T) {
	// g30v1 analog inputs 3 and 4 by range, then g2v1 events at 5 and 300.
	orig := dnp3RespApp(
		0x1e, 0x01, 0x00, 0x03, 0x04, 0x01, 1, 0, 0, 0, 0x01, 2, 0, 0, 0,
		0x02, 0x01, 0x28, 0x02, 0x00, 0x05, 0x00, 0x81, 0x2c, 0x01, 0x01,
	)
	decode := func(t *testing.T) *DNP3Application {
		t.Helper()
		a, err := dnp3DecodeApp(orig, dnp3LastSegment)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	reencode := func(t *testing.T, a *DNP3Application) *DNP3Application {
		t.Helper()
		b, err := dnp3DecodeApp(dnp3AppendTo(t, a), dnp3LastSegment)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	t.Run("value", func(t *testing.T) {
		a := decode(t)
		a.Objects[0].Objects[1].Data[1] = 42
		v, err := reencode(t, a).Objects[0].Value(1)
		if an, ok := v.(DNP3Analog); err != nil || !ok || an.Value != 42 {
			t.Errorf("%v %+v", err, v)
		}
	})

	t.Run("index", func(t *testing.T) {
		a := decode(t)
		a.Objects[1].Objects[1].Index = 1000
		if got := reencode(t, a).Objects[1].Objects[1].Index; got != 1000 {
			t.Errorf("index %d", got)
		}
	})

	t.Run("add and delete", func(t *testing.T) {
		a := decode(t)
		h := &a.Objects[0]
		h.Objects = append(h.Objects[1:], DNP3Object{Index: 5, Data: []byte{0x01, 9, 0, 0, 0}})
		e := &a.Objects[1]
		e.Objects = append(e.Objects, DNP3Object{Index: 7, Data: []byte{0x01}})

		b := reencode(t, a)
		if r := b.Objects[0]; r.Start != 4 || r.Stop != 5 || r.Objects[1].Index != 5 || r.Objects[1].Data[1] != 9 {
			t.Errorf("range header %+v", r)
		}
		if r := b.Objects[1]; r.Count != 3 || r.Objects[2].Index != 7 {
			t.Errorf("indexed header %+v", r)
		}
	})

	t.Run("function and IIN", func(t *testing.T) {
		a := decode(t)
		a.Function, a.IIN, a.Control.UNS, a.Control.Seq = DNP3FuncUnsolicited, DNP3IINNeedTime|DNP3IINClass1Events, true, 9
		b := reencode(t, a)
		if b.Function != DNP3FuncUnsolicited || b.IIN != DNP3IINNeedTime|DNP3IINClass1Events || b.Control != a.Control || len(b.Objects) != 2 {
			t.Errorf("%+v", b)
		}

		// A request carries no IIN.
		a.Function = DNP3FuncWrite
		if got := dnp3AppendTo(t, a); !bytes.Equal(got[2:], orig[4:]) {
			t.Errorf("write %x", got)
		}
	})

	t.Run("packed range", func(t *testing.T) {
		a, err := dnp3DecodeApp(dnp3RespApp(0x01, 0x01, 0x00, 0x00, 0x09, 0x05, 0x02), dnp3LastSegment)
		if err != nil {
			t.Fatal(err)
		}
		h := &a.Objects[0]
		h.Start, h.Stop = 5, 99
		if r := reencode(t, a).Objects[0]; r.Start != 5 || r.Stop != 14 || r.Count != 10 || !bytes.Equal(r.Data, []byte{0x05, 0x02}) {
			t.Errorf("packed header %+v", r)
		}
	})

	t.Run("grow past one segment", func(t *testing.T) {
		a := decode(t)
		h := &a.Objects[0]
		for i := 0; i < 60; i++ {
			h.Objects = append(h.Objects, DNP3Object{Index: h.Start + uint32(len(h.Objects)), Data: []byte{0x01, byte(i), 0, 0, 0}})
		}
		app := dnp3AppendTo(t, a)

		link := DNP3Link{Function: DNP3LinkUnconfirmedData, Destination: 3, Source: 4}
		frames := DNP3Segment(link, 62, app)
		if len(frames) != 2 {
			t.Fatalf("%d frames for %d bytes", len(frames), len(app))
		}

		var asm DNP3Assembler
		var f *DNP3Fragment
		wire := dnp3Serialize(t, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, frames...)
		for len(wire) > 0 {
			var d DNP3
			if err := d.DecodeFromBytes(wire, gopacket.NilDecodeFeedback); err != nil && d.Application == nil {
				t.Fatal(err)
			}
			wire = d.BaseLayer.Payload

			var err error
			if f, err = asm.Add(&d); err != nil {
				t.Fatal(err)
			}
		}

		if f == nil || f.Err != nil || f.Segments != 2 || len(f.Application.Objects[0].Objects) != 62 || f.Application.Objects[0].Stop != 64 {
			t.Fatalf("%+v", f)
		}
	})
}

func TestDNP3AppendToErrors(t *testing.T) {
	resp := dnp3RespApp(0x1e, 0x01, 0x00, 0x03, 0x04, 0x01, 1, 0, 0, 0, 0x01, 2, 0, 0, 0)
	read := []byte{0xc0, 0x01, 0x1e, 0x01, 0x17, 0x02, 0x05, 0x09}
	packed := dnp3RespApp(0x01, 0x01, 0x00, 0x00, 0x02, 0x05)
	classes := []byte{0xc0, 0x01, 0x3c, 0x02, 0x06}

	tests := []struct {
		name string
		app  []byte
		edit func(a *DNP3Application)
		want error
	}{
		{"reserved prefix", resp, func(a *DNP3Application) { a.Objects[0].Prefix = 7 }, ErrDNP3BadQualifier},
		{"reserved range", resp, func(a *DNP3Application) { a.Objects[0].Range = 0x0a }, ErrDNP3BadQualifier},
		{"stop too wide", resp, func(a *DNP3Application) {
			a.Objects[0].Objects[0].Index, a.Objects[0].Objects[1].Index = 255, 256
		}, ErrDNP3BadRange},
		{"index too wide", read, func(a *DNP3Application) { a.Objects[0].Objects[0].Index = 256 }, ErrDNP3BadRange},
		{"count too wide", read, func(a *DNP3Application) {
			a.Objects[0].Objects = make([]DNP3Object, 256)
			for i := range a.Objects[0].Objects {
				a.Objects[0].Objects[i].Index = uint32(i)
			}
		}, ErrDNP3BadRange},
		{"size too wide", dnp3RespApp(0x46, 0x05, 0x4b, 0x01, 0x01, 9), func(a *DNP3Application) {
			a.Objects[0].Objects[0].Data = make([]byte, 256)
		}, ErrDNP3ObjectSize},
		{"index out of sequence", resp, func(a *DNP3Application) { a.Objects[0].Objects[1].Index = 9 }, ErrDNP3BadRange},
		{"value of the wrong size", resp, func(a *DNP3Application) { a.Objects[0].Objects[1].Data = []byte{1, 2} }, ErrDNP3ObjectSize},
		{"value in a read", read, func(a *DNP3Application) { a.Objects[0].Objects[0].Data = []byte{1} }, ErrDNP3ObjectSize},
		{"packed data of the wrong size", packed, func(a *DNP3Application) { a.Objects[0].Count = 9 }, ErrDNP3ObjectSize},
		{"bits for an unpacked group", resp, func(a *DNP3Application) {
			a.Objects[0].Objects, a.Objects[0].BitsPerObject, a.Objects[0].Count, a.Objects[0].Data = nil, 1, 1, []byte{1}
		}, ErrDNP3ObjectSize},
		{"objects in an all objects range", read, func(a *DNP3Application) { a.Objects[0].Range, a.Objects[0].Qualifier = DNP3RangeAll, 0x16 }, ErrDNP3ObjectSize},
		{"no objects for a response range", resp, func(a *DNP3Application) { a.Objects[0].Objects = nil }, ErrDNP3ObjectSize},
		{"data without objects", resp, func(a *DNP3Application) { a.Objects[0].Objects, a.Objects[0].Data = nil, []byte{1} }, ErrDNP3ObjectSize},
		{"objects of unknown size", resp, func(a *DNP3Application) { a.Objects[0].Group = 200 }, ErrDNP3ObjectSize},
		{"attribute of the wrong length", dnp3RespApp(0x00, 0xfc, 0x00, 0xfc, 0xfc, 0x01, 0x02, 'A', 'B'), func(a *DNP3Application) {
			a.Objects[0].Objects[0].Data = []byte{0x01, 0x05, 'A'}
		}, ErrDNP3ObjectSize},
		{"empty start-stop values", resp, func(a *DNP3Application) { a.Objects[0].Objects = a.Objects[0].Objects[:0] }, ErrDNP3ObjectSize},
		{"stop below start in a read", []byte{0xc0, 0x01, 0x01, 0x02, 0x00, 0x00, 0x09}, func(a *DNP3Application) { a.Objects[0].Start = 10 }, ErrDNP3BadRange},
		{"header after a stopped one", dnp3RespApp(0x1e, 0x02, 0x0a, 0x00), func(a *DNP3Application) {
			a.Objects = append(a.Objects, DNP3ObjectHeader{Group: DNP3GroupClassData, Variation: 1, Range: DNP3RangeAll})
		}, ErrDNP3ObjectSize},
		{"header after a cut application", []byte{0xc0, 0x81, 0x00}, func(a *DNP3Application) {
			a.Objects = append(a.Objects, DNP3ObjectHeader{Group: DNP3GroupClassData, Variation: 1, Range: DNP3RangeAll})
		}, ErrDNP3ObjectSize},
		{"qualifier without its codes", classes, func(a *DNP3Application) {
			a.Objects[0] = DNP3ObjectHeader{Group: DNP3GroupClassData, Variation: 2, Qualifier: 0x06}
		}, ErrDNP3BadQualifier},
		{"qualifier edited alone", classes, func(a *DNP3Application) { a.Objects[0].Qualifier = 0x07 }, ErrDNP3BadQualifier},
		{"data without objects in a read", []byte{0xc0, 0x01, 0x01, 0x02, 0x06}, func(a *DNP3Application) { a.Objects[0].Data = []byte{9} }, ErrDNP3ObjectSize},
		{"objects appended to a packed header", packed, func(a *DNP3Application) {
			a.Objects[0].Objects = append(a.Objects[0].Objects, DNP3Object{Data: []byte{1}})
		}, ErrDNP3ObjectSize},
		{"double-bit packed one bit per object", dnp3RespApp(0x03, 0x01, 0x00, 0x00, 0x03, 0xe4), func(a *DNP3Application) { a.Objects[0].BitsPerObject = 1 }, ErrDNP3ObjectSize},
	}

	for _, tc := range tests {
		a, _ := dnp3DecodeApp(tc.app, dnp3LastSegment)
		tc.edit(a)
		prev := []byte{1, 2, 3}
		got, err := a.AppendTo(prev)
		if !errors.Is(err, tc.want) || !bytes.Equal(got, prev) {
			t.Errorf("%s: %x, %v, want %v", tc.name, got, err, tc.want)
		}
	}

	// Packed objects are not taken from Objects.
	a, _ := dnp3DecodeApp(packed, dnp3LastSegment)
	a.Objects[0].Objects = []DNP3Object{{}}
	if _, err := a.AppendTo(nil); err == nil || !strings.Contains(err.Error(), "Data and Count, not Objects") {
		t.Errorf("objects on a packed header: %v", err)
	}
}

// Headers encode from Prefix and Range, so a header built from them alone
// needs no Qualifier; one that holds the same codes is accepted, and so is
// the reserved bit 7.
func TestDNP3AppendToQualifier(t *testing.T) {
	for _, tc := range []struct {
		h    DNP3ObjectHeader
		want []byte
	}{
		{DNP3ObjectHeader{Group: DNP3GroupClassData, Variation: 2, Range: DNP3RangeAll}, []byte{0x3c, 0x02, 0x06}},
		{DNP3ObjectHeader{Group: DNP3GroupClassData, Variation: 2, Qualifier: 0x06, Range: DNP3RangeAll}, []byte{0x3c, 0x02, 0x06}},
		{DNP3ObjectHeader{Group: DNP3GroupClassData, Variation: 2, Qualifier: 0x80, Range: DNP3RangeAll}, []byte{0x3c, 0x02, 0x86}},
		{DNP3ObjectHeader{Group: DNP3GroupClassData, Variation: 1, Range: DNP3RangeCount1, Count: 3}, []byte{0x3c, 0x01, 0x07, 0x03}},
	} {
		a := DNP3Application{Control: DNP3AppControl{FIR: true, FIN: true}, Function: DNP3FuncRead, Objects: []DNP3ObjectHeader{tc.h}}
		if got := dnp3AppendTo(t, &a); !bytes.Equal(got, append([]byte{0xc0, 0x01}, tc.want...)) {
			t.Errorf("%+v: %x", tc.h, got)
		}
	}
}

func TestDNP3Segment(t *testing.T) {
	if frames := DNP3Segment(DNP3Link{}, 0, nil); len(frames) != 0 {
		t.Errorf("empty application: %d frames", len(frames))
	}

	link := DNP3Link{Dir: true, Primary: true, Function: DNP3LinkConfirmedData, FCB: true, FCV: true, Destination: 4, Source: 3, Length: 1, CRC: 2}
	for _, size := range []int{1, dnp3MaxSegment, dnp3MaxSegment + 1, 3*dnp3MaxSegment + 7} {
		app := make([]byte, size)
		for i := range app {
			app[i] = byte(i)
		}

		frames := DNP3Segment(link, 62, app)
		want := (size + dnp3MaxSegment - 1) / dnp3MaxSegment
		if len(frames) != want {
			t.Fatalf("%d bytes: %d frames, want %d", size, len(frames), want)
		}

		var joined []byte
		for i, d := range frames {
			// FCB alternates from the template's, as FCV is set.
			th := DNP3Transport{FIR: i == 0, FIN: i == want-1, Seq: uint8(62+i) % 64}
			ctl := uint8(0xf3)
			if i%2 == 1 {
				ctl = 0xd3
			}
			if d.Transport != th || d.UserData[0] != th.octet() || d.Application != nil || d.Link.Control != ctl || d.Link.FCB != (i%2 == 0) || !d.Link.Primary || d.Link.Destination != 4 {
				t.Errorf("%d bytes, frame %d: %+v", size, i, d)
			}
			joined = append(joined, d.UserData[1:]...)
		}

		if !bytes.Equal(joined, app) {
			t.Errorf("%d bytes: segments do not join to the application", size)
		}

		// The frames are complete as they are.
		plain := dnp3Serialize(t, gopacket.SerializeOptions{}, frames...)
		fixed := dnp3Serialize(t, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, frames...)
		if !bytes.Equal(plain, fixed) {
			t.Errorf("%d bytes: frames need fixing", size)
		}

		app[0] ^= 0xff
		if frames[0].UserData[1] == app[0] {
			t.Errorf("%d bytes: frame shares the application buffer", size)
		}
	}

	if link.Length != 1 || link.CRC != 2 || !link.FCB {
		t.Error("template changed")
	}

	// A segment holds 249 application bytes, a frame 250 of user data.
	if frames := DNP3Segment(link, 0, make([]byte, 249)); len(frames) != 1 || len(frames[0].UserData) != 250 {
		t.Errorf("249 bytes: %d frames", len(frames))
	}
	if frames := DNP3Segment(link, 0, make([]byte, 250)); len(frames) != 2 || len(frames[0].UserData) != 250 || len(frames[1].UserData) != 2 {
		t.Errorf("250 bytes: %d frames", len(frames))
	}

	// FCB is left as it is without FCV, or for a secondary function.
	for _, l := range []DNP3Link{
		{Function: DNP3LinkConfirmedData, FCB: true},
		{Function: DNP3LinkAck, Primary: true, FCB: true, FCV: true},
	} {
		for i, d := range DNP3Segment(l, 0, make([]byte, 3*dnp3MaxSegment)) {
			if d.Link.FCB != l.FCB || d.Link.Primary != l.Function.Primary() {
				t.Errorf("%+v frame %d: %+v", l, i, d.Link)
			}
		}
	}
}

func FuzzDNP3Encode(f *testing.F) {
	for _, frame := range testDNP3Frames() {
		f.Add(frame)
	}
	f.Add(dnp3Master(0x40, 0xc0, 0x01, 0x3c))
	f.Add(dnp3Frame(0x20, 3, 4, nil))
	f.Add(dnp3RespApp(0x00, 0xfc, 0x00, 0xfc, 0xfc, 0x01, 0x02, 'A', 'B'))
	f.Add(dnp3RespApp(0x01, 0x01, 0x00, 0x00, 0x02, 0xff))
	f.Add([]byte{0xc0, 0x0b, 0x32, 0x02, 0x07, 0x01, 1, 2, 3, 4, 5, 6, 0x10, 0x27, 0, 0, 0x14, 0x00, 0x06})
	f.Add([]byte{0x30, 0x30, 0x3c, 0x30, 0x43, 0x30, 0x30, 0x30})

	f.Fuzz(func(t *testing.T, data []byte) {
		// As application bytes, whole or as a first segment.
		for _, end := range []dnp3SegmentEnd{dnp3LastSegment, dnp3MoreSegments} {
			a, _ := dnp3DecodeApp(data, end)
			if got, err := a.AppendTo(nil); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("application %x: %v, got %x", data, err, got)
			}
		}

		// As a frame, and as the user data of a frame with good CRCs.
		dnp3CheckFrame(t, data)
		if len(data) > 0 {
			dnp3CheckFrame(t, dnp3Frame(0xc4, 4, 3, data[:min(len(data), dnp3MaxUserData)]))
		}
	})
}

// dnp3CheckFrame checks that a frame decoded from data serializes to its
// bytes, and its application encodes to its user data.
func dnp3CheckFrame(t *testing.T, data []byte) {
	t.Helper()

	var d DNP3
	if d.decodeFrame(data, gopacket.NilDecodeFeedback) != nil {
		return
	}
	_ = d.decodeApp()

	if d.Application != nil {
		if got, err := d.Application.AppendTo(nil); err != nil || !bytes.Equal(got, d.UserData[1:]) {
			t.Fatalf("frame application %x: %v, got %x", d.UserData[1:], err, got)
		}
	}

	if d.BadBlocks > 0 {
		return
	}
	for _, opts := range testDNP3SerializeOpts {
		want := d.Contents
		if opts.ComputeChecksums && !d.HeaderCRCOK {
			continue
		}
		if got := dnp3Serialize(t, opts, &d); !bytes.Equal(got, want) {
			t.Fatalf("frame %x %+v: got %x", want, opts, got)
		}
	}
}

// This example decodes a response, changes the value of its analog input,
// adds a second one, and builds the link frames that carry the result.
func ExampleDNP3Segment() {
	// Outstation 4 to master 3: g30v2 analog input 0 is 100, online.
	frame := []byte{
		0x05, 0x64, 0x12, 0x44, 0x03, 0x00, 0x04, 0x00, 0x61, 0x4c,
		0xc5, 0xc3, 0x81, 0x00, 0x00, 0x1e, 0x02, 0x00, 0x00, 0x00, 0x01, 0x64, 0x00, 0x63, 0x08,
	}

	var d DNP3
	if err := d.DecodeFromBytes(frame, gopacket.NilDecodeFeedback); err != nil {
		fmt.Println(err)
		return
	}

	h := &d.Application.Objects[0]
	binary.LittleEndian.PutUint16(h.Objects[0].Data[1:], 250)
	h.Objects = append(h.Objects, DNP3Object{Index: 1, Data: []byte{0x01, 0x2c, 0x01}})

	app, err := d.Application.AppendTo(nil)
	if err != nil {
		fmt.Println(err)
		return
	}

	var out []gopacket.SerializableLayer
	for _, f := range DNP3Segment(d.Link, d.Transport.Seq, app) {
		out = append(out, f)
	}

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, out...); err != nil {
		fmt.Println(err)
		return
	}

	var e DNP3
	if err := e.DecodeFromBytes(buf.Bytes(), gopacket.NilDecodeFeedback); err != nil {
		fmt.Println(err)
		return
	}

	h = &e.Application.Objects[0]
	fmt.Printf("%d frame(s), CRCs valid %v, range %d-%d\n", len(out), e.CRCValid(), h.Start, h.Stop)
	for i, o := range h.Objects {
		v, _ := h.Value(i)
		fmt.Printf("analog input %d: %v\n", o.Index, v.(DNP3Analog).Value)
	}
	// Output:
	// 1 frame(s), CRCs valid true, range 0-1
	// analog input 0: 250
	// analog input 1: 300
}
