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
	"testing"

	"github.com/gopacket/gopacket"
)

// Transport header bits of the test segments.
const (
	testDNP3FIR = 0x40
	testDNP3FIN = 0x80
)

// dnp3Outstation builds an unconfirmed user data frame from outstation
// 4 to master 3 with transport header th and user data seg.
func dnp3Outstation(th byte, seg []byte) []byte {
	return dnp3Frame(0x44, 3, 4, append([]byte{th}, seg...))
}

// dnp3Split cuts an application fragment into transport segments of at
// most size bytes, numbered from seq, each in its own link frame.
func dnp3Split(app []byte, size int, seq byte) [][]byte {
	var out [][]byte
	for off := 0; off < len(app); off += size {
		end := min(off+size, len(app))
		th := seq & dnp3TrSeq
		if off == 0 {
			th |= testDNP3FIR
		}
		if end == len(app) {
			th |= testDNP3FIN
		}

		out = append(out, dnp3Outstation(th, app[off:end]))
		seq++
	}
	return out
}

// testDNP3BigResponse is a response with 60 g30v1 analog inputs, 305
// bytes, then one g1v2 binary input: more than one link frame holds.
func testDNP3BigResponse(ac byte) []byte {
	app := []byte{ac, 0x81, 0x00, 0x00, 30, 1, 0x00, 0, 59}
	for i := 0; i < 60; i++ {
		app = append(app, 0x01, byte(i), 0, 0, 0)
	}
	return append(app, 1, 2, 0x00, 7, 7, 0x81)
}

// dnp3AddAll feeds frames to a and returns the fragments and errors.
func dnp3AddAll(t *testing.T, a *DNP3Assembler, frames [][]byte) ([]*DNP3Fragment, []error) {
	t.Helper()

	var frags []*DNP3Fragment
	var errs []error
	var d DNP3
	for _, frame := range frames {
		if err := d.decodeFrame(frame, gopacket.NilDecodeFeedback); err != nil {
			t.Fatalf("frame %x: %v", frame, err)
		}

		f, err := a.Add(&d)
		if f != nil {
			frags = append(frags, f)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return frags, errs
}

// Objects that cross a link frame stop the parse of the frame and
// decode once the fragment is assembled. tshark 4.7 reassembles these
// frames to the same 61 points.
func TestDNP3Assemble(t *testing.T) {
	app := testDNP3BigResponse(0xc0)
	frames := dnp3Split(app, 100, 62)
	if len(frames) != 4 {
		t.Fatalf("%d frames", len(frames))
	}

	// Frame by frame: only the first has an application layer, and its
	// one header is cut.
	var d DNP3
	if err := d.DecodeFromBytes(frames[0], gopacket.NilDecodeFeedback); err != nil {
		t.Fatal(err)
	}
	if a := d.Application; len(a.Objects) != 1 || a.Objects[0].State != DNP3HeaderTruncated || len(a.Objects[0].Objects) != 0 {
		t.Errorf("first frame alone: %+v", a.Objects)
	}

	var asm DNP3Assembler
	frags, errs := dnp3AddAll(t, &asm, frames)
	if len(frags) != 1 || len(errs) != 0 {
		t.Fatalf("fragments %d errors %v", len(frags), errs)
	}

	f := frags[0]
	if f.Source != 4 || f.Destination != 3 || f.Dir || f.Segments != 4 || !bytes.Equal(f.Data, app) || f.Err != nil {
		t.Fatalf("%+v", f)
	}

	a := f.Application
	if dnp3ObjectList(a) != "0x1e01,0x0102" || len(a.Objects[0].Objects) != 60 || len(a.Unparsed) != 0 {
		t.Fatalf("objects %q, %d points, unparsed %x", dnp3ObjectList(a), len(a.Objects[0].Objects), a.Unparsed)
	}

	// Point 21 sits astride frames 1 and 2 (bytes 100 and 200 of app).
	v, err := a.Objects[0].Value(21)
	if err != nil || v != (DNP3Analog{Flags: dnp3Fl(DNP3FlagsAnalogInput, 1), Value: 21, Format: DNP3NumInt32}) {
		t.Errorf("point 21: %+v, %v", v, err)
	}

	if len(f.Message) != 1 || f.Message[0] != a {
		t.Errorf("message %v", f.Message)
	}

	// The decoder's buffer is reused: the fragment must not alias it.
	_ = d.DecodeFromBytes(dnp3Master(0xc0, bytes.Repeat([]byte{0xff}, 200)...), gopacket.NilDecodeFeedback)
	if !bytes.Equal(f.Data, app) {
		t.Error("fragment data changed by a later decode")
	}
}

func TestDNP3AssembleErrors(t *testing.T) {
	app := testDNP3BigResponse(0xc0)
	fr := dnp3Split(app, 100, 62)
	ack := dnp3Frame(0x00, 3, 4, nil)

	tests := []struct {
		name   string
		frames [][]byte
		frags  int
		errs   []error
	}{
		{"in order, sequence wraps 63 to 0", fr, 1, nil},
		{"link control frames between", [][]byte{fr[0], ack, fr[1], ack, fr[2], fr[3]}, 1, nil},
		{"repeated segment ignored", [][]byte{fr[0], fr[1], fr[1], fr[2], fr[3]}, 1, nil},
		{"no start", fr[1:], 0, []error{ErrDNP3AsmNoStart, ErrDNP3AsmNoStart, ErrDNP3AsmNoStart}},
		{"gap", [][]byte{fr[0], fr[2], fr[3]}, 0, []error{ErrDNP3AsmSequence, ErrDNP3AsmNoStart}},
		{"reordered", [][]byte{fr[0], fr[2], fr[1], fr[3]}, 0, []error{ErrDNP3AsmSequence, ErrDNP3AsmNoStart, ErrDNP3AsmNoStart}},
		{"restart drops the fragment in progress", [][]byte{fr[0], fr[1], fr[0], fr[1], fr[2], fr[3]}, 1, nil},
		{"after an error the next fragment assembles", [][]byte{fr[1], fr[0], fr[1], fr[2], fr[3]}, 1, []error{ErrDNP3AsmNoStart}},
		{"last segment repeated", append(fr[:4:4], fr[3]), 1, []error{ErrDNP3AsmNoStart}},
	}

	for _, tc := range tests {
		var asm DNP3Assembler
		frags, errs := dnp3AddAll(t, &asm, tc.frames)
		if len(frags) != tc.frags || len(errs) != len(tc.errs) {
			t.Errorf("%s: %d fragments, errors %v", tc.name, len(frags), errs)
			continue
		}

		for i, err := range errs {
			if !errors.Is(err, tc.errs[i]) {
				t.Errorf("%s: error %d: %v, want %v", tc.name, i, err, tc.errs[i])
			}
		}

		for _, f := range frags {
			if !bytes.Equal(f.Data, app) || f.Err != nil {
				t.Errorf("%s: data %x, %v", tc.name, f.Data, f.Err)
			}
		}
	}

	if f, err := (&DNP3Assembler{}).Add(nil); f != nil || err != nil {
		t.Errorf("nil frame: %v, %v", f, err)
	}
}

// A fragment past MaxFragment is dropped before its bytes are kept.
func TestDNP3AssembleLimits(t *testing.T) {
	app := testDNP3BigResponse(0xc0)
	fr := dnp3Split(app, 100, 0)

	asm := DNP3Assembler{MaxFragment: 250}
	frags, errs := dnp3AddAll(t, &asm, fr)
	if len(frags) != 0 || len(errs) != 2 || !errors.Is(errs[0], ErrDNP3AsmTooLong) || !errors.Is(errs[1], ErrDNP3AsmNoStart) {
		t.Errorf("limit 250: %d fragments, errors %v", len(frags), errs)
	}

	asm = DNP3Assembler{MaxFragment: len(app)}
	if frags, errs = dnp3AddAll(t, &asm, fr); len(frags) != 1 || len(errs) != 0 {
		t.Errorf("limit %d: %d fragments, errors %v", len(app), len(frags), errs)
	}

	// The default: 2048 bytes pass, 2049 do not.
	for size, want := range map[int]int{DNP3MaxFragment: 1, DNP3MaxFragment + 1: 0} {
		big := append([]byte{0xc0, 0x81, 0x00, 0x00, 110, 0xff}, make([]byte, size-6)...)
		var def DNP3Assembler
		if frags, _ = dnp3AddAll(t, &def, dnp3Split(big, 249, 0)); len(frags) != want {
			t.Errorf("%d bytes: %d fragments", size, len(frags))
		}
	}

	// Streams: one per source, destination and direction, the idle
	// one dropped at the cap.
	asm = DNP3Assembler{MaxStreams: 3}
	var d DNP3
	for src := uint16(1); src <= 100; src++ {
		_ = d.decodeFrame(dnp3Frame(0x44, 3, src, append([]byte{testDNP3FIR}, app[:50]...)), gopacket.NilDecodeFeedback)
		if f, err := asm.Add(&d); f != nil || err != nil || asm.Streams() > 3 {
			t.Fatalf("source %d: %v, %v, %d streams", src, f, err, asm.Streams())
		}
	}

	// Sources 98 to 100 are kept, 97 was dropped with its fragment.
	for src, want := range map[uint16]error{100: nil, 97: ErrDNP3AsmNoStart} {
		_ = d.decodeFrame(dnp3Frame(0x44, 3, src, append([]byte{testDNP3FIN | 1}, app[50:60]...)), gopacket.NilDecodeFeedback)
		if _, err := asm.Add(&d); !errors.Is(err, want) {
			t.Errorf("source %d: %v, want %v", src, err, want)
		}
	}

	// The two directions of a link do not mix.
	asm = DNP3Assembler{}
	_ = d.decodeFrame(dnp3Frame(0x44, 3, 4, append([]byte{testDNP3FIR}, app[:50]...)), gopacket.NilDecodeFeedback)
	_, _ = asm.Add(&d)
	_ = d.decodeFrame(dnp3Frame(0xc4, 3, 4, append([]byte{testDNP3FIN | 1}, app[50:60]...)), gopacket.NilDecodeFeedback)
	if _, err := asm.Add(&d); !errors.Is(err, ErrDNP3AsmNoStart) || asm.Streams() != 2 {
		t.Errorf("other direction: %v, %d streams", err, asm.Streams())
	}
}

func TestDNP3AssembleCRC(t *testing.T) {
	fr := dnp3Split(testDNP3BigResponse(0xc0), 100, 0)
	bad := bytes.Clone(fr[1])
	bad[dnp3HeaderLen+3] ^= 0xff

	var asm DNP3Assembler
	frags, errs := dnp3AddAll(t, &asm, [][]byte{fr[0], bad, fr[2], fr[3]})
	if len(frags) != 0 || len(errs) != 3 || !errors.Is(errs[0], ErrDNP3AsmBadCRC) {
		t.Errorf("drop: %d fragments, errors %v", len(frags), errs)
	}

	asm = DNP3Assembler{CRC: DNP3CRCKeep}
	if frags, errs = dnp3AddAll(t, &asm, [][]byte{fr[0], bad, fr[2], fr[3]}); len(frags) != 1 || len(errs) != 0 {
		t.Errorf("keep: %d fragments, errors %v", len(frags), errs)
	}
}

// A frame that fails a CRC is dropped alone: the fragment in progress
// waits for a good copy, and no stream is touched.
func TestDNP3AssembleBadFrame(t *testing.T) {
	app := testDNP3BigResponse(0xc0)
	fr := dnp3Split(app, 100, 0)
	corrupt := func(i int) []byte {
		b := bytes.Clone(fr[1])
		b[i] ^= 0xff
		return b
	}

	for _, tc := range []struct {
		name string
		bad  []byte
	}{
		{"header CRC", corrupt(dnp3HeaderCRCOff)},
		{"block data", corrupt(dnp3HeaderLen + 3)},
		{"block CRC", corrupt(len(fr[1]) - 1)},
	} {
		var asm DNP3Assembler
		frags, errs := dnp3AddAll(t, &asm, [][]byte{fr[0], tc.bad, fr[1], fr[2], fr[3]})
		if len(frags) != 1 || len(errs) != 1 || !errors.Is(errs[0], ErrDNP3AsmBadCRC) {
			t.Errorf("%s, then a good copy: %d fragments, errors %v", tc.name, len(frags), errs)
			continue
		}

		if f := frags[0]; !bytes.Equal(f.Data, app) || f.Segments != 4 || f.Err != nil {
			t.Errorf("%s: %d segments, %d bytes, %v", tc.name, f.Segments, len(f.Data), f.Err)
		}
	}

	// Without a good copy the next segment is out of sequence.
	var asm DNP3Assembler
	frags, errs := dnp3AddAll(t, &asm, [][]byte{fr[0], corrupt(dnp3HeaderLen + 3), fr[2]})
	if len(frags) != 0 || len(errs) != 2 || !errors.Is(errs[1], ErrDNP3AsmSequence) {
		t.Errorf("no copy: %d fragments, errors %v", len(frags), errs)
	}

	// The stream waits for the next start of a fragment.
	_, errs = dnp3AddAll(t, &asm, [][]byte{fr[3]})
	frags, errs2 := dnp3AddAll(t, &asm, dnp3Split(app, 100, 4))
	if len(errs) != 1 || !errors.Is(errs[0], ErrDNP3AsmNoStart) || len(frags) != 1 || len(errs2) != 0 || !bytes.Equal(frags[0].Data, app) {
		t.Errorf("after the sequence error: errors %v, then %d fragments, errors %v", errs, len(frags), errs2)
	}

	// A bad frame does not refresh its stream: with two streams in
	// progress, a third evicts the one idle the longest.
	small := []byte{0xc0, 0x81, 0x00, 0x00, 1, 2, 0x00, 0, 1, 0x01, 0x81}
	y0 := dnp3Frame(0x44, 3, 5, append([]byte{testDNP3FIR}, small[:6]...))
	y1 := dnp3Frame(0x44, 3, 5, append([]byte{testDNP3FIN | 1}, small[6:]...))
	z0 := dnp3Frame(0x44, 3, 6, append([]byte{testDNP3FIR}, small[:6]...))

	asm = DNP3Assembler{MaxStreams: 2}
	frags, errs = dnp3AddAll(t, &asm, [][]byte{fr[0], y0, corrupt(dnp3HeaderLen + 3), z0, y1, fr[1]})
	if len(frags) != 1 || frags[0].Source != 5 || len(errs) != 2 || !errors.Is(errs[0], ErrDNP3AsmBadCRC) || !errors.Is(errs[1], ErrDNP3AsmNoStart) {
		t.Errorf("eviction: %d fragments, errors %v", len(frags), errs)
	}

	// A bad frame from other addresses neither takes a stream nor evicts
	// the live one.
	other := dnp3Frame(0x44, 7, 8, []byte{testDNP3FIR | testDNP3FIN, 0xc0, 0x81, 0x00, 0x00})
	other[len(other)-1] ^= 0xff

	asm = DNP3Assembler{MaxStreams: 1}
	frags, errs = dnp3AddAll(t, &asm, [][]byte{fr[0], other, fr[1], fr[2], fr[3]})
	if len(frags) != 1 || len(errs) != 1 || asm.Streams() != 1 {
		t.Errorf("other addresses: %d fragments, errors %v, %d streams", len(frags), errs, asm.Streams())
	}

	asm = DNP3Assembler{}
	if _, errs = dnp3AddAll(t, &asm, [][]byte{other}); len(errs) != 1 || asm.Streams() != 0 {
		t.Errorf("bad first frame: errors %v, %d streams", errs, asm.Streams())
	}

	// Kept, a bad frame is assembled and its repeat ignored.
	asm = DNP3Assembler{CRC: DNP3CRCKeep}
	if frags, errs = dnp3AddAll(t, &asm, [][]byte{fr[0], corrupt(len(fr[1]) - 1), fr[1], fr[2], fr[3]}); len(frags) != 1 || len(errs) != 0 {
		t.Errorf("keep: %d fragments, errors %v", len(frags), errs)
	}
}

// A response in several fragments: each decodes alone, and the last
// lists them all in order.
func TestDNP3AssembleMessage(t *testing.T) {
	// Application control: FIR 0x80, FIN 0x40, UNS 0x10, sequence.
	first := dnp3Split(testDNP3BigResponse(0x80|5), 100, 0)
	mid := dnp3Split([]byte{0x00 | 6, 0x81, 0x00, 0x00, 1, 2, 0x00, 1, 1, 0x01}, 100, 4)
	last := dnp3Split([]byte{0x40 | 7, 0x81, 0x00, 0x00, 1, 2, 0x00, 2, 2, 0x81}, 100, 5)
	uns := dnp3Split([]byte{0xd0 | 2, 0x82, 0x00, 0x00, 2, 1, 0x17, 1, 9, 0x81}, 100, 9)

	var asm DNP3Assembler
	var frames [][]byte
	frames = append(frames, first...)
	frames = append(frames, uns...)
	frames = append(frames, mid...)
	frames = append(frames, last...)

	frags, errs := dnp3AddAll(t, &asm, frames)
	if len(frags) != 4 || len(errs) != 0 {
		t.Fatalf("%d fragments, errors %v", len(frags), errs)
	}

	// The unsolicited response is a message of its own.
	for i, want := range []int{0, 1, 0, 3} {
		if frags[i].Err != nil || len(frags[i].Message) != want {
			t.Errorf("fragment %d: %v, message of %d", i, frags[i].Err, len(frags[i].Message))
		}
	}

	msg := frags[3].Message
	if msg[0] != frags[0].Application || msg[1] != frags[2].Application || msg[2] != frags[3].Application {
		t.Error("message out of order")
	}

	points := 0
	for _, a := range msg {
		for _, h := range a.Objects {
			points += len(h.Objects)
		}
	}
	if points != 63 {
		t.Errorf("%d points in the message", points)
	}

	// Without its first fragment, out of order, or past the cap, a
	// message is not listed and Err says so.
	frags, _ = dnp3AddAll(t, &DNP3Assembler{}, append(mid[:1:1], last...))
	if len(frags) != 2 || !errors.Is(frags[0].Err, ErrDNP3AsmMessage) || !errors.Is(frags[1].Err, ErrDNP3AsmMessage) || frags[1].Message != nil {
		t.Errorf("no start: %+v", frags)
	}

	frags, _ = dnp3AddAll(t, &DNP3Assembler{}, append(first[:len(first):len(first)], last...))
	if len(frags) != 2 || frags[0].Err != nil || !errors.Is(frags[1].Err, ErrDNP3AsmMessage) || frags[1].Message != nil {
		t.Errorf("gap: %+v", frags)
	}

	frames = first[:len(first):len(first)]
	frames = append(frames, mid...)
	frames = append(frames, last...)
	frags, _ = dnp3AddAll(t, &DNP3Assembler{MaxMessage: 2}, frames)
	if len(frags) != 3 || frags[1].Err != nil || !errors.Is(frags[2].Err, ErrDNP3AsmMessage) || frags[2].Message != nil {
		t.Errorf("cap: %+v", frags)
	}

	// A malformed fragment is returned with what decoded and its error.
	frags, _ = dnp3AddAll(t, &DNP3Assembler{}, dnp3Split([]byte{0xc0, 0x81, 0x00, 0x00, 30, 1, 0x00, 0, 5, 1, 2}, 100, 0))
	if len(frags) != 1 || !errors.Is(frags[0].Err, ErrDNP3ObjTruncated) || len(frags[0].Application.Objects) != 1 {
		t.Errorf("malformed: %+v", frags)
	}

	frags, _ = dnp3AddAll(t, &DNP3Assembler{}, dnp3Split([]byte{0xc0}, 100, 0))
	if len(frags) != 1 || !errors.Is(frags[0].Err, ErrDNP3AppTooShort) || frags[0].Message != nil {
		t.Errorf("short: %+v", frags)
	}
}

// The assembler returns a fragment on the frame that ends it, as tshark
// shows it. A fragment in one frame has the objects the frame decode
// shows. tshark lists 88 and 18 object headers in dnp3.pcap and
// dnp3-2.pcap; the 12 more of dnp3.pcap are in four STOP_APPL requests,
// whose objects it does not parse. In the other captures the counts
// agree. A frame that does not end a fragment has no row values.
func TestDNP3AssemblePcap(t *testing.T) {
	registerDNP3Decoders()
	for path, want := range map[string]int{
		"testdata/dnp3.pcap": 100, "testdata/dnp3-2.pcap": 18, "testdata/dnp3-dataset.pcap": 8,
		"testdata/dnp3-file-write.pcap": 6, "testdata/dnp3-auth.pcap": 4, "testdata/dnp3-read.pcap": 11,
	} {
		rows := map[int]dnp3PcapFrame{}
		for _, row := range testDNP3PcapFrames[path] {
			rows[row.frame] = row
		}

		var asm DNP3Assembler
		headers := 0
		for i, pkt := range mbReadPcap(t, path) {
			p := gopacket.NewPacket(pkt, LinkTypeEthernet, testDNP3Opts)
			for _, l := range p.Layers() {
				d, ok := l.(*DNP3)
				if !ok {
					continue
				}

				f, err := asm.Add(d)
				if err != nil || (f != nil) != d.Transport.FIN {
					t.Fatalf("%s frame %d: %v, %v", path, i+1, f, err)
				}
				row, ok := rows[i+1]
				if f == nil {
					if ok && (row.alFunc != -1 || row.iin != 0 || row.objects != "") {
						t.Errorf("%s frame %d: no fragment, want %+v", path, i+1, row)
					}
					continue
				}

				if (f.Segments == 1 && dnp3ObjectList(f.Application) != dnp3ObjectList(d.Application)) || len(f.Message) != 1 {
					t.Errorf("%s frame %d: assembled %q, frame %q, message %d", path, i+1, dnp3ObjectList(f.Application), dnp3ObjectList(d.Application), len(f.Message))
				}
				headers += len(f.Application.Objects)

				if objs, diff := testDNP3PcapDiffs[path][i+1]; diff {
					row.objects = objs
				}
				a := f.Application
				if ok && (int(a.Function) != row.alFunc || a.IIN != row.iin || dnp3ObjectList(a) != row.objects) {
					t.Errorf("%s frame %d: function %d IIN %v objects %q, want %+v", path, i+1, a.Function, a.IIN, dnp3ObjectList(a), row)
				}
			}
		}

		if headers != want {
			t.Errorf("%s: %d object headers, want %d", path, headers, want)
		}
	}
}

// A WRITE of g112v0 sent as 9 link frames in 2 TCP segments, the fifth
// frame split across them. tshark 4.4.19 counts 4 frames in the first
// segment, 5 in the second, and shows the fragment as malformed with
// objects 0x7000; this decoder leaves the header Unsized without an error.
func TestDNP3AssembleStreamPcap(t *testing.T) {
	var asm DNP3Assembler
	var stream []byte
	var frags []*DNP3Fragment
	var perSegment []int
	pkts := mbReadPcap(t, "testdata/dnp3-vto.pcap")
	for _, pkt := range pkts {
		stream = append(stream, gopacket.NewPacket(pkt, LinkTypeEthernet, gopacket.Default).Layer(LayerTypeTCP).(*TCP).Payload...)
		frames := 0
		for {
			adv, frame, err := ScanDNP3(stream, false)
			if err != nil || adv == 0 {
				break
			}
			stream = stream[adv:]
			frames++

			var d DNP3
			if err := d.DecodeFromBytes(frame, gopacket.NilDecodeFeedback); err != nil || !d.CRCValid() {
				t.Fatalf("frame %d: %v, CRC valid %v", frames, err, d.CRCValid())
			}

			// The first frame lists the header it cannot size; the
			// others continue the fragment.
			if a := d.Application; d.Transport.FIR != (a != nil) || (a != nil && (dnp3ObjectList(a) != "0x7000" || a.Objects[0].State != DNP3HeaderUnsized)) {
				t.Errorf("frame %d: transport %+v application %+v", frames, d.Transport, a)
			}

			f, err := asm.Add(&d)
			if err != nil {
				t.Fatalf("frame %d: %v", frames, err)
			}
			if f != nil {
				frags = append(frags, f)
			}
		}
		perSegment = append(perSegment, frames)
	}

	if !reflect.DeepEqual(perSegment, []int{4, 5}) || len(stream) != 0 {
		t.Fatalf("frames per segment %v, %d bytes left", perSegment, len(stream))
	}

	if len(frags) != 1 {
		t.Fatalf("%d fragments", len(frags))
	}

	f := frags[0]
	a := f.Application
	if f.Segments != 9 || f.Err != nil || a.Function != DNP3FuncWrite || dnp3ObjectList(a) != "0x7000" {
		t.Fatalf("fragment of %d segments: %v, function %v objects %s", f.Segments, f.Err, a.Function, dnp3ObjectList(a))
	}

	if h := a.Objects[0]; h.State != DNP3HeaderUnsized || h.Qualifier != 0x01 || h.Count != 65536 || len(a.Unparsed) != len(f.Data)-2 {
		t.Errorf("header %+v, %d of %d bytes unparsed", h, len(a.Unparsed), len(f.Data))
	}

	// Each segment decoded alone: the split frame is left over at the
	// end of the first and leaves the second without a start.
	registerDNP3Decoders()
	first := gopacket.NewPacket(pkts[0], LinkTypeEthernet, testDNP3Opts)
	if n := len(first.Layers()); first.ErrorLayer() != nil || n != 3+4 {
		t.Errorf("first segment alone: %d layers, error %v", n, first.ErrorLayer())
	}

	second := gopacket.NewPacket(pkts[1], LinkTypeEthernet, testDNP3Opts)
	if el := second.ErrorLayer(); el == nil || !errors.Is(el.Error(), ErrDNP3BadStart) || second.Layer(LayerTypeDNP3) != nil {
		t.Errorf("second segment alone: error %v", el)
	}
}

// Frames whose link function carries no user data are not assembled,
// though the frame decode still reads what they hold.
func TestDNP3AssembleLinkFunctions(t *testing.T) {
	// A READ with FIR and FIN set, which would restart a fragment.
	read := []byte{0xc0, 0xc0, 0x01, 0x3c, 0x01, 0x06}
	tests := []struct {
		name string
		ctl  byte
	}{
		{"undefined primary function 5", 0xc5},
		{"undefined primary function 10", 0xca},
		{"test link states", 0xf2},
		{"reset link states", 0xc0},
		{"request link status", 0xc9},
	}

	fr := dnp3Split(testDNP3BigResponse(0xc0), 100, 0)
	for _, tc := range tests {
		var d DNP3
		if err := d.DecodeFromBytes(dnp3Frame(tc.ctl, 4, 3, read), gopacket.NilDecodeFeedback); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}

		if d.Transport != (DNP3Transport{FIR: true, FIN: true}) || d.Application == nil || d.Application.Function != DNP3FuncRead {
			t.Errorf("%s: transport %+v application %+v", tc.name, d.Transport, d.Application)
		}

		var asm DNP3Assembler
		if f, err := asm.Add(&d); f != nil || err != nil || asm.Streams() != 0 {
			t.Errorf("%s: %+v, %v, %d streams", tc.name, f, err, asm.Streams())
		}

		// On the stream of a fragment, between its frames, it is passed
		// over.
		frames := [][]byte{fr[0], fr[1], dnp3Frame(tc.ctl&^0x80, 3, 4, read), fr[2], fr[3]}
		if frags, errs := dnp3AddAll(t, &asm, frames); len(frags) != 1 || len(errs) != 0 || frags[0].Segments != 4 {
			t.Errorf("%s: %d fragments, errors %v", tc.name, len(frags), errs)
		}
	}
}

// dnp3AddStream cuts stream into link frames and feeds them to a.
func dnp3AddStream(t *testing.T, a *DNP3Assembler, stream []byte) {
	var d DNP3
	for len(stream) > 0 {
		if err := d.decodeFrame(stream, gopacket.NilDecodeFeedback); err != nil {
			return
		}
		stream = d.BaseLayer.Payload

		f, _ := a.Add(&d)
		if f == nil {
			continue
		}

		if len(f.Data) > dnp3Limit(a.MaxFragment, DNP3MaxFragment) || len(f.Message) > dnp3Limit(a.MaxMessage, DNP3MaxMessage) || f.Application == nil {
			t.Fatalf("fragment of %d bytes, message of %d", len(f.Data), len(f.Message))
		}
		dnp3ExerciseApp(t, f.Application)
	}

	if a.Streams() > dnp3Limit(a.MaxStreams, DNP3MaxStreams) {
		t.Fatalf("%d streams", a.Streams())
	}
}

// testDNP3Stream is a multi-fragment response, an unsolicited response
// and a request, as one byte stream.
func testDNP3Stream() []byte {
	var out []byte
	for _, frames := range [][][]byte{
		dnp3Split(testDNP3BigResponse(0x80|5), 100, 0),
		dnp3Split([]byte{0xd0 | 2, 0x82, 0x00, 0x00, 2, 1, 0x17, 1, 9, 0x81}, 100, 9),
		dnp3Split([]byte{0x40 | 6, 0x81, 0x00, 0x00, 1, 2, 0x00, 2, 2, 0x81}, 3, 5),
		{dnp3Master(0xc0, 0xc0, 0x01, 0x3c, 0x02, 0x06)},
	} {
		for _, frame := range frames {
			out = append(out, frame...)
		}
	}
	return out
}

// A stream cut at any offset, or with any byte changed, never panics.
func TestDNP3AssembleTruncated(t *testing.T) {
	stream := testDNP3Stream()
	for n := 0; n <= len(stream); n++ {
		dnp3AddStream(t, &DNP3Assembler{}, stream[:n])
	}

	for i := range stream {
		lie := bytes.Clone(stream)
		lie[i] ^= 0xff
		dnp3AddStream(t, &DNP3Assembler{CRC: DNP3CRCKeep}, lie)
	}
}

func FuzzDNP3Assembler(f *testing.F) {
	f.Add(testDNP3Stream(), uint8(0), uint8(0), uint8(0))
	f.Add(testDNP3Stream(), uint8(200), uint8(1), uint8(2))
	for _, frame := range testDNP3Frames() {
		f.Add(frame, uint8(0), uint8(1), uint8(1))
	}

	f.Fuzz(func(t *testing.T, stream []byte, maxFrag, maxStreams, maxMsg uint8) {
		for _, crc := range []DNP3CRCPolicy{DNP3CRCDrop, DNP3CRCKeep} {
			a := DNP3Assembler{MaxFragment: int(maxFrag), MaxStreams: int(maxStreams), MaxMessage: int(maxMsg), CRC: crc}
			dnp3AddStream(t, &a, stream)
		}
	})
}
