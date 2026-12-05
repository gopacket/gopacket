// Copyright 2026 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/gopacket/gopacket"
)

// Encoding a DNP3 frame and an application fragment. SerializeTo writes
// one link frame from Link, Transport and UserData; AppendTo encodes an
// application from its fields; DNP3Segment cuts encoded application
// bytes into the link frames that carry them:
//
//	DNP3Application --AppendTo--> app bytes --DNP3Segment--> []*DNP3 --SerializeTo--> wire

// Encoding sizes.
const (
	dnp3MaxUserData = math.MaxUint8 - dnp3MinLength // user data of one link frame
	dnp3MaxSegment  = dnp3MaxUserData - 1           // application bytes of one transport segment
)

// Errors returned by DNP3 encoding.
var (
	ErrDNP3UserDataTooLong = errors.New("DNP3 user data longer than one link frame holds")
	ErrDNP3NoUserData      = errors.New("DNP3 frame has an application but no user data")
	ErrDNP3BadQualifier    = errors.New("DNP3 qualifier holds a reserved code or not those of its header")
	ErrDNP3RangeOverflow   = errors.New("DNP3 index, count or size does not fit its qualifier")
	ErrDNP3ObjectIndex     = errors.New("DNP3 object index does not follow from its range")
	ErrDNP3ObjectSize      = errors.New("DNP3 object data does not match its header")
	ErrDNP3HeaderOrder     = errors.New("DNP3 object header follows bytes left unparsed")
)

// control returns the control octet of l. The PRM bit comes from
// Function, FCB and FCV are written for a primary function and DFC for
// a secondary one, whose bit 5, reserved, is kept from Control.
func (l *DNP3Link) control() uint8 {
	ctl := uint8(l.Function) & (dnp3CtlPrm | dnp3CtlFunc)
	if l.Dir {
		ctl |= dnp3CtlDir
	}

	if l.Function.Primary() {
		if l.FCB {
			ctl |= dnp3CtlFCB
		}
		if l.FCV {
			ctl |= dnp3CtlFCV
		}
		return ctl
	}

	if l.DFC {
		ctl |= dnp3CtlFCV
	}
	return ctl | l.Control&dnp3CtlFCB
}

// octet returns the transport header octet.
func (t DNP3Transport) octet() byte {
	th := t.Seq & dnp3TrSeq
	if t.FIN {
		th |= dnp3TrFIN
	}
	if t.FIR {
		th |= dnp3TrFIR
	}
	return th
}

// octet returns the application control octet.
func (c DNP3AppControl) octet() byte {
	ac := c.Seq & dnp3AcSeq
	if c.FIR {
		ac |= dnp3AcFIR
	}
	if c.FIN {
		ac |= dnp3AcFIN
	}
	if c.CON {
		ac |= dnp3AcCON
	}
	if c.UNS {
		ac |= dnp3AcUNS
	}
	return ac
}

// SerializeTo writes the link frame: its header from Link, then UserData
// in CRC protected blocks, its first octet, the transport header, taken
// from Transport. Application is not read. The object Data of a decoded
// application are slices of UserData, so edits made in place are written
// and edits that resize an object are not: encode an edited Application
// with AppendTo and cut it into frames with DNP3Segment. A frame with an
// Application but no UserData, which no decode gives, is refused with
// ErrDNP3NoUserData. Frames are prepended, so that the DNP3 layers of a
// packet serialize in order.
//
// With FixLengths, Link.Length is set from UserData; with
// ComputeChecksums, Link.CRC is set from the header. Otherwise both are
// written as they are. Block CRCs are always computed, so a frame with a
// bad block CRC is written with a good one.
func (d *DNP3) SerializeTo(b gopacket.SerializeBuffer, opts gopacket.SerializeOptions) error {
	n := len(d.UserData)
	switch {
	case n > dnp3MaxUserData:
		return fmt.Errorf("%w: %d bytes", ErrDNP3UserDataTooLong, n)
	case n == 0 && d.Application != nil:
		return ErrDNP3NoUserData
	}

	out, err := b.PrependBytes(dnp3FrameLen(n))
	if err != nil {
		return err
	}

	if opts.FixLengths {
		d.Link.Length = uint8(dnp3MinLength + n)
	}

	out[0], out[1], out[2], out[3] = dnp3Start0, dnp3Start1, d.Link.Length, d.Link.control()
	binary.LittleEndian.PutUint16(out[4:], d.Link.Destination)
	binary.LittleEndian.PutUint16(out[6:], d.Link.Source)
	if opts.ComputeChecksums {
		d.Link.CRC = DNP3CRC(out[:dnp3HeaderCRCOff])
	}
	binary.LittleEndian.PutUint16(out[dnp3HeaderCRCOff:], d.Link.CRC)

	blocks := out[dnp3HeaderLen:]
	for off := 0; off < n; off += dnp3BlockLen {
		size := min(n-off, dnp3BlockLen)
		block := blocks[:size]
		copy(block, d.UserData[off:off+size])
		if off == 0 {
			block[0] = d.Transport.octet()
		}

		binary.LittleEndian.PutUint16(blocks[size:], DNP3CRC(block))
		blocks = blocks[size+dnp3CRCLen:]
	}
	return nil
}

// DNP3Segment cuts the application fragment app into transport segments
// of at most 249 bytes and returns one link frame for each: Link copied
// from link, with Length, Control and CRC set, so the frames serialize
// as they are; Transport numbered from seq, modulo 64, FIR on the first
// and FIN on the last; UserData the transport header and the segment.
// For a primary function with FCV set, FCB alternates from frame to
// frame, starting from link.FCB. Primary follows the function; the
// function itself is not checked. Application and the fields a decode
// fills in, such as HeaderCRCOK, are left zero. An empty app yields no
// frames.
func DNP3Segment(link DNP3Link, seq uint8, app []byte) []*DNP3 {
	link.Primary = link.Function.Primary()
	toggle := link.Primary && link.FCV

	frames := make([]*DNP3, 0, (len(app)+dnp3MaxSegment-1)/dnp3MaxSegment)
	for off := 0; off < len(app); off += dnp3MaxSegment {
		end := min(off+dnp3MaxSegment, len(app))
		th := DNP3Transport{FIR: off == 0, FIN: end == len(app), Seq: seq & dnp3TrSeq}
		seq++

		d := &DNP3{Link: link, Transport: th}
		d.UserData = append(make([]byte, 0, 1+end-off), th.octet())
		d.UserData = append(d.UserData, app[off:end]...)
		d.Link.Length = uint8(dnp3MinLength + len(d.UserData))
		d.Link.Control = d.Link.control()

		var hdr [dnp3HeaderCRCOff]byte
		hdr[0], hdr[1], hdr[2], hdr[3] = dnp3Start0, dnp3Start1, d.Link.Length, d.Link.Control
		binary.LittleEndian.PutUint16(hdr[4:], d.Link.Destination)
		binary.LittleEndian.PutUint16(hdr[6:], d.Link.Source)
		d.Link.CRC = DNP3CRC(hdr[:])
		frames = append(frames, d)

		if toggle {
			link.FCB = !link.FCB
		}
	}
	return frames
}

// AppendTo appends the application fragment to b and returns the
// extended slice: the control octet, the function, the IIN of a
// response, then each object header and its objects, then Unparsed as
// it is. A header with a State other than DNP3HeaderDecoded is not
// written: Unparsed holds its bytes. A Short application is written as
// Unparsed alone.
//
// Each header is written from Group, Variation, Prefix and Range, and
// bit 7 of Qualifier; the other bits of Qualifier must be 0 or hold the
// same codes. Its range follows its objects:
//
//   - Objects set (non-nil): one object per entry, so entries may be
//     added or removed. Objects without an index prefix are numbered by
//     their place: in a start-stop range from the Index of the first
//     entry, in a count range from 0, and their Index must match.
//   - BitsPerObject set: Count packed objects, read from Data, from
//     Start in a start-stop range. Objects must be empty.
//   - Otherwise, as in a READ request: Start and Stop, or Count, as they
//     are, with no objects.
//
// Stop is written from the objects of the first two forms, so an edit to
// it alone is not. The fields themselves are not changed. On error,
// AppendTo returns b as it was and an error naming the first header that
// cannot be written: a qualifier that does not match its codes or holds a
// reserved one, a value too wide for its qualifier, object data of the
// wrong size for its group, or an index the range cannot express.
func (a *DNP3Application) AppendTo(b []byte) ([]byte, error) {
	start := len(b)
	if !a.Short {
		b = append(b, a.Control.octet(), byte(a.Function))
		if a.Function.IsResponse() {
			b = binary.BigEndian.AppendUint16(b, uint16(a.IIN))
		}
	}

	mode := a.Function.objMode()
	stopped := a.Short
	for i := range a.Objects {
		h := &a.Objects[i]
		if h.State != DNP3HeaderDecoded {
			stopped = true
			continue
		}

		var err error
		if stopped {
			err = ErrDNP3HeaderOrder
		} else {
			b, err = h.appendTo(b, mode)
		}

		if err != nil {
			return b[:start], fmt.Errorf("%w: header %d (g%dv%d)", err, i, h.Group, h.Variation)
		}
	}
	return append(b, a.Unparsed...), nil
}

// appendTo appends the header and its objects to b.
func (h *DNP3ObjectHeader) appendTo(b []byte, mode dnp3ObjMode) ([]byte, error) {
	prefix, width := h.Prefix.Len(), h.Range.width()
	if prefix < 0 || width < 0 {
		return b, ErrDNP3BadQualifier
	}

	codes := uint8(h.Prefix)<<dnp3QualPrefixPos | uint8(h.Range)
	if q := h.Qualifier &^ dnp3QualReserved; q != 0 && q != codes {
		return b, fmt.Errorf("%w: qualifier %#02x, prefix and range codes %#02x", ErrDNP3BadQualifier, h.Qualifier, codes)
	}

	layout := h.layout(mode)
	count, first, err := h.encodedRange(layout)
	if err != nil {
		return b, err
	}

	b = append(b, byte(h.Group), h.Variation, h.Qualifier&dnp3QualReserved|codes)
	switch {
	case h.Range == DNP3RangeAll:
		if count > 0 {
			return b, fmt.Errorf("%w: %d objects in an all objects range", ErrDNP3ObjectSize, count)
		}
		return b, nil
	case h.Range.IsStartStop():
		if count == 0 {
			return b, fmt.Errorf("%w: a start-stop range of no objects", ErrDNP3BadRange)
		}

		stop := uint64(first) + count - 1
		if !dnp3Fits(stop, width) {
			return b, fmt.Errorf("%w: stop %d in %d bytes", ErrDNP3RangeOverflow, stop, width)
		}
		b = dnp3AppendUint(b, first, width)
		b = dnp3AppendUint(b, uint32(stop), width)
	default:
		if !dnp3Fits(count, width) {
			return b, fmt.Errorf("%w: count %d in %d bytes", ErrDNP3RangeOverflow, count, width)
		}
		b = dnp3AppendUint(b, uint32(count), width)
	}

	if h.BitsPerObject != 0 {
		return append(b, h.Data...), nil
	}
	return h.appendObjects(b, layout, first)
}

// encodedRange returns how many objects the header lists and the index
// of the first, checking that its objects match its layout.
func (h *DNP3ObjectHeader) encodedRange(layout dnp3ObjLayout) (uint64, uint32, error) {
	switch {
	case layout.kind == dnp3ObjPacked && len(h.Objects) > 0:
		return 0, 0, fmt.Errorf("%w: packed objects are carried in Data and Count, not Objects", ErrDNP3ObjectSize)
	case h.BitsPerObject != 0:
		if layout.kind != dnp3ObjPacked || int(h.BitsPerObject) != layout.size || len(h.Objects) > 0 {
			return 0, 0, fmt.Errorf("%w: %d bits per object", ErrDNP3ObjectSize, h.BitsPerObject)
		}

		if want := (h.Count*uint64(h.BitsPerObject) + dnp3BitsPerByte - 1) / dnp3BitsPerByte; uint64(len(h.Data)) != want {
			return 0, 0, fmt.Errorf("%w: %d packed objects in %d bytes", ErrDNP3ObjectSize, h.Count, len(h.Data))
		}
		return h.Count, h.Start, nil

	case h.Objects != nil:
		first := h.Start
		if h.Range.IsStartStop() && len(h.Objects) > 0 && (h.Prefix == DNP3PrefixNone || h.Prefix.IsSize()) {
			first = h.Objects[0].Index
		}
		return uint64(len(h.Objects)), first, nil
	}

	if len(h.Data) > 0 {
		return 0, 0, fmt.Errorf("%w: data without objects", ErrDNP3ObjectSize)
	}

	count := h.Count
	if h.Range.IsStartStop() {
		if h.Stop < h.Start {
			return 0, 0, fmt.Errorf("%w: start %d, stop %d", ErrDNP3BadRange, h.Start, h.Stop)
		}
		count = uint64(h.Stop-h.Start) + 1
	}

	// Only a request listing headers carries no bytes per object.
	if count > 0 && h.Range != DNP3RangeAll && (layout.kind != dnp3ObjIndexes || h.Prefix != DNP3PrefixNone) {
		return 0, 0, fmt.Errorf("%w: %d objects listed, none given", ErrDNP3ObjectSize, count)
	}
	return count, h.Start, nil
}

// appendObjects appends each object, its prefix then its data, checking
// it against the layout of the header.
func (h *DNP3ObjectHeader) appendObjects(b []byte, layout dnp3ObjLayout, first uint32) ([]byte, error) {
	prefix := h.Prefix.Len()
	indexed := prefix > 0 && !h.Prefix.IsSize()
	if !h.Range.IsStartStop() {
		first = 0
	}

	for i, o := range h.Objects {
		if !indexed && uint64(o.Index) != uint64(first)+uint64(i) {
			return b, fmt.Errorf("%w: object %d has index %d, its place gives %d", ErrDNP3ObjectIndex, i, o.Index, uint64(first)+uint64(i))
		}

		if err := layout.check(o.Data); err != nil {
			return b, fmt.Errorf("%w: object %d", err, i)
		}

		switch {
		case indexed:
			if !dnp3Fits(uint64(o.Index), prefix) {
				return b, fmt.Errorf("%w: index %d in %d bytes", ErrDNP3RangeOverflow, o.Index, prefix)
			}
			b = dnp3AppendUint(b, o.Index, prefix)
		case prefix > 0:
			if !dnp3Fits(uint64(len(o.Data)), prefix) {
				return b, fmt.Errorf("%w: size %d in %d bytes", ErrDNP3RangeOverflow, len(o.Data), prefix)
			}
			b = dnp3AppendUint(b, uint32(len(o.Data)), prefix)
		}
		b = append(b, o.Data...)
	}
	return b, nil
}

// check reports whether data is the value of one object of the layout.
func (l dnp3ObjLayout) check(data []byte) error {
	var ok bool
	switch l.kind {
	case dnp3ObjIndexes:
		ok = len(data) == 0
	case dnp3ObjFixed:
		ok = len(data) == l.size
	case dnp3ObjSized:
		ok = true
	case dnp3ObjAttrs:
		ok = len(data) >= dnp3AttrHeaderLen && len(data) == dnp3AttrHeaderLen+int(data[1])
	}

	if !ok {
		return fmt.Errorf("%w: %d bytes", ErrDNP3ObjectSize, len(data))
	}
	return nil
}

// dnp3Fits reports whether v fits in width bytes.
func dnp3Fits(v uint64, width int) bool {
	return width >= 4 && v <= math.MaxUint32 || v < 1<<(dnp3BitsPerByte*uint(width))
}

// dnp3AppendUint appends v little endian in width bytes: 1, 2 or 4.
func dnp3AppendUint(b []byte, v uint32, width int) []byte {
	switch width {
	case 1:
		return append(b, byte(v))
	case 2:
		return binary.LittleEndian.AppendUint16(b, uint16(v))
	case 4:
		return binary.LittleEndian.AppendUint32(b, v)
	}
	return b
}
