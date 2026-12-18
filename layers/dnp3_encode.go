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

// Encoding sizes.
const (
	dnp3MaxUserData = math.MaxUint8 - dnp3MinLength // user data of one link frame
	dnp3MaxSegment  = dnp3MaxUserData - 1           // application bytes of one transport segment
)

// Errors returned by DNP3 encoding.
var (
	ErrDNP3UserDataTooLong = errors.New("DNP3 user data longer than one link frame holds")
	ErrDNP3BadQualifier    = errors.New("DNP3 qualifier holds a reserved code or not those of its header")
	ErrDNP3ObjectSize      = errors.New("DNP3 object data does not match its header")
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

// SerializeTo prepends one link frame from Link, Transport and UserData.
// If UserData is nil, Application is encoded with AppendTo and prefixed
// with Transport. FIR/FIN are used as supplied; no segmentation is done.
// Non-nil UserData takes precedence, including an empty slice. Decoded
// object data alias UserData, so in-place edits are written; resized
// objects require AppendTo and DNP3Segment, or clearing UserData.
//
// With FixLengths, Link.Length is set from UserData; with
// ComputeChecksums, Link.CRC is recomputed. Otherwise both are preserved.
// Block CRCs are always computed. Invalid applications and oversized
// frames fail without modifying the layer or serialization buffer.
func (d *DNP3) SerializeTo(b gopacket.SerializeBuffer, opts gopacket.SerializeOptions) error {
	userData := d.UserData
	if userData == nil && d.Application != nil {
		app, err := d.Application.AppendTo(nil)
		if err != nil {
			return err
		}
		if len(app) > dnp3MaxSegment {
			return fmt.Errorf("%w: %d application bytes plus transport", ErrDNP3UserDataTooLong, len(app))
		}
		userData = append([]byte{d.Transport.octet()}, app...)
	}
	n := len(userData)
	if n > dnp3MaxUserData {
		return fmt.Errorf("%w: %d bytes", ErrDNP3UserDataTooLong, n)
	}

	out, err := b.PrependBytes(dnp3FrameLen(n))
	if err != nil {
		return err
	}

	d.Link.writeHeader(out, n, opts)

	blocks := out[dnp3HeaderLen:]
	for off := 0; off < n; off += dnp3BlockLen {
		size := min(n-off, dnp3BlockLen)
		block := blocks[:size]
		copy(block, userData[off:off+size])
		if off == 0 {
			block[0] = d.Transport.octet()
		}

		binary.LittleEndian.PutUint16(blocks[size:], DNP3CRC(block))
		blocks = blocks[size+dnp3CRCLen:]
	}
	return nil
}

func (l *DNP3Link) writeHeader(out []byte, n int, opts gopacket.SerializeOptions) {
	if opts.FixLengths {
		l.Length = uint8(dnp3MinLength + n)
	}
	out[0], out[1], out[2], out[3] = dnp3Start0, dnp3Start1, l.Length, l.control()
	binary.LittleEndian.PutUint16(out[4:], l.Destination)
	binary.LittleEndian.PutUint16(out[6:], l.Source)
	if opts.ComputeChecksums {
		l.CRC = DNP3CRC(out[:dnp3HeaderCRCOff])
	}
	binary.LittleEndian.PutUint16(out[dnp3HeaderCRCOff:], l.CRC)
}

// DNP3Segment splits app into at most 249-byte transport segments.
// Returned frames have link lengths, controls and CRCs set, seq numbered
// modulo 64, FIR on the first and FIN on the last. Primary FCV frames
// alternate FCB starting at link.FCB. Functions are not validated.
// Application and decode-only fields remain zero; empty app gives no frames.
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
		d.Link.Control = d.Link.control()

		var hdr [dnp3HeaderLen]byte
		d.Link.writeHeader(hdr[:], len(d.UserData), gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true})
		frames = append(frames, d)

		if toggle {
			link.FCB = !link.FCB
		}
	}
	return frames
}

// AppendTo appends the application header, decoded object headers and
// Unparsed unchanged. Non-decoded headers are already held in Unparsed;
// decoded headers cannot follow them. Short applications write Unparsed
// alone, which must contain a genuinely truncated application header.
//
// Prefix and Range supply qualifier codes; Qualifier may be zero or
// match them, and its reserved bit is preserved. Nonempty Objects supply
// the count and, without index prefixes, consecutive indexes (from the
// first object for start-stop, otherwise zero). Packed values use Data,
// Count and BitsPerObject with no Objects. Empty Objects, nil or not, use
// Start/Stop or Count and must not omit required values. Stop is derived
// from supplied objects or packed Count. Fields are not modified; on
// error the original b is returned with header-specific diagnostics.
func (a *DNP3Application) AppendTo(b []byte) ([]byte, error) {
	start := len(b)
	if a.Short && len(a.Unparsed) >= 2 &&
		(!DNP3AppFunc(a.Unparsed[1]).IsResponse() || len(a.Unparsed) >= 4) {
		return b, fmt.Errorf("%w: Short set but Unparsed contains a complete header (%d bytes, function %#02x)", ErrDNP3AppTooShort, len(a.Unparsed), a.Unparsed[1])
	}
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
			err = fmt.Errorf("%w: decoded header follows unparsed bytes", ErrDNP3ObjectSize)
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
			return b, fmt.Errorf("%w: stop %d in %d bytes", ErrDNP3BadRange, stop, width)
		}
		b = dnp3AppendUint(b, first, width)
		b = dnp3AppendUint(b, uint32(stop), width)
	default:
		if !dnp3Fits(count, width) {
			return b, fmt.Errorf("%w: count %d in %d bytes", ErrDNP3BadRange, count, width)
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

		perByte := uint64(dnp3BitsPerByte / h.BitsPerObject)
		want := h.Count / perByte
		if h.Count%perByte != 0 {
			want++
		}
		if uint64(len(h.Data)) != want {
			return 0, 0, fmt.Errorf("%w: %d packed objects in %d bytes", ErrDNP3ObjectSize, h.Count, len(h.Data))
		}
		return h.Count, h.Start, nil

	case len(h.Objects) > 0:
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
			return b, fmt.Errorf("%w: object %d has index %d, its place gives %d", ErrDNP3BadRange, i, o.Index, uint64(first)+uint64(i))
		}

		if err := layout.check(o.Data); err != nil {
			return b, fmt.Errorf("%w: object %d", err, i)
		}

		switch {
		case indexed:
			if !dnp3Fits(uint64(o.Index), prefix) {
				return b, fmt.Errorf("%w: index %d in %d bytes", ErrDNP3BadRange, o.Index, prefix)
			}
			b = dnp3AppendUint(b, o.Index, prefix)
		case prefix > 0:
			if !dnp3Fits(uint64(len(o.Data)), prefix) {
				return b, fmt.Errorf("%w: size %d in %d bytes", ErrDNP3ObjectSize, len(o.Data), prefix)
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
