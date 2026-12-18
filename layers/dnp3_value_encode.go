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
	"reflect"
	"time"
)

// Errors returned when a value cannot be represented by its target header.
var (
	ErrDNP3ValueType  = errors.New("DNP3 value type or fields incompatible with header")
	ErrDNP3ValueRange = errors.New("DNP3 value not representable on wire")
)

// SetValue replaces object i, or packed point i, without changing its header,
// count or index. Group and variation determine the required type, numeric
// format, flags and timestamp. Numeric conversions must be exact; times must
// be nonnegative integral wire units. Errors leave all bytes unchanged.
//
// Equal-sized writes copy into the existing Data, preserving aliases into
// UserData for SerializeTo. Resizing replaces Objects[i].Data; use
// DNP3Application.AppendTo to rebuild the application bytes afterward.
// An unchanged Value result preserves even unmodeled padding/reserved bytes.
func (h *DNP3ObjectHeader) SetValue(i int, v DNP3Value) error {
	if h == nil {
		return ErrDNP3BadObject
	}
	if h.BitsPerObject != 0 {
		return h.setPackedValue(i, v)
	}
	if i < 0 || i >= len(h.Objects) {
		return ErrDNP3BadObject
	}
	old := h.Objects[i].Data
	prototype, err := dnp3EncodeType(h.Group, h.Variation)
	if err != nil {
		return fmt.Errorf("g%dv%d: %w", h.Group, h.Variation, err)
	}
	if reflect.TypeOf(prototype) != reflect.TypeOf(v) {
		return fmt.Errorf("g%dv%d requires %T, got %T: %w", h.Group, h.Variation, prototype, v, ErrDNP3ValueType)
	}
	// Some record layouts deliberately do not interpret offset/padding fields.
	if decoded, err := h.Value(i); err == nil && dnp3SameValue(decoded, v) {
		return nil
	}
	w := dnp3ValueWriter{old: old}
	if layout, ok := dnp3Layouts[dnp3GV(h.Group, h.Variation)]; ok {
		w.point(layout, v)
	} else {
		w.record(h.Group, h.Variation, v)
	}
	if w.err != nil {
		return fmt.Errorf("g%dv%d object %d: %w", h.Group, h.Variation, i, w.err)
	}
	if len(w.b) == 0 {
		return fmt.Errorf("empty encoded value: %w", ErrDNP3NoValue)
	}
	if len(w.b) == len(old) {
		copy(old, w.b)
	} else {
		h.Objects[i].Data = w.b
	}
	return nil
}

// dnp3EncodeType identifies supported targets without reading existing bytes:
// even an empty or truncated object may be replaced with a complete value.
func dnp3EncodeType(g DNP3Group, v uint8) (DNP3Value, error) {
	if l, ok := dnp3Layouts[dnp3GV(g, v)]; ok {
		switch l.kind {
		case dnp3KindBinary:
			return DNP3Binary{}, nil
		case dnp3KindDoubleBit:
			return DNP3DoubleBitInput{}, nil
		case dnp3KindCounter:
			return DNP3Counter{}, nil
		case dnp3KindAnalog:
			return DNP3Analog{}, nil
		case dnp3KindAnalogBlock, dnp3KindAnalogCmdEvent:
			return DNP3AnalogCommand{}, nil
		case dnp3KindBinaryCmdEvent:
			return DNP3BinaryCommandEvent{}, nil
		}
		return nil, ErrDNP3UnknownValue
	}
	switch g {
	case DNP3GroupDeviceAttributes:
		return DNP3Attribute{}, nil
	case DNP3GroupBinaryCommand:
		if v == 1 || v == 2 {
			return DNP3CROB{}, nil
		}
	case DNP3GroupTime:
		if v >= dnp3TimeAbs && v <= dnp3TimeIndexed {
			return DNP3TimeDate{}, nil
		}
	case DNP3GroupCTO:
		if v == dnp3CTOSynced || v == dnp3CTOUnsynced {
			return DNP3TimeDate{}, nil
		}
	case DNP3GroupTimeDelay:
		if v == dnp3DelayCoarse || v == dnp3DelayFine {
			return DNP3TimeDelay{}, nil
		}
	case DNP3GroupOctetString, DNP3GroupOctetStringEvent, DNP3GroupVTOutput, DNP3GroupVTEvent:
		return DNP3OctetString(nil), nil
	case DNP3GroupFile:
		switch v {
		case dnp3FileIDVar:
			return DNP3FileID{}, nil
		case dnp3FileAuthVar:
			return DNP3FileAuth{}, nil
		case dnp3FileCommandVar:
			return DNP3FileCommand{}, nil
		case dnp3FileStatusVar:
			return DNP3FileStatus{}, nil
		case dnp3FileTransportVar:
			return DNP3FileTransport{}, nil
		case dnp3FileTrStatusVar:
			return DNP3FileTransportStatus{}, nil
		case dnp3FileDescriptorVar:
			return DNP3FileDescriptor{}, nil
		case dnp3FileSpecVar:
			return DNP3FileSpec{}, nil
		}
	case DNP3GroupDeviceStorage:
		if v == 1 {
			return DNP3BufferFill{}, nil
		}
	case DNP3GroupDeviceProfile:
		if v == 1 {
			return DNP3DeviceProfile{}, nil
		}
	case DNP3GroupPrivateObject:
		switch v {
		case 1:
			return DNP3PrivateObject{}, nil
		case 2:
			return DNP3PrivateDescriptor{}, nil
		}
	case DNP3GroupDataSetPrototype:
		if v == dnp3SetContentsVar {
			return DNP3DataSetDescriptor{}, nil
		}
	case DNP3GroupDataSetDescriptor:
		switch v {
		case dnp3SetContentsVar:
			return DNP3DataSetDescriptor{}, nil
		case dnp3SetTraitsVar:
			return DNP3DataSetTraits(0), nil
		}
	case DNP3GroupDataSet, DNP3GroupDataSetEvent:
		if v == dnp3SetContentsVar {
			return DNP3DataSet{}, nil
		}
	case DNP3GroupApplication:
		if v == 1 {
			return DNP3AppID{}, nil
		}
	case DNP3GroupOperationStatus:
		if v == 1 {
			return DNP3ActivateStatus{}, nil
		}
	case DNP3GroupBCD:
		if v >= 1 && v <= 3 {
			return DNP3BCD{}, nil
		}
	case DNP3GroupAuthentication:
		switch v {
		case dnp3AuthChallengeVar:
			return DNP3AuthChallenge{}, nil
		case dnp3AuthReplyVar:
			return DNP3AuthReply{}, nil
		case dnp3AuthAggrVar:
			return DNP3AuthAggressive{}, nil
		case dnp3AuthKeyReqVar:
			return DNP3AuthKeyStatusReq{}, nil
		case dnp3AuthKeyStatVar:
			return DNP3AuthKeyStatus{}, nil
		case dnp3AuthKeyChgVar:
			return DNP3AuthKeyChange{}, nil
		case dnp3AuthErrorVar:
			return DNP3AuthError{}, nil
		case dnp3AuthMACVar, dnp3AuthUpdKeyConfVar:
			return DNP3AuthMAC{}, nil
		case dnp3AuthUserCertVar:
			return DNP3AuthUserCert{}, nil
		case dnp3AuthUserStatVar:
			return DNP3AuthUserStatus{}, nil
		case dnp3AuthUpdKeyReqVar:
			return DNP3AuthUpdateKeyReq{}, nil
		case dnp3AuthUpdKeyRepVar:
			return DNP3AuthUpdateKeyReply{}, nil
		case dnp3AuthUpdKeyVar:
			return DNP3AuthUpdateKey{}, nil
		case dnp3AuthUpdKeySigVar:
			return DNP3AuthSignature{}, nil
		}
	case DNP3GroupSecurityStat:
		if v == dnp3StatVar {
			return DNP3SecurityStat{}, nil
		}
	case DNP3GroupSecurityStatEvent:
		if v == dnp3StatVar || v == dnp3StatTimeVar {
			return DNP3SecurityStat{}, nil
		}
	}
	return nil, ErrDNP3UnknownValue
}

func dnp3SameValue(a, b DNP3Value) bool {
	// DeepEqual treats signed zeros as equal and NaNs as unequal.
	switch x := a.(type) {
	case DNP3Analog:
		y, ok := b.(DNP3Analog)
		if !ok || math.Float64bits(x.Value) != math.Float64bits(y.Value) {
			return false
		}
		x.Value, y.Value = 0, 0
		return reflect.DeepEqual(x, y)
	case DNP3AnalogCommand:
		y, ok := b.(DNP3AnalogCommand)
		if !ok || math.Float64bits(x.Value) != math.Float64bits(y.Value) {
			return false
		}
		x.Value, y.Value = 0, 0
		return reflect.DeepEqual(x, y)
	}
	return reflect.DeepEqual(a, b)
}

func (h *DNP3ObjectHeader) setPackedValue(i int, v DNP3Value) error {
	if i < 0 || uint64(i) >= h.Count {
		return ErrDNP3BadObject
	}
	bits := uint8(1)
	switch dnp3GV(h.Group, h.Variation) {
	case dnp3GV(1, 1), dnp3GV(10, 1), dnp3GV(12, 3), dnp3GV(80, 1):
	case dnp3GV(3, 1):
		bits = 2
	default:
		return ErrDNP3UnknownValue
	}
	if bits != h.BitsPerObject {
		return fmt.Errorf("packed width %d, expected %d: %w", h.BitsPerObject, bits, ErrDNP3ValueType)
	}
	var state uint8
	switch x := v.(type) {
	case DNP3Binary:
		if bits != 1 || x.Flags != (DNP3Flags{}) || x.Time != (DNP3Timestamp{}) {
			return ErrDNP3ValueType
		}
		if x.State {
			state = 1
		}
	case DNP3DoubleBitInput:
		if bits != 2 || x.Flags != (DNP3Flags{}) || x.Time != (DNP3Timestamp{}) {
			return ErrDNP3ValueType
		}
		if x.State > dnp3DoubleBitMask {
			return fmt.Errorf("double-bit state %d: %w", x.State, ErrDNP3ValueRange)
		}
		state = uint8(x.State)
	default:
		return fmt.Errorf("packed g%dv%d got %T: %w", h.Group, h.Variation, v, ErrDNP3ValueType)
	}
	// Divide before multiplying to avoid overflowing for a malicious count.
	if uint64(i)/uint64(dnp3BitsPerByte/bits) >= uint64(len(h.Data)) {
		return ErrDNP3ValueShort
	}
	offset := uint64(i) / uint64(dnp3BitsPerByte/bits)
	shift := uint8(i%int(dnp3BitsPerByte/bits)) * bits
	mask := uint8((1<<bits)-1) << shift
	h.Data[offset] = h.Data[offset]&^mask | state<<shift
	return nil
}

type dnp3ValueWriter struct {
	b, old []byte
	err    error
}

func (w *dnp3ValueWriter) fail(err error, field string) {
	if w.err == nil {
		w.err = fmt.Errorf("%s: %w", field, err)
	}
}

func (w *dnp3ValueWriter) u8(v uint8)     { w.b = append(w.b, v) }
func (w *dnp3ValueWriter) u16(v uint16)   { w.b = binary.LittleEndian.AppendUint16(w.b, v) }
func (w *dnp3ValueWriter) u32(v uint32)   { w.b = binary.LittleEndian.AppendUint32(w.b, v) }
func (w *dnp3ValueWriter) u64(v uint64)   { w.b = binary.LittleEndian.AppendUint64(w.b, v) }
func (w *dnp3ValueWriter) bytes(v []byte) { w.b = append(w.b, v...) }

func (w *dnp3ValueWriter) length(n, width int, field string) {
	max := 1<<(width*dnp3BitsPerByte) - 1
	if n < 0 || n > max {
		w.fail(ErrDNP3ValueRange, field+" length")
		return
	}
	if width == 1 {
		w.u8(uint8(n))
	} else {
		w.u16(uint16(n))
	}
}

func (w *dnp3ValueWriter) absolute(t time.Time) {
	// UnixMilli may overflow for extreme time.Time years; bound seconds first.
	const max = uint64(1)<<(dnp3TimeLen*dnp3BitsPerByte) - 1
	sec := t.Unix()
	if sec < 0 || uint64(sec) > max/1000 || t.Nanosecond()%int(time.Millisecond) != 0 {
		w.fail(ErrDNP3ValueRange, "absolute time")
		return
	}
	ms := uint64(sec)*1000 + uint64(t.Nanosecond()/int(time.Millisecond))
	if ms > max {
		w.fail(ErrDNP3ValueRange, "absolute time")
		return
	}
	for j := 0; j < dnp3TimeLen; j++ {
		w.u8(uint8(ms >> (j * dnp3BitsPerByte)))
	}
}

func (w *dnp3ValueWriter) duration(d, unit time.Duration, max uint64) uint64 {
	if d < 0 || d%unit != 0 || uint64(d/unit) > max {
		w.fail(ErrDNP3ValueRange, "duration")
		return 0
	}
	return uint64(d / unit)
}

func (w *dnp3ValueWriter) stamp(t DNP3Timestamp, kind DNP3TimeKind) {
	if t.Kind != kind || kind != DNP3TimeAbsolute && !t.Time.IsZero() ||
		kind != DNP3TimeRelative && t.Relative != 0 {
		w.fail(ErrDNP3ValueType, "timestamp fields")
		return
	}
	switch kind {
	case DNP3TimeAbsolute:
		w.absolute(t.Time)
	case DNP3TimeRelative:
		w.u16(uint16(w.duration(t.Relative, time.Millisecond, math.MaxUint16)))
	}
}

func (w *dnp3ValueWriter) flags(f DNP3Flags, family DNP3FlagFamily) uint8 {
	if f.Family != family || family == DNP3FlagsAbsent && f.Raw != 0 {
		w.fail(ErrDNP3ValueType, "flag family")
	}
	return f.Raw
}

func (w *dnp3ValueWriter) status(s DNP3ControlStatus) uint8 {
	if s > dnp3StatusMask {
		w.fail(ErrDNP3ValueRange, "control status")
	}
	// Bit 7 is unmodeled for analog controls and CROBs.
	var reserved uint8
	if len(w.old) > len(w.b) {
		reserved = w.old[len(w.b)] &^ dnp3StatusMask
	}
	return reserved | uint8(s)
}

func (w *dnp3ValueWriter) num(v float64, format, target DNP3NumFormat) {
	if format != target {
		w.fail(ErrDNP3ValueType, "numeric format")
		return
	}
	var min, max float64
	switch target {
	case DNP3NumFloat32:
		f := float32(v)
		// Preserve decoded NaN payloads, including signaling NaNs.
		if math.IsNaN(v) && len(w.old) >= len(w.b)+4 {
			raw := binary.LittleEndian.Uint32(w.old[len(w.b):])
			if math.Float64bits(float64(math.Float32frombits(raw))) == math.Float64bits(v) {
				w.u32(raw)
				return
			}
		}
		if math.Float64bits(float64(f)) != math.Float64bits(v) {
			w.fail(ErrDNP3ValueRange, "float32 precision")
			return
		}
		w.u32(math.Float32bits(f))
		return
	case DNP3NumFloat64:
		w.u64(math.Float64bits(v))
		return
	case DNP3NumInt16:
		min, max = math.MinInt16, math.MaxInt16
	case DNP3NumInt32:
		min, max = math.MinInt32, math.MaxInt32
	case DNP3NumUint8:
		max = math.MaxUint8
	case DNP3NumUint16:
		max = math.MaxUint16
	case DNP3NumUint32:
		max = math.MaxUint32
	default:
		w.fail(ErrDNP3ValueType, "numeric format")
		return
	}
	if math.IsNaN(v) || math.IsInf(v, 0) || v < min || v > max || math.Trunc(v) != v || v == 0 && math.Signbit(v) {
		w.fail(ErrDNP3ValueRange, "integer value")
		return
	}
	switch target {
	case DNP3NumInt16:
		w.u16(uint16(int16(v)))
	case DNP3NumInt32:
		w.u32(uint32(int32(v)))
	case DNP3NumUint8:
		w.u8(uint8(v))
	case DNP3NumUint16:
		w.u16(uint16(v))
	case DNP3NumUint32:
		w.u32(uint32(v))
	}
}

func (w *dnp3ValueWriter) point(l dnp3Layout, v DNP3Value) {
	var ts DNP3Timestamp
	switch x := v.(type) {
	case DNP3Binary:
		lead := w.flags(x.Flags, l.flags) &^ dnp3StateBit
		if x.State {
			lead |= dnp3StateBit
		}
		w.u8(lead)
		ts = x.Time
	case DNP3DoubleBitInput:
		lead := w.flags(x.Flags, l.flags) &^ (dnp3DoubleBitMask << dnp3DoubleBitPos)
		if x.State > dnp3DoubleBitMask {
			w.fail(ErrDNP3ValueRange, "double-bit state")
		}
		w.u8(lead | uint8(x.State)<<dnp3DoubleBitPos)
		ts = x.Time
	case DNP3Counter:
		lead := w.flags(x.Flags, l.flags)
		if l.flags != DNP3FlagsAbsent {
			w.u8(lead)
		}
		w.num(float64(x.Value), x.Format, l.num)
		ts = x.Time
	case DNP3Analog:
		lead := w.flags(x.Flags, l.flags)
		if l.flags != DNP3FlagsAbsent {
			w.u8(lead)
		}
		w.num(x.Value, x.Format, l.num)
		ts = x.Time
	case DNP3AnalogCommand:
		if l.kind == dnp3KindAnalogCmdEvent {
			w.u8(w.status(x.Status))
		}
		w.num(x.Value, x.Format, l.num)
		if l.kind == dnp3KindAnalogBlock {
			w.u8(w.status(x.Status))
		}
		ts = x.Time
	case DNP3BinaryCommandEvent:
		if x.Status > dnp3StatusMask {
			w.fail(ErrDNP3ValueRange, "control status")
		}
		lead := uint8(x.Status)
		if x.State {
			lead |= dnp3StateBit
		}
		w.u8(lead)
		ts = x.Time
	}
	w.stamp(ts, l.time)
	// Point decoders ignore trailing octets; retain them on field edits.
	if w.err == nil && len(w.old) > len(w.b) {
		w.bytes(w.old[len(w.b):])
	}
}

func (w *dnp3ValueWriter) block(block uint32, last bool) {
	if block&dnp3LastBlockBit != 0 {
		w.fail(ErrDNP3ValueRange, "file block number")
	}
	if last {
		block |= dnp3LastBlockBit
	}
	w.u32(block)
}

func (w *dnp3ValueWriter) record(g DNP3Group, variation uint8, v DNP3Value) {
	switch x := v.(type) {
	case DNP3CROB:
		w.u8(uint8(x.Code))
		w.u8(x.Count)
		w.u32(x.OnTime)
		w.u32(x.OffTime)
		w.u8(w.status(x.Status))
	case DNP3TimeDate:
		w.absolute(x.Time)
		switch {
		case g == DNP3GroupTime && variation == dnp3TimeInterval:
			if x.Units != DNP3IntervalMilliseconds {
				w.fail(ErrDNP3ValueType, "interval units")
			}
			w.u32(x.Interval)
		case g == DNP3GroupTime && variation == dnp3TimeIndexed:
			w.u32(x.Interval)
			w.u8(uint8(x.Units))
		default:
			if x.Interval != 0 || x.Units != DNP3IntervalNone {
				w.fail(ErrDNP3ValueType, "unexpected interval")
			}
		}
	case DNP3TimeDelay:
		unit := time.Millisecond
		if variation == dnp3DelayCoarse {
			unit = time.Second
		}
		w.u16(uint16(w.duration(x.Delay, unit, math.MaxUint16)))
	case DNP3OctetString:
		if len(x) != int(variation) {
			w.fail(ErrDNP3ValueRange, "octet string length differs from variation")
		}
		w.bytes(x)
	case DNP3Attribute:
		switch x.Type {
		case DNP3AttrUint, DNP3AttrInt:
			if len(x.Data) < 1 || len(x.Data) > dnp3Float64Len {
				w.fail(ErrDNP3AttrType, "integer attribute width")
			}
		case DNP3AttrFloat:
			if len(x.Data) != dnp3Float32Len && len(x.Data) != dnp3Float64Len {
				w.fail(ErrDNP3AttrType, "float attribute width")
			}
		case DNP3AttrTime:
			if len(x.Data) != dnp3TimeLen {
				w.fail(ErrDNP3AttrType, "time attribute width")
			}
		case DNP3AttrUnicode:
			if len(x.Data)%dnp3UTF16Len != 0 {
				w.fail(ErrDNP3AttrType, "Unicode attribute width")
			}
		case DNP3AttrList, DNP3AttrListExtend:
			if len(x.Data)%dnp3AttrListEntry != 0 {
				w.fail(ErrDNP3AttrType, "attribute list width")
			}
		}
		w.u8(uint8(x.Type))
		w.length(len(x.Data), 1, "attribute")
		w.bytes(x.Data)
	case DNP3FileID:
		w.length(len(x.Name), 2, "file name")
		w.u8(x.FileType)
		w.u8(x.Attributes)
		w.u16(x.StartRecord)
		w.u16(x.EndRecord)
		w.u32(x.Size)
		w.absolute(x.Created)
		w.u16(x.Permissions)
		w.u32(x.FileID)
		w.u32(x.OwnerID)
		w.u32(x.GroupID)
		w.u8(x.Function)
		w.u8(x.Status)
		w.bytes([]byte(x.Name))
		w.bytes(x.Data)
	case DNP3FileAuth:
		w.u16(12)
		w.length(len(x.UserName), 2, "user name")
		w.length(12+len(x.UserName), 2, "password offset")
		w.length(len(x.Password), 2, "password")
		w.u32(x.AuthKey)
		w.bytes([]byte(x.UserName))
		w.bytes([]byte(x.Password))
	case DNP3FileCommand:
		w.u16(26)
		w.length(len(x.Name), 2, "file name")
		w.absolute(x.Created)
		w.u16(x.Permissions)
		w.u32(x.AuthKey)
		w.u32(x.Size)
		w.u16(x.Mode)
		w.u16(x.MaxBlock)
		w.u16(x.RequestID)
		w.bytes([]byte(x.Name))
	case DNP3FileStatus:
		w.u32(x.Handle)
		w.u32(x.Size)
		w.u16(x.MaxBlock)
		w.u16(x.RequestID)
		w.u8(x.Status)
		w.bytes(x.Text)
	case DNP3FileTransport:
		w.u32(x.Handle)
		w.block(x.Block, x.Last)
		w.bytes(x.Data)
	case DNP3FileTransportStatus:
		w.u32(x.Handle)
		w.block(x.Block, x.Last)
		w.u8(x.Status)
		w.bytes(x.Text)
	case DNP3FileDescriptor:
		w.u16(20)
		w.length(len(x.Name), 2, "file name")
		w.u16(x.FileType)
		w.u32(x.Size)
		w.absolute(x.Created)
		w.u16(x.Permissions)
		w.u16(x.RequestID)
		w.bytes([]byte(x.Name))
	case DNP3FileSpec:
		w.bytes([]byte(x.Name))
	case DNP3BufferFill:
		if x.Percent > dnp3FillMask {
			w.fail(ErrDNP3ValueRange, "buffer fill percent")
		}
		fill := x.Percent
		if x.Overflow {
			fill |= dnp3OverflowBit
		}
		w.u8(fill)
		w.u8(uint8(x.Group))
		w.u8(x.Variation)
	case DNP3DeviceProfile:
		w.u64(x.Functions)
		w.length(len(x.Headers), 2, "profile headers")
		for _, h := range x.Headers {
			w.u8(uint8(h.Group))
			w.u8(h.Variation)
			w.u8(h.Qualifier)
			w.u8(h.Range)
		}
	case DNP3PrivateObject:
		if len(x.Vendor) != dnp3VendorLen {
			w.fail(ErrDNP3ValueRange, "vendor must be four octets")
		}
		w.bytes([]byte(x.Vendor))
		w.u16(x.ObjectID)
		w.length(len(x.Data), 2, "private data")
		w.bytes(x.Data)
	case DNP3PrivateDescriptor:
		if len(x.Vendor) != dnp3VendorLen {
			w.fail(ErrDNP3ValueRange, "vendor must be four octets")
		}
		w.bytes([]byte(x.Vendor))
		w.u16(x.ObjectID)
		w.length(len(x.Specs), 2, "private specifications")
		for _, s := range x.Specs {
			w.u16(s.Quantity)
			w.u8(uint8(s.Group))
			w.u8(s.Variation)
		}
	case DNP3DataSetDescriptor:
		for _, e := range x.Elements {
			w.length(dnp3DescElemMin+len(e.Ancillary), 1, "descriptor element")
			w.u8(uint8(e.Code))
			w.u8(uint8(e.Type))
			w.u8(e.MaxLength)
			w.bytes(e.Ancillary)
		}
	case DNP3DataSetTraits:
		w.u8(uint8(x))
	case DNP3DataSet:
		for _, e := range x.Elements {
			w.length(len(e), 1, "data set element")
			w.bytes(e)
		}
	case DNP3AppID:
		w.bytes([]byte(x.Name))
	case DNP3ActivateStatus:
		w.u32(uint32(w.duration(x.Delay, time.Millisecond, math.MaxUint32)))
		w.length(len(x.Statuses), 1, "statuses")
		for _, s := range x.Statuses {
			w.length(dnp3StatusElemMin+len(s.Ancillary), 1, "status")
			w.u8(s.Status)
			w.bytes(s.Ancillary)
		}
	case DNP3BCD:
		digits := uint8(4 << (variation - 1))
		if x.Digits != digits {
			w.fail(ErrDNP3ValueType, "BCD digit width")
		}
		if digits < 16 && x.Raw>>(digits*dnp3BCDNibble) != 0 {
			w.fail(ErrDNP3ValueRange, "BCD width")
		}
		// Raw is intentionally retained, including undecodable/reserved digits.
		switch variation {
		case 1:
			w.u16(uint16(x.Raw))
		case 2:
			w.u32(uint32(x.Raw))
		case 3:
			w.u64(x.Raw)
		}
	case DNP3SecurityStat:
		w.u8(w.flags(x.Flags, DNP3FlagsCounter))
		w.u16(x.Association)
		w.u32(x.Value)
		kind := DNP3TimeNone
		if g == DNP3GroupSecurityStatEvent && variation == dnp3StatTimeVar {
			kind = DNP3TimeAbsolute
		}
		w.stamp(x.Time, kind)
	case DNP3AuthChallenge:
		w.u32(x.Seq)
		w.u16(x.User)
		w.u8(x.MACAlgorithm)
		w.u8(x.Reason)
		w.bytes(x.Data)
	case DNP3AuthReply:
		w.u32(x.Seq)
		w.u16(x.User)
		w.bytes(x.MAC)
	case DNP3AuthAggressive:
		w.u32(x.Seq)
		w.u16(x.User)
	case DNP3AuthKeyStatusReq:
		w.u16(x.User)
	case DNP3AuthKeyStatus:
		w.u32(x.Seq)
		w.u16(x.User)
		w.u8(x.KeyWrap)
		w.u8(x.KeyStatus)
		w.u8(x.MACAlgorithm)
		w.length(len(x.Challenge), 2, "challenge")
		w.bytes(x.Challenge)
		w.bytes(x.MAC)
	case DNP3AuthKeyChange:
		w.u32(x.Seq)
		w.u16(x.User)
		w.bytes(x.KeyData)
	case DNP3AuthError:
		w.u32(x.Seq)
		w.u16(x.User)
		w.u16(x.Association)
		w.u8(x.Code)
		w.absolute(x.Time)
		w.bytes(x.Text)
	case DNP3AuthMAC:
		w.bytes(x.MAC)
	case DNP3AuthUserCert:
		w.u8(x.Method)
		w.u8(x.CertType)
		w.bytes(x.Certificate)
	case DNP3AuthUserStatus:
		w.u8(x.Method)
		w.u8(x.Operation)
		w.u32(x.Seq)
		w.u16(x.Role)
		w.u16(x.RoleExpiry)
		w.length(len(x.UserName), 2, "user name")
		w.length(len(x.PublicKey), 2, "public key")
		w.length(len(x.CertData), 2, "certificate")
		w.bytes([]byte(x.UserName))
		w.bytes(x.PublicKey)
		w.bytes(x.CertData)
	case DNP3AuthUpdateKeyReq:
		w.u8(x.Method)
		w.length(len(x.UserName), 2, "user name")
		w.length(len(x.Challenge), 2, "challenge")
		w.bytes([]byte(x.UserName))
		w.bytes(x.Challenge)
	case DNP3AuthUpdateKeyReply:
		w.u32(x.Seq)
		w.u16(x.User)
		w.length(len(x.Challenge), 2, "challenge")
		w.bytes(x.Challenge)
	case DNP3AuthUpdateKey:
		w.u32(x.Seq)
		w.u16(x.User)
		w.length(len(x.KeyData), 2, "key data")
		w.bytes(x.KeyData)
	case DNP3AuthSignature:
		w.bytes(x.Signature)
	default:
		w.fail(ErrDNP3UnknownValue, "value encoder")
	}
}
