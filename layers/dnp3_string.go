// Copyright 2026 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// String methods of the DNP3 application layer, object headers, values
// and assembled fragments, as gopacket.LayerString prints them. Each is
// one line of printable ASCII:
//
//	header    g30v1 q00 [0..1] 0:1234 Online, 1:-5 Online|OverRange
//	point     value, flags or status, @time: 1 Online|State @2004-10-11T10:16:34.018Z
//	record    {Handle=0x9 Block=2 Last=true Data="xyz"}
//
// Points and list entries are positional and leave out empty parts.
// Records print every field with its Go name, empty octets as "" and an
// empty set of flags as 0; only a time the object does not carry is
// left out.
//
// Output is bounded whatever the input: an application prints at most
// dnp3PrintHeaders headers, a header dnp3PrintObjects objects, a list in
// a value dnp3PrintObjects entries and a string or binary value
// dnp3PrintBytes octets, each with a note of what was left out. Unparsed
// bytes and the fragments of a message are counted, not printed.

// Print limits.
const (
	dnp3PrintHeaders = 32 // headers of an application
	dnp3PrintObjects = 16 // objects of a header, entries of a list
	dnp3PrintBytes   = 32 // octets of a string or binary value
)

// dnp3TimeLayout prints absolute times to the millisecond DNP3 carries.
const dnp3TimeLayout = "2006-01-02T15:04:05.000Z07:00"

// dnp3Join joins the non-empty parts with spaces.
func dnp3Join(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}

// dnp3Capped joins parts with sep and notes how many of total items were
// left out.
func dnp3Capped(parts []string, total uint64, sep string) string {
	s := strings.Join(parts, sep)
	if more := total - uint64(len(parts)); more > 0 {
		s += fmt.Sprintf(" (+%d more)", more)
	}
	return s
}

// dnp3List renders the first dnp3PrintObjects of n items in brackets.
func dnp3List(n int, item func(i int) string) string {
	parts := make([]string, min(n, dnp3PrintObjects))
	for i := range parts {
		parts[i] = item(i)
	}
	return "[" + dnp3Capped(parts, uint64(n), ", ") + "]"
}

// dnp3Cut returns the first dnp3PrintBytes of b and a note of its length
// when that leaves some out.
func dnp3Cut(b []byte) ([]byte, string) {
	if len(b) <= dnp3PrintBytes {
		return b, ""
	}
	return b[:dnp3PrintBytes], fmt.Sprintf("... (%d bytes)", len(b))
}

// dnp3Hex renders binary data as 0x and hex digits, or "" for none.
func dnp3Hex(b []byte) string {
	if len(b) == 0 {
		return `""`
	}
	b, more := dnp3Cut(b)
	return "0x" + hex.EncodeToString(b) + more
}

// dnp3Quote renders text quoted, with any control or non-ASCII octet
// escaped.
func dnp3Quote(b []byte) string {
	b, more := dnp3Cut(b)
	return strconv.QuoteToASCII(string(b)) + more
}

// dnp3Octets renders data that may be text or binary: quoted when every
// octet is printable ASCII, else in hex.
func dnp3Octets(b []byte) string {
	for _, c := range b {
		if c < ' ' || c > '~' {
			return dnp3Hex(b)
		}
	}
	return dnp3Quote(b)
}

// dnp3FormatTime renders an absolute time.
func dnp3FormatTime(t time.Time) string {
	return t.Format(dnp3TimeLayout)
}

// dnp3Stamp renders the time of a point: an absolute time, CTO+ and a
// relative one, or nothing.
func dnp3Stamp(t DNP3Timestamp) string {
	switch t.Kind {
	case DNP3TimeAbsolute:
		return dnp3FormatTime(t.Time)
	case DNP3TimeRelative:
		return "CTO+" + t.Relative.String()
	}
	return ""
}

// dnp3PointStamp renders the time of a point after an @.
func dnp3PointStamp(t DNP3Timestamp) string {
	if s := dnp3Stamp(t); s != "" {
		return "@" + s
	}
	return ""
}

// dnp3RecordFlags renders the flags of a record, 0 for none set.
func dnp3RecordFlags(f DNP3Flags) string {
	if s := f.String(); s != "" {
		return s
	}
	return "0"
}

// dnp3Num renders a value of format f: integers in full, floats in the
// shortest form that reads back the same.
func dnp3Num(v float64, f DNP3NumFormat) string {
	switch {
	case f == DNP3NumFloat32:
		return strconv.FormatFloat(v, 'g', -1, 32)
	case f != DNP3NumFloat64 && v == math.Trunc(v):
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// dnp3Bit renders a binary state.
func dnp3Bit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// dnp3GVString renders a group and variation, e.g. g30v1.
func dnp3GVString(g DNP3Group, v uint8) string {
	return fmt.Sprintf("g%dv%d", uint8(g), v)
}

// dnp3ValueString renders a value. DNP3OctetString, a byte slice, has no
// String method, so that %x and %s of it keep their meaning.
func dnp3ValueString(v DNP3Value) string {
	if o, ok := v.(DNP3OctetString); ok {
		return dnp3Octets(o)
	}
	return fmt.Sprint(v)
}

// String returns the header, its range and its objects as index:value,
// e.g. "g30v1 q00 [0..1] 0:1234 Online, 1:-5 Online|OverRange". A
// header without values prints alone, e.g. "g60v2 q06", and one that
// stopped the parse ends with its State.
func (h DNP3ObjectHeader) String() string {
	return h.format(nil)
}

// format renders the header, resolving relative times against cto when
// it is set.
func (h *DNP3ObjectHeader) format(cto *time.Time) string {
	s := dnp3Join(fmt.Sprintf("%s q%02x", dnp3GVString(h.Group, h.Variation), h.Qualifier), h.rangeString())
	if h.State != DNP3HeaderDecoded {
		return s + " (" + h.State.String() + ")"
	}

	total := uint64(len(h.Objects))
	if h.BitsPerObject != 0 {
		total = h.Count
	}
	if total == 0 {
		return s
	}

	objs := make([]string, min(total, dnp3PrintObjects))
	for i := range objs {
		objs[i] = h.object(i, cto)
	}
	return s + " " + dnp3Capped(objs, total, ", ")
}

// rangeString renders the range field: [start..stop] or n= and the
// count. It is empty when there is none or it was cut short.
func (h *DNP3ObjectHeader) rangeString() string {
	switch {
	case h.State == DNP3HeaderReserved || h.Range == DNP3RangeAll:
		return ""
	case h.State != DNP3HeaderDecoded && h.State != DNP3HeaderBadRange && h.Count == 0:
		return "" // the range field was cut short
	}

	if h.Range.IsStartStop() {
		return fmt.Sprintf("[%d..%d]", h.Start, h.Stop)
	}
	return fmt.Sprintf("n=%d", h.Count)
}

// object renders object i as index:value, the index alone for an object
// without a value, or ? and its bytes for one that does not decode.
func (h *DNP3ObjectHeader) object(i int, cto *time.Time) string {
	if h.BitsPerObject != 0 {
		idx := h.Start + uint32(i)
		if v, err := h.Value(i); err == nil {
			return fmt.Sprintf("%d:%v", idx, v)
		}
		return fmt.Sprintf("%d:?", idx)
	}

	o := h.Objects[i]
	v, err := h.Value(i)
	switch {
	case errors.Is(err, ErrDNP3NoValue):
		return strconv.FormatUint(uint64(o.Index), 10)
	case err != nil:
		return fmt.Sprintf("%d:? %s", o.Index, dnp3Hex(o.Data))
	case cto != nil:
		v = dnp3Resolved(v, *cto)
	}
	return fmt.Sprintf("%d:%s", o.Index, dnp3ValueString(v))
}

// dnp3Resolved returns v with a relative time made absolute by adding
// cto. Only binary and double-bit input events carry relative times.
func dnp3Resolved(v DNP3Value, cto time.Time) DNP3Value {
	abs := func(t DNP3Timestamp) DNP3Timestamp {
		if t.Kind != DNP3TimeRelative {
			return t
		}
		return DNP3Timestamp{Kind: DNP3TimeAbsolute, Time: cto.Add(t.Relative)}
	}

	switch p := v.(type) {
	case DNP3Binary:
		p.Time = abs(p.Time)
		return p
	case DNP3DoubleBitInput:
		p.Time = abs(p.Time)
		return p
	}
	return v
}

// String returns the application control, function, IIN of a response,
// object headers and how many bytes were left unparsed, or Short and what
// was read of a fragment too short for its header, e.g.
// "{Control=FIR|FIN Seq=3 Function=Read Objects=[g60v2 q06; g60v1 q06]}".
// Relative times resolve against the CTO that precedes their header, as
// ResolveTime does.
func (a *DNP3Application) String() string {
	if a == nil {
		return "nil"
	}

	var b strings.Builder
	b.WriteByte('{')
	if a.Short && len(a.Unparsed) < dnp3AppHeaderLen {
		b.WriteString("Short")
		if len(a.Unparsed) > 0 {
			fmt.Fprintf(&b, " Unparsed=%d bytes", len(a.Unparsed))
		}
		b.WriteByte('}')
		return b.String()
	}

	var ctl []string
	for _, c := range []struct {
		set  bool
		name string
	}{{a.Control.FIR, "FIR"}, {a.Control.FIN, "FIN"}, {a.Control.CON, "CON"}, {a.Control.UNS, "UNS"}} {
		if c.set {
			ctl = append(ctl, c.name)
		}
	}
	if len(ctl) > 0 {
		fmt.Fprintf(&b, "Control=%s ", strings.Join(ctl, "|"))
	}
	fmt.Fprintf(&b, "Seq=%d Function=%v", a.Control.Seq, a.Function)

	if a.Short {
		b.WriteString(" Short")
	} else if a.Function.IsResponse() {
		iin := a.IIN.String()
		if iin == "" {
			iin = "0"
		}
		fmt.Fprintf(&b, " IIN=%s", iin)
	}

	if len(a.Objects) > 0 {
		hdrs := make([]string, min(len(a.Objects), dnp3PrintHeaders))
		var cto *time.Time
		for i := range hdrs {
			h := &a.Objects[i]
			hdrs[i] = h.format(cto)
			if h.holdsCTO() {
				cto = nil
				if t, err := h.ctoTime(); err == nil {
					cto = &t
				}
			}
		}
		fmt.Fprintf(&b, " Objects=[%s]", dnp3Capped(hdrs, uint64(len(a.Objects)), "; "))
	}

	if len(a.Unparsed) > 0 {
		fmt.Fprintf(&b, " Unparsed=%d bytes", len(a.Unparsed))
	}
	b.WriteByte('}')
	return b.String()
}

// String returns the addresses, direction and segments of the fragment,
// how many fragments the message it ends has when more than one, its
// application and Err, e.g. "{Source=4 Destination=3 Dir=outstation
// Segments=2 Application={...}}".
func (f *DNP3Fragment) String() string {
	if f == nil {
		return "nil"
	}

	dir := "outstation"
	if f.Dir {
		dir = "master"
	}

	s := fmt.Sprintf("{Source=%d Destination=%d Dir=%s Segments=%d", f.Source, f.Destination, dir, f.Segments)
	if len(f.Message) > 1 {
		s += fmt.Sprintf(" Message=%d", len(f.Message))
	}
	s += " Application=" + f.Application.String()
	if f.Err != nil {
		s += " Err=" + f.Err.Error()
	}
	return s + "}"
}

// String returns the state, flags and time, e.g. "1 Online|State".
func (b DNP3Binary) String() string {
	return dnp3Join(dnp3Bit(b.State), b.Flags.String(), dnp3PointStamp(b.Time))
}

// String returns the state as its code and name, flags and time, e.g.
// "2 (Determined On) Online".
func (d DNP3DoubleBitInput) String() string {
	state := fmt.Sprintf("%d (%v)", uint8(d.State), d.State)
	return dnp3Join(state, d.Flags.String(), dnp3PointStamp(d.Time))
}

// String returns the value, flags and time, e.g. "42 Online".
func (c DNP3Counter) String() string {
	return dnp3Join(strconv.FormatUint(uint64(c.Value), 10), c.Flags.String(), dnp3PointStamp(c.Time))
}

// String returns the value, flags and time, e.g. "-5 Online|OverRange".
func (a DNP3Analog) String() string {
	return dnp3Join(dnp3Num(a.Value, a.Format), a.Flags.String(), dnp3PointStamp(a.Time))
}

// String returns the value, status and time, e.g. "12.5 SUCCESS".
func (a DNP3AnalogCommand) String() string {
	return dnp3Join(dnp3Num(a.Value, a.Format), a.Status.String(), dnp3PointStamp(a.Time))
}

// String returns the state, status and time, e.g. "1 SUCCESS".
func (e DNP3BinaryCommandEvent) String() string {
	return dnp3Join(dnp3Bit(e.State), e.Status.String(), dnp3PointStamp(e.Time))
}

// String returns the block fields, times in milliseconds as durations.
func (c DNP3CROB) String() string {
	on := time.Duration(c.OnTime) * time.Millisecond
	off := time.Duration(c.OffTime) * time.Millisecond
	return fmt.Sprintf("{Code=%v Count=%d OnTime=%v OffTime=%v Status=%v}", c.Code, c.Count, on, off, c.Status)
}

// String returns the time and any interval, e.g.
// "2026-11-19T12:00:00.123Z every 15 Minutes".
func (t DNP3TimeDate) String() string {
	s := dnp3FormatTime(t.Time)
	if t.Interval != 0 || t.Units != DNP3IntervalNone {
		s += fmt.Sprintf(" every %d %v", t.Interval, t.Units)
	}
	return s
}

// String returns the delay, e.g. "10s".
func (d DNP3TimeDelay) String() string {
	return d.Delay.String()
}

// String returns the data type and the value, e.g. `VSTR "ACME"` or
// "UINT 2048". Values of a type or width it cannot read print in hex.
func (a DNP3Attribute) String() string {
	var v string
	switch a.Type {
	case DNP3AttrVString:
		v = dnp3Quote(a.Data)
	case DNP3AttrUint:
		if u, err := a.Uint(); err == nil {
			v = strconv.FormatUint(u, 10)
		}
	case DNP3AttrInt:
		if i, err := a.Int(); err == nil {
			v = strconv.FormatInt(i, 10)
		}
	case DNP3AttrFloat:
		if f, err := a.Float(); err == nil {
			v = strconv.FormatFloat(f, 'g', -1, len(a.Data)*dnp3BitsPerByte)
		}
	case DNP3AttrTime:
		if t, err := a.Time(); err == nil {
			v = dnp3FormatTime(t)
		}
	case DNP3AttrUnicode:
		// Cut the wire octets, an even number, so the note counts them.
		if _, err := a.Unicode(); err == nil {
			cut, more := dnp3Cut(a.Data)
			s, _ := DNP3Attribute{Type: a.Type, Data: cut}.Unicode()
			v = strconv.QuoteToASCII(s) + more
		}
	case DNP3AttrList, DNP3AttrListExtend:
		if l, err := a.List(); err == nil {
			v = dnp3List(len(l), func(i int) string { return fmt.Sprintf("%d:%d", l[i].Variation, l[i].Properties) })
		}
	}

	if v == "" && (a.Type != DNP3AttrNone || len(a.Data) > 0) {
		v = dnp3Hex(a.Data)
	}
	return dnp3Join(a.Type.String(), v)
}

// String returns the authentication fields.
func (f DNP3FileAuth) String() string {
	return fmt.Sprintf("{AuthKey=%#x UserName=%s Password=%s}", f.AuthKey, dnp3Quote([]byte(f.UserName)), dnp3Quote([]byte(f.Password)))
}

// String returns the command fields, permissions in octal.
func (c DNP3FileCommand) String() string {
	return fmt.Sprintf("{Created=%s Permissions=%#o AuthKey=%#x Size=%d Mode=%d MaxBlock=%d RequestID=%d Name=%s}",
		dnp3FormatTime(c.Created), c.Permissions, c.AuthKey, c.Size, c.Mode, c.MaxBlock, c.RequestID, dnp3Quote([]byte(c.Name)))
}

// String returns the status fields.
func (s DNP3FileStatus) String() string {
	return fmt.Sprintf("{Handle=%#x Size=%d MaxBlock=%d RequestID=%d Status=%d Text=%s}",
		s.Handle, s.Size, s.MaxBlock, s.RequestID, s.Status, dnp3Quote(s.Text))
}

// String returns the block fields and its data.
func (t DNP3FileTransport) String() string {
	return fmt.Sprintf("{Handle=%#x Block=%d Last=%v Data=%s}", t.Handle, t.Block, t.Last, dnp3Octets(t.Data))
}

// String returns the block fields and its status.
func (s DNP3FileTransportStatus) String() string {
	return fmt.Sprintf("{Handle=%#x Block=%d Last=%v Status=%d Text=%s}", s.Handle, s.Block, s.Last, s.Status, dnp3Quote(s.Text))
}

// String returns the descriptor fields, permissions in octal.
func (d DNP3FileDescriptor) String() string {
	return fmt.Sprintf("{FileType=%d Size=%d Created=%s Permissions=%#o RequestID=%d Name=%s}",
		d.FileType, d.Size, dnp3FormatTime(d.Created), d.Permissions, d.RequestID, dnp3Quote([]byte(d.Name)))
}

// String returns the file specification quoted.
func (s DNP3FileSpec) String() string {
	return dnp3Quote([]byte(s.Name))
}

// String returns the challenge fields.
func (c DNP3AuthChallenge) String() string {
	return fmt.Sprintf("{Seq=%d User=%d MACAlgorithm=%d Reason=%d Data=%s}", c.Seq, c.User, c.MACAlgorithm, c.Reason, dnp3Hex(c.Data))
}

// String returns the reply fields.
func (r DNP3AuthReply) String() string {
	return fmt.Sprintf("{Seq=%d User=%d MAC=%s}", r.Seq, r.User, dnp3Hex(r.MAC))
}

// String returns the request fields.
func (a DNP3AuthAggressive) String() string {
	return fmt.Sprintf("{Seq=%d User=%d}", a.Seq, a.User)
}

// String returns the request fields.
func (r DNP3AuthKeyStatusReq) String() string {
	return fmt.Sprintf("{User=%d}", r.User)
}

// String returns the key status fields.
func (s DNP3AuthKeyStatus) String() string {
	return fmt.Sprintf("{Seq=%d User=%d KeyWrap=%d KeyStatus=%d MACAlgorithm=%d Challenge=%s MAC=%s}",
		s.Seq, s.User, s.KeyWrap, s.KeyStatus, s.MACAlgorithm, dnp3Hex(s.Challenge), dnp3Hex(s.MAC))
}

// String returns the key change fields.
func (c DNP3AuthKeyChange) String() string {
	return fmt.Sprintf("{Seq=%d User=%d KeyData=%s}", c.Seq, c.User, dnp3Hex(c.KeyData))
}

// String returns the error fields.
func (e DNP3AuthError) String() string {
	return fmt.Sprintf("{Seq=%d User=%d Association=%d Code=%d Time=%s Text=%s}",
		e.Seq, e.User, e.Association, e.Code, dnp3FormatTime(e.Time), dnp3Quote(e.Text))
}

// String returns the MAC in hex.
func (m DNP3AuthMAC) String() string {
	return dnp3Hex(m.MAC)
}

// String returns the file identifier fields, permissions in octal.
func (f DNP3FileID) String() string {
	return fmt.Sprintf("{FileType=%d Attributes=%d StartRecord=%d EndRecord=%d Size=%d Created=%s Permissions=%#o FileID=%d OwnerID=%d GroupID=%d Function=%d Status=%d Name=%s Data=%s}",
		f.FileType, f.Attributes, f.StartRecord, f.EndRecord, f.Size, dnp3FormatTime(f.Created), f.Permissions,
		f.FileID, f.OwnerID, f.GroupID, f.Function, f.Status, dnp3Quote([]byte(f.Name)), dnp3Octets(f.Data))
}

// String returns the objects the buffer holds and its fill, e.g.
// "g30v1 5% Overflow".
func (b DNP3BufferFill) String() string {
	s := fmt.Sprintf("%s %d%%", dnp3GVString(b.Group, b.Variation), b.Percent)
	if b.Overflow {
		s += " Overflow"
	}
	return s
}

// String returns the function code bits in hex and the headers listed as
// group, variation, qualifier and range, e.g.
// "{Functions=0x6 Headers=[g1v2 q00 7]}".
func (p DNP3DeviceProfile) String() string {
	hdrs := dnp3List(len(p.Headers), func(i int) string {
		h := p.Headers[i]
		return fmt.Sprintf("%s q%02x %d", dnp3GVString(h.Group, h.Variation), h.Qualifier, h.Range)
	})
	return fmt.Sprintf("{Functions=%#x Headers=%s}", p.Functions, hdrs)
}

// String returns the vendor, object and data.
func (o DNP3PrivateObject) String() string {
	return fmt.Sprintf("{Vendor=%s ObjectID=%d Data=%s}", dnp3Quote([]byte(o.Vendor)), o.ObjectID, dnp3Octets(o.Data))
}

// String returns the vendor, object and the quantity of each object
// type, e.g. `{Vendor="ACME" ObjectID=7 Specs=[3 g30v1]}`.
func (d DNP3PrivateDescriptor) String() string {
	specs := dnp3List(len(d.Specs), func(i int) string {
		s := d.Specs[i]
		return fmt.Sprintf("%d %s", s.Quantity, dnp3GVString(s.Group, s.Variation))
	})
	return fmt.Sprintf("{Vendor=%s ObjectID=%d Specs=%s}", dnp3Quote([]byte(d.Vendor)), d.ObjectID, specs)
}

// String returns the elements, each a record.
func (d DNP3DataSetDescriptor) String() string {
	return dnp3List(len(d.Elements), func(i int) string {
		e := d.Elements[i]
		return fmt.Sprintf("{Code=%v Type=%v MaxLength=%d Ancillary=%s}", e.Code, e.Type, e.MaxLength, dnp3Octets(e.Ancillary))
	})
}

// String returns the raw elements, e.g. `[0x05, "ok"]`.
func (s DNP3DataSet) String() string {
	return dnp3List(len(s.Elements), func(i int) string { return dnp3Octets(s.Elements[i]) })
}

// String returns the application name quoted.
func (a DNP3AppID) String() string {
	return dnp3Quote([]byte(a.Name))
}

// String returns the delay and each status code with any ancillary data,
// e.g. `{Delay=1s Statuses=[0, 2 "ok"]}`.
func (s DNP3ActivateStatus) String() string {
	statuses := dnp3List(len(s.Statuses), func(i int) string {
		st := s.Statuses[i]
		if len(st.Ancillary) == 0 {
			return strconv.Itoa(int(st.Status))
		}
		return fmt.Sprintf("%d %s", st.Status, dnp3Octets(st.Ancillary))
	})
	return fmt.Sprintf("{Delay=%v Statuses=%s}", s.Delay, statuses)
}

// String returns the decimal value, or the raw digits and "(not BCD)"
// when a digit is above 9.
func (b DNP3BCD) String() string {
	v, err := b.Uint()
	if err != nil {
		return fmt.Sprintf("0x%0*x (not BCD)", int(b.Digits), b.Raw)
	}
	return strconv.FormatUint(v, 10)
}

// String returns the statistic fields, e.g.
// "{Flags=Online Association=2 Value=77}", and Time when it has one.
func (s DNP3SecurityStat) String() string {
	out := fmt.Sprintf("{Flags=%s Association=%d Value=%d", dnp3RecordFlags(s.Flags), s.Association, s.Value)
	if t := dnp3Stamp(s.Time); t != "" {
		out += " Time=" + t
	}
	return out + "}"
}

// String returns the certificate fields.
func (c DNP3AuthUserCert) String() string {
	return fmt.Sprintf("{Method=%d CertType=%d Certificate=%s}", c.Method, c.CertType, dnp3Hex(c.Certificate))
}

// String returns the user status fields.
func (s DNP3AuthUserStatus) String() string {
	return fmt.Sprintf("{Method=%d Operation=%d Seq=%d Role=%d RoleExpiry=%d UserName=%s PublicKey=%s CertData=%s}",
		s.Method, s.Operation, s.Seq, s.Role, s.RoleExpiry, dnp3Quote([]byte(s.UserName)), dnp3Hex(s.PublicKey), dnp3Hex(s.CertData))
}

// String returns the request fields.
func (r DNP3AuthUpdateKeyReq) String() string {
	return fmt.Sprintf("{Method=%d UserName=%s Challenge=%s}", r.Method, dnp3Quote([]byte(r.UserName)), dnp3Hex(r.Challenge))
}

// String returns the reply fields.
func (r DNP3AuthUpdateKeyReply) String() string {
	return fmt.Sprintf("{Seq=%d User=%d Challenge=%s}", r.Seq, r.User, dnp3Hex(r.Challenge))
}

// String returns the update key fields.
func (k DNP3AuthUpdateKey) String() string {
	return fmt.Sprintf("{Seq=%d User=%d KeyData=%s}", k.Seq, k.User, dnp3Hex(k.KeyData))
}

// String returns the signature in hex.
func (s DNP3AuthSignature) String() string {
	return dnp3Hex(s.Signature)
}
