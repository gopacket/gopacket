// Copyright 2026 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
)

// testDNP3Long is longer than dnp3PrintBytes.
var testDNP3Long = bytes.Repeat([]byte{0xab}, 40)

// testDNP3ValueStrings holds every value type at least once, as a
// header prints it.
var testDNP3ValueStrings = []struct {
	v    DNP3Value
	want string
}{
	{DNP3Binary{Flags: dnp3BIOn, State: true}, "1 Online|State"},
	{DNP3Binary{State: true}, "1"},
	{DNP3Binary{Flags: dnp3Fl(DNP3FlagsBinaryInput, 0x01), Time: testDNP3Rel}, "0 Online @CTO+1.011s"},
	{DNP3DoubleBitInput{Flags: dnp3Fl(DNP3FlagsDoubleBit, 0x81), State: DNP3DoubleBitOn}, "2 (Determined On) Online"},
	{DNP3DoubleBitInput{State: DNP3DoubleBitOff, Time: testDNP3Abs}, "1 (Determined Off) @2026-11-19T12:00:00.123Z"},
	{DNP3Counter{Flags: dnp3Fl(DNP3FlagsCounter, 0x41), Value: 4294967295, Format: DNP3NumUint32}, "4294967295 Online|Discontinuity"},
	{DNP3Analog{Flags: dnp3Fl(DNP3FlagsAnalogInput, 0x21), Value: -100000, Format: DNP3NumInt32}, "-100000 Online|OverRange"},
	{DNP3Analog{Value: 4294967295, Format: DNP3NumUint32}, "4294967295"},
	{DNP3Analog{Flags: dnp3AIOnline, Value: float64(float32(0.1)), Format: DNP3NumFloat32}, "0.1 Online"},
	{DNP3Analog{Value: 1e300, Format: DNP3NumFloat64, Time: testDNP3Abs}, "1e+300 @2026-11-19T12:00:00.123Z"},
	{DNP3Analog{Value: math.NaN(), Format: DNP3NumFloat64}, "NaN"},
	{DNP3Analog{Value: math.Inf(-1), Format: DNP3NumFloat32}, "-Inf"},
	{DNP3AnalogCommand{Value: -5, Format: DNP3NumInt16, Status: DNP3StatusLocal}, "-5 LOCAL"},
	{DNP3BinaryCommandEvent{State: true, Status: DNP3StatusTimeout, Time: testDNP3Abs}, "1 TIMEOUT @2026-11-19T12:00:00.123Z"},
	{DNP3CROB{Code: 0x41, Count: 1, OnTime: 1000, OffTime: 500}, "{Code=PULSE_ON|CLOSE Count=1 OnTime=1s OffTime=500ms Status=SUCCESS}"},
	{DNP3TimeDate{Time: testDNP3Time}, "2026-11-19T12:00:00.123Z"},
	{DNP3TimeDate{Time: testDNP3Time, Interval: 15, Units: DNP3IntervalMinutes}, "2026-11-19T12:00:00.123Z every 15 Minutes"},
	{DNP3TimeDelay{Delay: 10 * time.Second}, "10s"},
	{DNP3OctetString("abc"), `"abc"`},
	{DNP3OctetString("a\nb"), "0x610a62"},
	{DNP3OctetString(testDNP3Long), "0x" + strings.Repeat("ab", 32) + "... (40 bytes)"},
	{DNP3OctetString(strings.Repeat("x", 33)), `"` + strings.Repeat("x", 32) + `"... (33 bytes)`},
	{DNP3OctetString{}, `""`},
	{DNP3Attribute{Type: DNP3AttrVString, Data: []byte("ACME\x00")}, `VSTR "ACME\x00"`},
	{DNP3Attribute{Type: DNP3AttrUint, Data: dnp3LE16(2048)}, "UINT 2048"},
	{DNP3Attribute{Type: DNP3AttrInt, Data: []byte{0xff}}, "INT -1"},
	{DNP3Attribute{Type: DNP3AttrFloat, Data: dnp3LEF32(0.1)}, "FLT 0.1"},
	{DNP3Attribute{Type: DNP3AttrTime, Data: dnp3T(testDNP3Time)}, "TIME 2026-11-19T12:00:00.123Z"},
	{DNP3Attribute{Type: DNP3AttrUnicode, Data: []byte{'h', 0, 0xe9, 0}}, `UNCD "h\u00e9"`},
	{DNP3Attribute{Type: DNP3AttrUnicode, Data: bytes.Repeat([]byte{'a', 0}, 20)}, `UNCD "` + strings.Repeat("a", 16) + `"... (40 bytes)`},
	{DNP3Attribute{Type: DNP3AttrOctets}, `OSTR ""`},
	{DNP3Attribute{Type: DNP3AttrList, Data: []byte{240, 0, 252, 1}}, "U8BS8LIST [240:0, 252:1]"},
	{DNP3Attribute{Type: DNP3AttrOctets, Data: []byte{1, 2}}, "OSTR 0x0102"},
	{DNP3Attribute{Type: DNP3AttrUint, Data: make([]byte, 9)}, "UINT 0x000000000000000000"},
	{DNP3Attribute{Type: DNP3AttrNone}, "NONE"},
	{DNP3Attribute{Type: 99, Data: []byte{7}}, "Reserved(99) 0x07"},
	{DNP3FileAuth{AuthKey: 0x0a0b0c0d, UserName: "me", Password: "pwd"}, `{AuthKey=0xa0b0c0d UserName="me" Password="pwd"}`},
	{DNP3FileCommand{Created: testDNP3Time, Permissions: 0x01a4, AuthKey: 1, Size: 1024, Mode: 1, MaxBlock: 512, RequestID: 7, Name: "a.b"},
		`{Created=2026-11-19T12:00:00.123Z Permissions=0644 AuthKey=0x1 Size=1024 Mode=1 MaxBlock=512 RequestID=7 Name="a.b"}`},
	{DNP3FileStatus{Handle: 9, Size: 1024, MaxBlock: 512, RequestID: 7, Text: []byte("ok")}, `{Handle=0x9 Size=1024 MaxBlock=512 RequestID=7 Status=0 Text="ok"}`},
	{DNP3FileTransport{Handle: 9, Block: 2, Last: true, Data: []byte("xyz")}, `{Handle=0x9 Block=2 Last=true Data="xyz"}`},
	{DNP3FileTransport{Handle: 9, Data: testDNP3Long}, "{Handle=0x9 Block=0 Last=false Data=0x" + strings.Repeat("ab", 32) + "... (40 bytes)}"},
	{DNP3FileTransportStatus{Handle: 9, Block: 5, Status: 3}, `{Handle=0x9 Block=5 Last=false Status=3 Text=""}`},
	{DNP3FileDescriptor{FileType: 1, Size: 99, Created: testDNP3Time, Permissions: 0x1ff, RequestID: 2, Name: "f"},
		`{FileType=1 Size=99 Created=2026-11-19T12:00:00.123Z Permissions=0777 RequestID=2 Name="f"}`},
	{DNP3FileSpec{Name: "/tmp/x"}, `"/tmp/x"`},
	{DNP3AuthChallenge{Seq: 1, User: 1, MACAlgorithm: 4, Reason: 1, Data: []byte{0xde, 0xad}}, "{Seq=1 User=1 MACAlgorithm=4 Reason=1 Data=0xdead}"},
	{DNP3AuthReply{Seq: 1, User: 1, MAC: []byte{1, 2}}, "{Seq=1 User=1 MAC=0x0102}"},
	{DNP3AuthAggressive{Seq: 2, User: 1}, "{Seq=2 User=1}"},
	{DNP3AuthKeyStatusReq{User: 3}, "{User=3}"},
	{DNP3AuthKeyStatus{Seq: 5, User: 1, KeyWrap: 1, KeyStatus: 1, MACAlgorithm: 4, Challenge: []byte{1}, MAC: []byte{9}},
		"{Seq=5 User=1 KeyWrap=1 KeyStatus=1 MACAlgorithm=4 Challenge=0x01 MAC=0x09}"},
	{DNP3AuthKeyChange{Seq: 5, User: 1, KeyData: []byte{7}}, "{Seq=5 User=1 KeyData=0x07}"},
	{DNP3AuthError{Seq: 1, User: 1, Association: 2, Code: 1, Time: testDNP3Time, Text: []byte("bad")},
		`{Seq=1 User=1 Association=2 Code=1 Time=2026-11-19T12:00:00.123Z Text="bad"}`},
	{DNP3AuthMAC{MAC: []byte{1, 2, 3, 4}}, "0x01020304"},
	{DNP3FileID{FileType: 1, Size: 5, Created: testDNP3Time, Permissions: 0x1ff, FileID: 6, Name: "f", Data: []byte{2, 0, 9, 9}},
		`{FileType=1 Attributes=0 StartRecord=0 EndRecord=0 Size=5 Created=2026-11-19T12:00:00.123Z Permissions=0777 FileID=6 OwnerID=0 GroupID=0 Function=0 Status=0 Name="f" Data=0x02000909}`},
	{DNP3BufferFill{Overflow: true, Percent: 5, Group: 30, Variation: 1}, "g30v1 5% Overflow"},
	{DNP3BufferFill{Percent: 100, Group: 2, Variation: 3}, "g2v3 100%"},
	{DNP3DeviceProfile{Functions: 1<<32 | 0x06, Headers: []DNP3ProfileHeader{{1, 2, 0x00, 7}, {30, 1, 0x01, 0}}},
		"{Functions=0x100000006 Headers=[g1v2 q00 7, g30v1 q01 0]}"},
	{DNP3PrivateObject{Vendor: "ACME", ObjectID: 7, Data: []byte{1, 2}}, `{Vendor="ACME" ObjectID=7 Data=0x0102}`},
	{DNP3PrivateDescriptor{Vendor: "ACME", ObjectID: 7, Specs: []DNP3PrivateSpec{{3, 30, 1}, {1, 1, 2}}}, `{Vendor="ACME" ObjectID=7 Specs=[3 g30v1, 1 g1v2]}`},
	{DNP3DataSetDescriptor{Elements: []DNP3DescriptorElement{
		{Code: DNP3DescriptorName, Type: DNP3AttrVString, Ancillary: []byte("ABC")},
		{Code: DNP3DescriptorDataElement, Type: DNP3AttrUint, MaxLength: 4}}}, `[{Code=NAME Type=VSTR MaxLength=0 Ancillary="ABC"}, {Code=DAEL Type=UINT MaxLength=4 Ancillary=""}]`},
	{DNP3DataSetTraits(0x2d), "RD|ST|EV|Reserved(0x20)"},
	{DNP3DataSet{Elements: [][]byte{{5}, []byte("ok"), {}}}, `[0x05, "ok", ""]`},
	{DNP3DataSet{Elements: make([][]byte, 20)}, `["", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "" (+4 more)]`},
	{DNP3AppID{Name: "app"}, `"app"`},
	{DNP3ActivateStatus{Delay: time.Second, Statuses: []DNP3OperationStatus{{0, nil}, {2, []byte("ok")}}}, `{Delay=1s Statuses=[0, 2 "ok"]}`},
	{DNP3BCD{Raw: 0x1234, Digits: 4}, "1234"},
	{DNP3BCD{Raw: 0x00ab, Digits: 4}, "0x00ab (not BCD)"},
	{DNP3SecurityStat{Flags: dnp3Fl(DNP3FlagsCounter, 1), Association: 2, Value: 77, Time: testDNP3Abs}, "{Flags=Online Association=2 Value=77 Time=2026-11-19T12:00:00.123Z}"},
	{DNP3SecurityStat{Flags: dnp3Fl(DNP3FlagsCounter, 0), Association: 2, Value: 77}, "{Flags=0 Association=2 Value=77}"},
	{DNP3AuthUserCert{Method: 1, CertType: 2, Certificate: []byte{0x30, 0x82}}, "{Method=1 CertType=2 Certificate=0x3082}"},
	{DNP3AuthUserStatus{Method: 1, Operation: 2, Seq: 3, Role: 4, RoleExpiry: 5, UserName: "ab", PublicKey: []byte{9}},
		`{Method=1 Operation=2 Seq=3 Role=4 RoleExpiry=5 UserName="ab" PublicKey=0x09 CertData=""}`},
	{DNP3AuthUpdateKeyReq{Method: 1, UserName: "ab", Challenge: []byte{1, 2}}, `{Method=1 UserName="ab" Challenge=0x0102}`},
	{DNP3AuthUpdateKeyReply{Seq: 1, User: 2, Challenge: []byte{1, 2}}, "{Seq=1 User=2 Challenge=0x0102}"},
	{DNP3AuthUpdateKey{Seq: 1, User: 2, KeyData: []byte{1, 2}}, "{Seq=1 User=2 KeyData=0x0102}"},
	{DNP3AuthSignature{Signature: []byte{1, 2, 3}}, "0x010203"},
	{DNP3AuthSignature{}, `""`},
}

func TestDNP3ValueTypeStrings(t *testing.T) {
	for _, tc := range testDNP3ValueStrings {
		if got := dnp3ValueString(tc.v); got != tc.want {
			t.Errorf("%T: got %s, want %s", tc.v, got, tc.want)
		}
	}

	// A byte slice type keeps the fmt verbs of a byte slice.
	if got := fmt.Sprintf("%x %s", DNP3OctetString("abc"), DNP3OctetString("abc")); got != "616263 abc" {
		t.Errorf("DNP3OctetString verbs: %s", got)
	}
}

// testDNP3NoString lists the value types without a String method.
var testDNP3NoString = map[string]bool{
	// A byte slice: String would change what %x and %s print for it.
	"DNP3OctetString": true,
}

// Every type with a dnp3Value method, so every DNP3Value, has a String
// method unless testDNP3NoString lists it.
func TestDNP3ValueTypesHaveString(t *testing.T) {
	paths, err := filepath.Glob("dnp3*.go")
	if err != nil {
		t.Fatal(err)
	}

	values := map[string]bool{}
	stringers := map[string]bool{}
	fset := token.NewFileSet()
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}

		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil {
				continue
			}

			recv := fn.Recv.List[0].Type
			if star, ok := recv.(*ast.StarExpr); ok {
				recv = star.X
			}
			name := recv.(*ast.Ident).Name

			switch fn.Name.Name {
			case "dnp3Value":
				values[name] = true
			case "String":
				stringers[name] = true
			}
		}
	}

	if len(values) == 0 {
		t.Fatal("no DNP3Value types found")
	}

	for name := range values {
		switch {
		case !stringers[name] && !testDNP3NoString[name]:
			t.Errorf("%s has no String method", name)
		case stringers[name] && testDNP3NoString[name]:
			t.Errorf("%s has a String method but testDNP3NoString lists it", name)
		}
	}
}

func TestDNP3HeaderStrings(t *testing.T) {
	tests := []struct {
		name string
		app  []byte
		want string
	}{
		{"range", []byte{0xc0, 0x81, 0x00, 0x00, 30, 1, 0x00, 0, 2, 0x01, 0xd2, 0x04, 0, 0, 0x21, 0xfb, 0xff, 0xff, 0xff, 0x01, 7, 0, 0, 0},
			"g30v1 q00 [0..2] 0:1234 Online, 1:-5 Online|OverRange, 2:7 Online"},
		{"packed", []byte{0xc0, 0x81, 0x00, 0x00, 1, 1, 0x00, 3, 12, 0x05, 0x0f},
			"g1v1 q00 [3..12] 3:1, 4:0, 5:1, 6:0, 7:0, 8:0, 9:0, 10:0, 11:1, 12:1"},
		{"capped", append([]byte{0xc0, 0x81, 0x00, 0x00, 1, 1, 0x01, 0, 0, 199, 0}, bytes.Repeat([]byte{0x55}, 25)...),
			"g1v1 q01 [0..199] 0:1, 1:0, 2:1, 3:0, 4:1, 5:0, 6:1, 7:0, 8:1, 9:0, 10:1, 11:0, 12:1, 13:0, 14:1, 15:0 (+184 more)"},
		{"index prefixed", []byte{0xc0, 0x81, 0x00, 0x00, 2, 1, 0x28, 2, 0, 9, 0, 0x81, 0x10, 0x27, 0x01},
			"g2v1 q28 n=2 9:1 Online|State, 10000:0 Online"},
		{"size prefixed", dnp3Cat(0xc0, 0x81, 0x00, 0x00, 70, 8, 0x5b, 1, dnp3LE16(6), "/tmp/x"),
			`g70v8 q5b n=1 0:"/tmp/x"`},
		{"value cut short", []byte{0xc0, 0x81, 0x00, 0x00, 70, 5, 0x5b, 0x02, 0x03, 0x00, 1, 2, 3, 0x01, 0x00, 9},
			"g70v5 q5b n=2 0:? 0x010203, 1:? 0x09"},
		{"no value decoder", []byte{0xc0, 0x81, 0x00, 0x00, 86, 3, 0x5b, 0x01, 0x02, 0x00, 1, 2},
			"g86v3 q5b n=1 0:? 0x0102"},
		{"octet strings", []byte{0xc0, 0x81, 0x00, 0x00, 110, 2, 0x00, 0, 1, 'o', 'k', 0, 0xff}, `g110v2 q00 [0..1] 0:"ok", 1:0x00ff`},
		{"double-bit packed", []byte{0xc0, 0x81, 0x00, 0x00, 3, 1, 0x00, 0, 1, 0x09}, "g3v1 q00 [0..1] 0:1 (Determined Off), 1:2 (Determined On)"},
		{"header only", []byte{0xc0, 0x01, 60, 2, 0x06}, "g60v2 q06"},
		{"read range", []byte{0xc0, 0x01, 1, 2, 0x00, 0, 9}, "g1v2 q00 [0..9]"},
		{"read index list", []byte{0xc0, 0x01, 30, 1, 0x17, 0x02, 0x05, 0x09}, "g30v1 q17 n=2 5, 9"},
		{"reserved qualifier", []byte{0xc0, 0x81, 0x00, 0x00, 30, 2, 0x0a, 0x00}, "g30v2 q0a (Reserved Qualifier)"},
		{"unsized", []byte{0xc0, 0x81, 0x00, 0x00, 30, 99, 0x00, 0x02, 0x04, 0xaa}, "g30v99 q00 [2..4] (Unsized Objects)"},
		{"truncated objects", []byte{0xc0, 0x81, 0x00, 0x00, 30, 1, 0x07, 3, 1, 2, 0, 0, 0}, "g30v1 q07 n=3 (Truncated)"},
		{"truncated range", []byte{0xc0, 0x81, 0x00, 0x00, 30, 1, 0x01, 3}, "g30v1 q01 (Truncated)"},
		{"bad range", []byte{0xc0, 0x81, 0x00, 0x00, 30, 1, 0x00, 5, 4}, "g30v1 q00 [5..4] (Bad Range)"},
	}

	for _, tc := range tests {
		a, _ := dnp3App(t, tc.app...)
		if len(a.Objects) != 1 {
			t.Errorf("%s: %d headers", tc.name, len(a.Objects))
			continue
		}

		if got := a.Objects[0].String(); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, got, tc.want)
		}
	}

	// 65535 packed points claimed print no more than the cap.
	h := DNP3ObjectHeader{Group: 1, Variation: 1, Qualifier: 0x01, Range: DNP3RangeStartStop2, Stop: 65534, Count: 65535, BitsPerObject: 1, Data: make([]byte, 8192)}
	if got := h.String(); !strings.HasSuffix(got, ", 15:0 (+65519 more)") || len(got) > 200 {
		t.Errorf("hostile header: %s", got)
	}

	// Packed points past Data, as only a hand-built header has, print ?.
	h.Data = h.Data[:1]
	if got := h.String(); !strings.Contains(got, "7:0, 8:?, 9:?") {
		t.Errorf("packed past data: %s", got)
	}
}

func TestDNP3ApplicationStrings(t *testing.T) {
	tests := []struct {
		name string
		app  []byte
		want string
	}{
		{"request", []byte{0xc3, 0x01, 60, 2, 0x06, 60, 3, 0x06, 60, 4, 0x06},
			"{Control=FIR|FIN Seq=3 Function=Read Objects=[g60v2 q06; g60v3 q06; g60v4 q06]}"},
		{"response", dnp3Cat(0x45, 0x81, 0x90, 0x02, 50, 1, 0x07, 1, dnp3T(testDNP3Time)),
			"{Control=FIN Seq=5 Function=Response IIN=NeedTime|DeviceRestart|ObjectUnknown Objects=[g50v1 q07 n=1 0:2026-11-19T12:00:00.123Z]}"},
		{"no IIN bits", []byte{0x00, 0x81, 0x00, 0x00}, "{Seq=0 Function=Response IIN=0}"},
		{"unparsed", []byte{0xd1, 0x82, 0x00, 0x00, 30, 4, 0x07, 1, 5, 0, 30, 2, 0x0a, 0x00},
			"{Control=FIR|FIN|UNS Seq=1 Function=Unsolicited Response IIN=0 Objects=[g30v4 q07 n=1 0:5; g30v2 q0a (Reserved Qualifier)] Unparsed=4 bytes}"},

		// Relative times resolve against the CTO before their header.
		{"relative time", dnp3Cat(0xf0, 0x82, 0x00, 0x00, 51, 1, 0x07, 1, dnp3T(testDNP3Time), 2, 3, 0x17, 1, 4, 0x81, dnp3LE16(1011)),
			"{Control=FIR|FIN|CON|UNS Seq=0 Function=Unsolicited Response IIN=0 Objects=[g51v1 q07 n=1 0:2026-11-19T12:00:00.123Z; g2v3 q17 n=1 4:1 Online|State @2026-11-19T12:00:01.134Z]}"},
		{"no CTO", dnp3Cat(0xf0, 0x82, 0x00, 0x00, 2, 3, 0x17, 1, 4, 0x81, dnp3LE16(1011)),
			"{Control=FIR|FIN|CON|UNS Seq=0 Function=Unsolicited Response IIN=0 Objects=[g2v3 q17 n=1 4:1 Online|State @CTO+1.011s]}"},

		// A fragment too short for its header prints what it read.
		{"empty", nil, "{Short}"},
		{"control octet only", []byte{0xc0}, "{Short Unparsed=1 bytes}"},
		{"IIN cut", []byte{0xc2, 0x81, 0x00}, "{Control=FIR|FIN Seq=2 Function=Response Short Unparsed=3 bytes}"},
	}

	for _, tc := range tests {
		a, _ := dnp3App(t, tc.app...)
		if got := a.String(); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, got, tc.want)
		}
	}

	// 100000 headers print the first dnp3PrintHeaders, quickly.
	empty := DNP3ObjectHeader{Group: DNP3GroupBinaryInputEvent, Variation: 3, Qualifier: 0x06, Range: DNP3RangeAll}
	a := &DNP3Application{Function: DNP3FuncResponse, Objects: make([]DNP3ObjectHeader, 100000)}
	for i := range a.Objects {
		a.Objects[i] = empty
	}

	start := time.Now()
	got := a.String()
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Errorf("100000 headers took %v", elapsed)
	}
	want := "{Seq=0 Function=Response IIN=0 Objects=[" + strings.Repeat("g2v3 q06; ", dnp3PrintHeaders-1) + "g2v3 q06 (+99968 more)]}"
	if got != want {
		t.Errorf("100000 headers:\n got %s\nwant %s", got, want)
	}
}

func TestDNP3FragmentStrings(t *testing.T) {
	tests := []struct {
		name   string
		frames [][]byte
		want   string
	}{
		{"assembled", dnp3Split(testDNP3BigResponse(0xc0), 100, 62),
			"{Source=4 Destination=3 Dir=outstation Segments=4 Application={Control=FIR|FIN Seq=0 Function=Response IIN=0 Objects=[" +
				"g30v1 q00 [0..59] 0:0 Online, 1:1 Online, 2:2 Online, 3:3 Online, 4:4 Online, 5:5 Online, 6:6 Online, 7:7 Online, " +
				"8:8 Online, 9:9 Online, 10:10 Online, 11:11 Online, 12:12 Online, 13:13 Online, 14:14 Online, 15:15 Online (+44 more); " +
				"g1v2 q00 [7..7] 7:1 Online|State]}}"},
		{"unparsed", [][]byte{dnp3Master(0xc0, 0xc2, 0x01, 60, 1, 0x06, 60, 4, 0xed)},
			"{Source=3 Destination=4 Dir=master Segments=1 Application={Control=FIR|FIN Seq=2 Function=Read Objects=[g60v1 q06; g60v4 qed (Reserved Qualifier)] Unparsed=3 bytes}}"},
		{"error", dnp3Split([]byte{0xc0, 0x81, 0x00, 0x00, 30, 1, 0x00, 0, 5, 1, 2}, 100, 0),
			"{Source=4 Destination=3 Dir=outstation Segments=1 Application={Control=FIR|FIN Seq=0 Function=Response IIN=0 Objects=[g30v1 q00 [0..5] (Truncated)] Unparsed=7 bytes} Err=DNP3 object header or data cut short}"},
		{"message", append(dnp3Split([]byte{0x80, 0x81, 0x00, 0x00}, 100, 0), dnp3Split([]byte{0x41, 0x81, 0x00, 0x00}, 100, 1)...),
			"{Source=4 Destination=3 Dir=outstation Segments=1 Message=2 Application={Control=FIN Seq=1 Function=Response IIN=0}}"},
	}

	for _, tc := range tests {
		frags, errs := dnp3AddAll(t, &DNP3Assembler{}, tc.frames)
		if len(frags) == 0 || len(errs) != 0 {
			t.Errorf("%s: %d fragments, errors %v", tc.name, len(frags), errs)
			continue
		}

		if got := frags[len(frags)-1].String(); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, got, tc.want)
		}
	}
}

// testDNP3LayerStrings is gopacket.LayerString of frames of the test
// captures: the reflective form of DNP3 around the String of its
// application.
var testDNP3LayerStrings = []struct {
	path  string
	frame int
	want  string
}{
	{"testdata/dnp3.pcap", 40, "DNP3\t{Contents=[..91..] Payload=[] Link={ Length=76 Control=68 Dir=false Primary=true FCB=false FCV=false DFC=false Function=Unconfirmed User Data Destination=3 Source=4 CRC=27608} LinkIssues= HeaderCRCOK=true BadBlocks=0 UserData=[..71..] Transport={ FIN=true FIR=true Seq=12} " +
		"Application={Control=FIR|FIN|CON|UNS Seq=3 Function=Unsolicited Response IIN=0 Objects=[g51v1 q07 n=1 0:2004-10-11T10:16:34.018Z; " +
		"g2v3 q28 n=5 0:0 Online @2004-10-11T10:16:34.018Z, 1:1 Online|State @2004-10-11T10:16:34.018Z, 2:1 Online|State @2004-10-11T10:16:34.018Z, 0:1 Online|State @2004-10-11T10:16:35.029Z, 1:0 Online @2004-10-11T10:16:35.029Z; " +
		"g32v1 q28 n=3 0:0 Online, 1:0 Online, 2:0 Online]}}"},
	{"testdata/dnp3.pcap", 91, "DNP3\t{Contents=[..93..] Payload=[] Link={ Length=78 Control=68 Dir=false Primary=true FCB=false FCV=false DFC=false Function=Unconfirmed User Data Destination=3 Source=4 CRC=19823} LinkIssues= HeaderCRCOK=true BadBlocks=0 UserData=[..73..] Transport={ FIN=true FIR=true Seq=24} " +
		"Application={Control=FIR|FIN Seq=5 Function=Response IIN=0 Objects=[g1v1 q00 [0..5] 0:0, 1:1, 2:0, 3:0, 4:0, 5:0; " +
		"g10v2 q00 [0..5] 0:0 Online, 1:0 Online, 2:0 Online, 3:0 Online, 4:0 Online, 5:0 Online; g20v5 q00 [0..0] 0:0; g21v9 q00 [0..0] 0:0; " +
		"g30v3 q00 [0..6] 0:197, 1:199, 2:200, 3:1, 4:7205, 5:7182, 6:7184]}}"},
	{"testdata/dnp3.pcap", 154, "DNP3\t{Contents=[..24..] Payload=[] Link={ Length=17 Control=196 Dir=true Primary=true FCB=false FCV=false DFC=false Function=Unconfirmed User Data Destination=65535 Source=3 CRC=53456} LinkIssues= HeaderCRCOK=true BadBlocks=0 UserData=[..12..] Transport={ FIN=true FIR=true Seq=1} " +
		"Application={Control=FIR|FIN Seq=1 Function=Disable Unsolicited Objects=[g60v2 q06; g60v3 q06; g60v4 qed (Reserved Qualifier)] Unparsed=3 bytes}}"},
	{"testdata/dnp3-2.pcap", 5, "DNP3\t{Contents=[..37..] Payload=[] Link={ Length=28 Control=68 Dir=false Primary=true FCB=false FCV=false DFC=false Function=Unconfirmed User Data Destination=3 Source=4 CRC=48484} LinkIssues= HeaderCRCOK=true BadBlocks=0 UserData=[..23..] Transport={ FIN=true FIR=true Seq=57} " +
		"Application={Control=FIR|FIN Seq=3 Function=Response IIN=ParameterError Objects=[g12v1 q28 n=1 34463:{Code=LATCH_ON Count=1 OnTime=100ms OffTime=100ms Status=NOT_SUPPORTED}]}}"},
}

func TestDNP3LayerStrings(t *testing.T) {
	registerDNP3Decoders()
	for _, tc := range testDNP3LayerStrings {
		p := gopacket.NewPacket(mbReadPcap(t, tc.path)[tc.frame-1], LinkTypeEthernet, testDNP3Opts)
		d, ok := p.Layer(LayerTypeDNP3).(*DNP3)
		if !ok {
			t.Errorf("%s frame %d: no DNP3 layer", tc.path, tc.frame)
			continue
		}

		if got := gopacket.LayerString(d); got != tc.want {
			t.Errorf("%s frame %d:\n got %s\nwant %s", tc.path, tc.frame, got, tc.want)
		}

		if !strings.Contains(p.String(), fmt.Sprintf("= %s\n", tc.want)) {
			t.Errorf("%s frame %d: Packet.String lacks the layer:\n%s", tc.path, tc.frame, p.String())
		}
	}
}

// dnp3PrintLayer holds DNP3 types where gopacket's printer meets them:
// in a slice, behind a pointer and in an interface.
type dnp3PrintLayer struct {
	Headers  []DNP3ObjectHeader
	App      *DNP3Application
	Fragment *DNP3Fragment
	Value    DNP3Value
}

func (*dnp3PrintLayer) LayerType() gopacket.LayerType { return LayerTypeDNP3 }
func (*dnp3PrintLayer) LayerContents() []byte         { return nil }
func (*dnp3PrintLayer) LayerPayload() []byte          { return nil }

func TestDNP3StringReceivers(t *testing.T) {
	app := &DNP3Application{Function: DNP3FuncRead, Objects: []DNP3ObjectHeader{{Group: 60, Variation: 2, Qualifier: 0x06, Range: DNP3RangeAll}}}
	l := &dnp3PrintLayer{
		Headers:  app.Objects,
		App:      app,
		Fragment: &DNP3Fragment{Source: 3, Destination: 4, Dir: true, Segments: 1},
		Value:    DNP3TimeDelay{Delay: time.Second},
	}

	want := "DNP3\t{Headers=[g60v2 q06] App={Seq=0 Function=Read Objects=[g60v2 q06]} Fragment={Source=3 Destination=4 Dir=master Segments=1 Application=nil} Value=1s}"
	if got := gopacket.LayerString(l); got != want {
		t.Errorf("LayerString:\n got %s\nwant %s", got, want)
	}

	h := app.Objects[0]
	if got := fmt.Sprint(h, &h, app.Objects, app); got != "g60v2 q06 g60v2 q06 [g60v2 q06] {Seq=0 Function=Read Objects=[g60v2 q06]}" {
		t.Errorf("Sprint: %s", got)
	}

	var nilApp *DNP3Application
	var nilFrag *DNP3Fragment
	if got := fmt.Sprint(nilApp, " ", nilFrag, " ", &DNP3Fragment{}); got != "nil nil {Source=0 Destination=0 Dir=outstation Segments=0 Application=nil}" {
		t.Errorf("nil: %s", got)
	}
}

// Bounds of String output for the fuzz targets: a generous multiple of
// the input, since every object printed takes at least a bit of it.
const (
	testDNP3StringPerByte = 128
	testDNP3StringBase    = 1024
)

// dnp3CheckString fails when s, printed from n input bytes, is not one
// line of printable ASCII or outgrows its bound.
func dnp3CheckString(t *testing.T, s string, n int) {
	t.Helper()
	if len(s) > testDNP3StringPerByte*n+testDNP3StringBase {
		t.Fatalf("%d input bytes printed as %d: %.300q", n, len(s), s)
	}

	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			t.Fatalf("byte %d of %.300q is not printable ASCII", i, s)
		}
	}
}
