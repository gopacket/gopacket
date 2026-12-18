// Copyright 2026 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"bytes"
	"errors"
	"testing"
)

func TestDecodeDNP3Application(t *testing.T) {
	data := []byte{0xc5, 0x81, 0x80, 0x04, 1, 2, 0, 7, 7, 0x81}
	a, err := DecodeDNP3Application(data)
	if err != nil {
		t.Fatal(err)
	}
	if a.Function != DNP3FuncResponse || a.Control.Seq != 5 || a.IIN != DNP3IINDeviceRestart|DNP3IINParameterError ||
		len(a.Objects) != 1 || a.Objects[0].Objects[0].Index != 7 || !bytes.Equal(a.Objects[0].Data, []byte{0x81}) {
		t.Fatalf("decoded %#v", a)
	}

	a, err = DecodeDNP3Application(append(data, 30))
	if !errors.Is(err, ErrDNP3ObjTruncated) || a == nil || len(a.Objects) != 1 || !bytes.Equal(a.Unparsed, []byte{30}) {
		t.Fatalf("partial: %v, %#v", err, a)
	}
}
