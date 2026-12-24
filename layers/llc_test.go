// Copyright 2026 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file in the root of the source tree.

package layers

import (
	"bytes"
	"testing"

	"github.com/gopacket/gopacket"
)

// TestLLCSerializeControl checks that the control field is written with the
// length the decoder reads it with: one byte for unnumbered frames, two bytes
// for information and supervisory frames, including an information frame whose
// first control byte is zero.
func TestLLCSerializeControl(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"unnumbered UI", []byte{0xaa, 0xaa, 0x03}},
		{"information N(S)=0", []byte{0xf0, 0xf0, 0x00, 0x54}},
		{"information N(S)=1", []byte{0xf0, 0xf0, 0x02, 0x54}},
		{"supervisory RR", []byte{0xf0, 0xf0, 0x01, 0x05}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var llc LLC
			if err := llc.DecodeFromBytes(tc.data, gopacket.NilDecodeFeedback); err != nil {
				t.Fatal(err)
			}
			buf := gopacket.NewSerializeBuffer()
			if err := llc.SerializeTo(buf, gopacket.SerializeOptions{}); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf.Bytes(), tc.data) {
				t.Errorf("got %x, want %x", buf.Bytes(), tc.data)
			}
		})
	}
}
