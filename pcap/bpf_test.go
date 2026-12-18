// Copyright 2018 The GoPacket Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.
package pcap

import (
	"io"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func TestBPFSetFilterOffline(t *testing.T) {
	// Only two packets in the fixture are longer than 100 bytes.
	wantLengths := []int{138, 421}
	for _, test := range []struct {
		name string
		set  func(*Handle) error
	}{
		{"SetBPFFilter", func(h *Handle) error { return h.SetBPFFilter("len > 100") }},
		{"SetBPFInstructionFilter", func(h *Handle) error {
			return h.SetBPFInstructionFilter([]BPFInstruction{
				{Code: 0x80},                // ld len
				{Code: 0x25, Jf: 1, K: 100}, // jgt #100
				{Code: 0x06, K: 65535},      // ret #65535
				{Code: 0x06},                // ret #0
			})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, err := OpenOffline("test_ethernet.pcap")
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			if err := test.set(h); err != nil {
				t.Fatal(err)
			}
			runtime.GC()
			var lengths []int
			for {
				_, ci, err := h.ReadPacketData()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				lengths = append(lengths, ci.Length)
			}
			if !slices.Equal(lengths, wantLengths) {
				t.Errorf("matched packet lengths %v, want %v", lengths, wantLengths)
			}
		})
	}
}

// Heap corruption from freeing an instruction filter on Windows could surface
// on a subsequent capture file read (google/gopacket#922).
func TestBPFFinalizersThenPcapFileRead(t *testing.T) {
	h, err := pcapOpenDead(layers.LinkTypeEthernet, 65535)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	tests := []struct {
		name   string
		filter func() (*BPF, error)
	}{
		{"Text", func() (*BPF, error) { return h.NewBPF("less 100") }},
		{"Instructions", func() (*BPF, error) {
			insns := []BPFInstruction{{Code: 0x06, K: 65535}} // ret #65535
			bpf, err := h.NewBPFInstructionFilter(insns)
			insns[0].K = 0 // The filter owns a copy of the input.
			return bpf, err
		}},
	}
	finalized := make(chan struct{}, len(tests))
	for _, test := range tests {
		if !t.Run(test.name, func(t *testing.T) {
			bpf, err := test.filter()
			if err != nil {
				t.Fatal(err)
			}
			runtime.GC()
			if !bpf.Matches(gopacket.CaptureInfo{Length: 1}, []byte{0}) {
				t.Error("filter did not match after garbage collection")
			}
			// The runtime finalizes bpf before the bpfFilter it references.
			runtime.SetFinalizer(bpf.bpf, func(*bpfFilter) { finalized <- struct{}{} })
		}) {
			return
		}
	}

	runtime.GC()
	// A later collection can finalize the bpfFilters after the BPF finalizers run.
	gc := time.NewTicker(25 * time.Millisecond)
	defer gc.Stop()
	timeout := time.After(10 * time.Second)
	for remaining := len(tests); remaining > 0; {
		select {
		case <-finalized:
			remaining--
		case <-gc.C:
			runtime.GC()
		case <-timeout:
			t.Fatalf("timed out waiting for %d BPF finalizers", remaining)
		}
	}
	t.Run("PcapFileRead", TestPcapFileRead)
}

var (
	snaplen = 65535
	packet  = [...]byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // dst mac
		0x0, 0x11, 0x22, 0x33, 0x44, 0x55, // src mac
		0x08, 0x0, // ether type
		0x45, 0x0, 0x0, 0x3c, 0xa6, 0xc3, 0x40, 0x0, 0x40, 0x06, 0x3d, 0xd8, // ip header
		0xc0, 0xa8, 0x50, 0x2f, // src ip
		0xc0, 0xa8, 0x50, 0x2c, // dst ip
		0xaf, 0x14, // src port
		0x0, 0x50, // dst port
	}
	matchingBPFFilter    = "ip and tcp and port 80"
	nonmatchingBPFFilter = "udp and port 80"
)

func BenchmarkPcapNonmatchingBPFFilter(b *testing.B) {
	bpf, err := NewBPF(layers.LinkTypeEthernet, snaplen, nonmatchingBPFFilter)
	if err != nil {
		b.Fatal("incorrect filter")
	}

	ci := gopacket.CaptureInfo{
		InterfaceIndex: 0,
		CaptureLength:  len(packet),
		Length:         len(packet),
		Timestamp:      time.Now(),
	}

	for i := 0; i < b.N; i++ {
		if bpf.Matches(ci, packet[:]) {
			b.Fatal("filter must not match the packet")
		}
	}
}

func BenchmarkPcapMatchingBPFFilter(b *testing.B) {
	bpf, err := NewBPF(layers.LinkTypeEthernet, snaplen, matchingBPFFilter)
	if err != nil {
		b.Fatal("incorrect filter")
	}

	ci := gopacket.CaptureInfo{
		InterfaceIndex: 0,
		CaptureLength:  len(packet),
		Length:         len(packet),
		Timestamp:      time.Now(),
	}

	for i := 0; i < b.N; i++ {
		if !bpf.Matches(ci, packet[:]) {
			b.Fatal("filter must match the packet")
		}
	}
}
