// Copyright 2012 Google, Inc. All rights reserved.
// Copyright 2009-2011 Andreas Krennmair. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package layers

import (
	"errors"
	"fmt"

	"github.com/gopacket/gopacket"
)

var errNoNetworkLayerForChecksum = errors.New("TCP/IP layer 4 checksum cannot be computed without network layer... call SetNetworkLayerForChecksum to set which layer to use")

// Checksum computation for TCP/UDP.
type tcpipchecksum struct {
	pseudoheader tcpipPseudoHeader
}

type tcpipPseudoHeader interface {
	pseudoheaderChecksum() (uint32, error)
}

func (ip *IPv4) pseudoheaderChecksum() (csum uint32, err error) {
	src, dst, err := ip.addressesTo4()
	if err != nil {
		return 0, err
	}
	dst = ip.finalDstIP(dst)
	csum += (uint32(src[0]) + uint32(src[2])) << 8
	csum += uint32(src[1]) + uint32(src[3])
	csum += (uint32(dst[0]) + uint32(dst[2])) << 8
	csum += uint32(dst[1]) + uint32(dst[3])
	return csum, nil
}

func (ip *IPv6) pseudoheaderChecksum() (csum uint32, err error) {
	if err := ip.AddressTo16(); err != nil {
		return 0, err
	}
	dstIP := ip.finalDstIP()
	for i := 0; i < 16; i += 2 {
		csum += uint32(ip.SrcIP[i]) << 8
		csum += uint32(ip.SrcIP[i+1])
		csum += uint32(dstIP[i]) << 8
		csum += uint32(dstIP[i+1])
	}
	return csum, nil
}

// computeChecksum2 computes the RFC 1071 checksum over a followed by b without
// concatenating or mutating either slice.
func computeChecksum2(a, b []byte, csum uint32) uint32 {
	if len(b) == 0 {
		return gopacket.ComputeChecksum(a, csum)
	}
	if len(a) == 0 {
		return gopacket.ComputeChecksum(b, csum)
	}
	if len(a)%2 == 0 {
		csum = gopacket.ComputeChecksum(a, csum)
		return gopacket.ComputeChecksum(b, csum)
	}
	csum = gopacket.ComputeChecksum(a[:len(a)-1], csum)
	// Pass the straddling 2-byte word through ComputeChecksum so 64-bit
	// carry/folding handles csum values near math.MaxUint32 without wrapping.
	pair := [2]byte{a[len(a)-1], b[0]}
	csum = gopacket.ComputeChecksum(pair[:], csum)
	return gopacket.ComputeChecksum(b[1:], csum)
}

// computeChecksum computes a TCP, UDP, or ICMPv6 checksum over header followed
// by payload without concatenating or mutating either slice. headerProtocol is
// the IP protocol number of the upper-layer header. The returned 32bit checksum
// may need to be folded.
func (c *tcpipchecksum) computeChecksum(header, payload []byte, headerProtocol IPProtocol) (uint32, error) {
	var csum uint32
	var err error
	// Type-switch directly to devirtualize the hot-path call and guard against
	// typed-nil *IPv4/*IPv6 pointers stored via SetNetworkLayerForChecksum.
	switch v := c.pseudoheader.(type) {
	case *IPv4:
		if v == nil {
			return 0, errNoNetworkLayerForChecksum
		}
		csum, err = v.pseudoheaderChecksum()
	case *IPv6:
		if v == nil {
			return 0, errNoNetworkLayerForChecksum
		}
		csum, err = v.pseudoheaderChecksum()
	default:
		return 0, errNoNetworkLayerForChecksum
	}
	if err != nil {
		return 0, err
	}
	length := uint32(len(header)) + uint32(len(payload))
	csum += uint32(headerProtocol)
	csum += length & 0xffff
	csum += length >> 16

	return computeChecksum2(header, payload, csum), nil
}

// SetNetworkLayerForChecksum tells this layer which network layer is wrapping it.
// This is needed for computing the checksum when serializing, since TCP/IP transport
// layer checksums depends on fields in the IPv4 or IPv6 layer that contains it.
// The passed in layer must be an *IPv4 or *IPv6.
func (c *tcpipchecksum) SetNetworkLayerForChecksum(l gopacket.NetworkLayer) error {
	switch v := l.(type) {
	case *IPv4:
		c.pseudoheader = v
	case *IPv6:
		c.pseudoheader = v
	default:
		return fmt.Errorf("cannot use layer type %v for tcp checksum network layer", l.LayerType())
	}
	return nil
}
