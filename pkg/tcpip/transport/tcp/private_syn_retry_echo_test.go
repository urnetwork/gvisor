// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tcp

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// A passive connection whose first SYN-ACK was lost must echo the fresh
// timestamp from the client's retransmitted SYN on the regular timed reply.
func TestPrivatePassiveSynAckEchoesReceivedSynRetry(t *testing.T) {
	f := newPrivateSynTimestampFixture(t, privateSynTimestampCase{
		passive: true, peerTimestamp: true, initialTimestamp: 10000,
	})
	f.ep.mu.Lock()
	defer f.ep.mu.Unlock()

	first := f.packet(t)
	if first.flags != header.TCPFlagSyn|header.TCPFlagAck || !first.options.TS || first.options.TSEcr != 5000 {
		t.Fatalf("invalid initial handshake: %+v", first)
	}
	cached := f.h.sendSYNOpts
	const beforeReply = 12 * time.Millisecond
	f.advance(InitialRTO - beforeReply)
	f.noPacket(t)
	peerRetryTS := first.options.TSEcr + uint32((InitialRTO-beforeReply)/time.Millisecond)
	f.receivePeerSynRetry(t, first, peerRetryTS)

	ack := f.packet(t)
	if ack.flags != header.TCPFlagAck || ack.sequence != first.sequence+1 || ack.ack != first.ack {
		t.Fatalf("passive response changed before its original retry deadline: %+v", ack)
	}
	f.advance(beforeReply - time.Nanosecond)
	f.noPacket(t)
	f.advance(time.Nanosecond)
	retry := f.packet(t)
	cached.TSEcr = f.h.sendSYNOpts.TSEcr
	if retry.flags != first.flags || retry.sequence != first.sequence || retry.ack != first.ack ||
		retry.window != first.window || !retry.options.TS ||
		retry.options.TSVal-first.options.TSVal != uint32(InitialRTO/time.Millisecond) ||
		f.h.sendSYNOpts != cached || f.ep.recentTimestamp() != first.options.TSEcr || f.h.retransmitTimer.timeout != 2*InitialRTO {
		t.Fatalf("retry changed handshake identity, negotiation or timing: first=%+v retry=%+v", first, retry)
	}
	if retry.options.TSEcr != peerRetryTS {
		t.Fatalf("PASSIVE_SYN_ACK_ECHO_STALE_AFTER_RECEIVED_RETRY: first=%d peer_retry=%d echoed=%d", first.options.TSEcr, peerRetryTS, retry.options.TSEcr)
	}
	f.noPacket(t)
}

// Deliver the same peer's ordinary retransmission through the normal wire
// parser and handshake queue. The SYN's sequence and negotiated options match
// the existing passive fixture.
func (f *privateSynTimestampFixture) receivePeerSynRetry(t *testing.T, first privateSynTimestampPacket, ts uint32) {
	t.Helper()
	options := makeSynOptions(header.TCPSynOptions{MSS: 1460, WS: 2, TS: true, TSVal: ts, SACKPermitted: true})
	defer putOptions(options)
	tcpLen := header.TCPMinimumSize + len(options)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: header.IPv4MinimumSize + tcpLen})
	defer pkt.DecRef()
	tcpHeader := header.TCP(pkt.TransportHeader().Push(tcpLen))
	tcpHeader.Encode(&header.TCPFields{
		SrcPort: f.ep.ID.RemotePort, DstPort: f.ep.ID.LocalPort,
		SeqNum: first.ack - 1, DataOffset: uint8(tcpLen), Flags: header.TCPFlagSyn, WindowSize: 65535,
	})
	copy(tcpHeader[header.TCPMinimumSize:], options)
	ipHeader := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
	ipHeader.Encode(&header.IPv4Fields{TotalLength: uint16(header.IPv4MinimumSize + tcpLen), TTL: 64, Protocol: uint8(ProtocolNumber), SrcAddr: f.ep.ID.RemoteAddress, DstAddr: f.ep.ID.LocalAddress})
	pkt.NetworkProtocolNumber = ipv4.ProtocolNumber
	pkt.RXChecksumValidated = true
	seg, err := newIncomingSegment(f.ep.ID, f.clock, pkt)
	if err != nil {
		t.Fatalf("newIncomingSegment: %s", err)
	}
	defer seg.DecRef()
	if !f.ep.segmentQueue.enqueue(seg) {
		t.Fatal("peer retry queue refused")
	}
	if err := f.h.processSegments(); err != nil {
		t.Fatalf("processSegments: %s", err)
	}
}
