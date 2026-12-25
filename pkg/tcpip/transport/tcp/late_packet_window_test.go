package tcp

import (
	"bytes"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// An acknowledgement that names one range past the first missing packet.
//
// +checklocks:c.ep.mu
func (c *ptoTestContext) receiveSack(t *testing.T, ack, start, end seqnum.Value) {
	t.Helper()
	s := newOutgoingSegment(c.ep.ID, c.clock, buffer.Buffer{}, 0)
	defer s.DecRef()
	s.sequenceNumber, s.ackNumber, s.window = c.ep.rcv.RcvNxt, ack, c.ep.snd.SndWnd
	s.flags = header.TCPFlagAck
	s.parsedOptions.SACKBlocks = []header.SACKBlock{{Start: start, End: end}}
	if !c.ep.segmentQueue.enqueue(s) {
		t.Fatal("failed to enqueue incoming segment")
	}
	if err := c.ep.handleSegmentsLocked(); err != nil {
		t.Fatalf("handleSegmentsLocked: %s", err)
	}
}

// The sequence numbers of what the connection has sent since the last call.
func (c *ptoTestContext) sent() []seqnum.Value {
	sent := []seqnum.Value{}
	for packet := c.link.Read(); packet != nil; packet = c.link.Read() {
		sent = append(sent, seqnum.Value(header.TCP(packet.TransportHeader().Slice()).SequenceNumber()))
		packet.DecRef()
	}
	return sent
}

// A transfer in which packets only overtake each other keeps its whole window: once the
// late one has arrived too, none of them is on its way any more.
func TestTransferKeepsItsWindowAfterLatePackets(t *testing.T) {
	c := newPTOTestContext(t)
	c.ep.mu.Lock()
	defer c.ep.mu.Unlock()
	s := c.ep.snd
	// four groups of three packets are a flight, and the round trip is 100 ms
	const window, groupCount = 12, 8
	s.SndCwnd, s.Ssthresh = window, window
	start := s.SndNxt
	at := func(index int) seqnum.Value { return start.Add(seqnum.Size(index * ptoTestPayloadSize)) }
	for range 6 * window {
		c.write(bytes.Repeat([]byte{0x41}, ptoTestPayloadSize))
	}
	sentCount := len(c.sent())
	if sentCount != window {
		t.Fatalf("the first flight has %d packets, want %d", sentCount, window)
	}
	arrived := 0
	c.advance(40 * time.Millisecond)
	for group := range groupCount {
		if group%4 == 0 {
			c.advance(60 * time.Millisecond)
		}
		// the first packet arrives a little after the two that follow it
		c.receiveSack(t, at(arrived), at(arrived+1), at(arrived+3))
		c.advance(time.Millisecond)
		arrived += 3
		c.receive(t, at(arrived), s.SndWnd, nil)
		c.advance(9 * time.Millisecond)
		sentCount += len(c.sent())
		if onTheirWay := sentCount - arrived; onTheirWay < s.SndCwnd {
			t.Fatalf("%d packets are on their way after %d arrived, the window is %d", onTheirWay, arrived, s.SndCwnd)
		}
	}
	if s.FastRecovery.Active || c.ep.stack.Stats().TCP.Retransmits.Value() != 0 {
		t.Fatal("a packet that was only late was sent again")
	}
}

// After a timeout the connection starts again at the first packet. An acknowledgement that
// names a late packet of the old flight must not count the rest of that flight as on its
// way, or nothing more is repeated until the next timeout.
func TestRepeatsAfterATimeoutGoOnWhenALatePacketArrives(t *testing.T) {
	for _, recovery := range []tcpip.TCPRecovery{tcpip.TCPRACKLossDetection, 0} {
		c := newPTOTestContext(t)
		c.ep.mu.Lock()
		c.ep.tcpRecovery = recovery
		const window = 10
		c.ep.snd.SndCwnd = window
		start := c.ep.snd.SndNxt
		at := func(index int) seqnum.Value { return start.Add(seqnum.Size(index * ptoTestPayloadSize)) }
		for range window {
			c.write(bytes.Repeat([]byte{0x42}, ptoTestPayloadSize))
		}
		c.sent()
		for c.ep.stack.Stats().TCP.Timeouts.Value() == 0 {
			c.advance(10 * time.Millisecond)
		}
		c.sent()
		c.advance(10 * time.Millisecond)
		// the repeated first packet has arrived, and the last one of the old flight
		c.receiveSack(t, at(1), at(window-1), at(window))
		if sent := c.sent(); len(sent) == 0 || sent[0] != at(1) {
			t.Errorf("recovery %d: sent %d packets after the first repeat arrived, want the second one of the flight", recovery, len(sent))
		}
		c.ep.mu.Unlock()
	}
}

// A real loss halves the window. What had arrived after the lost packet belongs to the
// flight that is halved.
func TestLossHalvesTheWholeFlight(t *testing.T) {
	for _, arrivedCount := range []int{1, 2, 8} {
		c := newPTOTestContext(t)
		c.ep.mu.Lock()
		s := c.ep.snd
		const window = 12
		s.SndCwnd = window
		start := s.SndNxt
		for range window {
			c.write(bytes.Repeat([]byte{0x43}, ptoTestPayloadSize))
		}
		c.sent()
		c.advance(100 * time.Millisecond)
		for i := range arrivedCount {
			c.receiveSack(t, start, start.Add(ptoTestPayloadSize), start.Add(seqnum.Size((i+2)*ptoTestPayloadSize)))
		}
		for range 100 {
			c.advance(time.Millisecond)
		}
		if !s.FastRecovery.Active || c.ep.stack.Stats().TCP.Timeouts.Value() != 0 {
			t.Errorf("%d arrived after the lost packet: no recovery", arrivedCount)
		} else if s.Ssthresh != window/2 {
			t.Errorf("%d arrived after the lost packet: the window is %d packets after the loss, want %d", arrivedCount, s.Ssthresh, window/2)
		}
		c.ep.mu.Unlock()
	}
}

// Ends the connection as an app does after its last byte, and returns the FIN's sequence number.
func (c *ptoTestContext) end(t *testing.T) seqnum.Value {
	t.Helper()
	sequence := c.ep.snd.SndNxt
	fin := newOutgoingSegment(c.ep.ID, c.clock, buffer.Buffer{}, 0)
	fin.setOwner(c.ep, sendQ)
	c.ep.snd.writeList.PushBack(fin)
	c.ep.sendData(fin)
	if c.ep.snd.SndNxt != sequence.Add(1) {
		t.Fatal("the FIN was not sent")
	}
	return sequence
}

// Everything but the FIN has arrived. The FIN is lost, and its repeats too.
func (c *ptoTestContext) requireEndRepeated(t *testing.T, fin seqnum.Value) {
	t.Helper()
	c.sent()
	const want = 4
	begin := c.clock.NowMonotonic()
	for repeats := 0; repeats < want; {
		if time.Minute < c.clock.NowMonotonic().Sub(begin) {
			t.Fatalf("the FIN was repeated %d times in a minute, want %d", repeats, want)
		}
		c.advance(100 * time.Millisecond)
		for _, sequence := range c.sent() {
			if sequence != fin {
				t.Fatalf("sent sequence %d again, want the FIN %d", sequence, fin)
			}
			repeats++
		}
	}
}

// The end of a connection is repeated until it arrives, also when a packet before it was
// late: otherwise the connection stays open for good.
func TestEndOfAConnectionIsRepeatedAfterALatePacket(t *testing.T) {
	c := newPTOTestContext(t)
	c.ep.mu.Lock()
	defer c.ep.mu.Unlock()
	const count = 5
	start := c.ep.snd.SndNxt
	at := func(index int) seqnum.Value { return start.Add(seqnum.Size(index * ptoTestPayloadSize)) }
	for range count {
		c.write(bytes.Repeat([]byte{0x44}, ptoTestPayloadSize))
	}
	fin := c.end(t)
	c.advance(100 * time.Millisecond)
	c.receiveSack(t, at(0), at(1), at(3))
	c.advance(time.Millisecond)
	c.receive(t, at(3), c.ep.snd.SndWnd, nil)
	c.advance(time.Millisecond)
	c.receive(t, at(count), c.ep.snd.SndWnd, nil)
	c.requireEndRepeated(t, fin)
}

// The same when the app sends its last packet and ends the connection while a lost packet
// is being repaired.
func TestEndOfAConnectionIsRepeatedAfterALostPacket(t *testing.T) {
	c := newPTOTestContext(t)
	c.ep.mu.Lock()
	defer c.ep.mu.Unlock()
	const count = 10
	start := c.ep.snd.SndNxt
	at := func(index int) seqnum.Value { return start.Add(seqnum.Size(index * ptoTestPayloadSize)) }
	for range count {
		c.write(bytes.Repeat([]byte{0x47}, ptoTestPayloadSize))
	}
	c.sent()
	c.advance(100 * time.Millisecond)
	// the first packet is lost
	c.receiveSack(t, at(0), at(1), at(count-1))
	if repeated := c.sent(); len(repeated) != 1 || repeated[0] != at(0) {
		t.Fatalf("sent %v again, want the lost packet %d", repeated, at(0))
	}
	c.write(bytes.Repeat([]byte{0x47}, ptoTestPayloadSize))
	fin := c.end(t)
	c.receiveSack(t, at(0), at(1), at(count))
	c.advance(100 * time.Millisecond)
	c.receive(t, at(count), c.ep.snd.SndWnd, nil)
	c.receive(t, at(count+1), c.ep.snd.SndWnd, nil)
	c.requireEndRepeated(t, fin)
}

// Without RACK too, the window holds after a timeout: a repeat is on its way, whatever is
// named of the packets that were sent before it.
func TestRepeatsAfterATimeoutKeepToTheWindowWithoutRack(t *testing.T) {
	c := newPTOTestContext(t)
	c.ep.mu.Lock()
	defer c.ep.mu.Unlock()
	c.ep.tcpRecovery = 0
	s := c.ep.snd
	const window = 14
	s.SndCwnd = window
	start := s.SndNxt
	at := func(index int) seqnum.Value { return start.Add(seqnum.Size(index * ptoTestPayloadSize)) }
	for range window {
		c.write(bytes.Repeat([]byte{0x45}, ptoTestPayloadSize))
	}
	c.sent()
	for c.ep.stack.Stats().TCP.Timeouts.Value() == 0 {
		c.advance(10 * time.Millisecond)
	}
	repeats := len(c.sent())
	c.advance(50 * time.Millisecond)
	for named := 1; named <= 5; named++ {
		// the first repeat has arrived, and one more packet of the old flight
		c.receiveSack(t, at(1), at(window-named), at(window))
		repeats += len(c.sent())
		if onTheirWay := repeats - 1; s.SndCwnd < onTheirWay {
			t.Fatalf("%d repeats are on their way after %d were named, the window is %d", onTheirWay, named, s.SndCwnd)
		}
	}
}

// Segments larger than a packet keep to the window too when a part of one was named before
// the rest arrived.
func TestLargeSegmentsKeepToTheWindowAfterALatePacket(t *testing.T) {
	c := newPTOTestContext(t)
	c.ep.mu.Lock()
	defer c.ep.mu.Unlock()
	s := c.ep.snd
	s.gso = true
	c.ep.gso = stack.GSO{Type: stack.GSOTCPv4, MSS: ptoTestPayloadSize, MaxSize: 32768}
	const segment = 10
	s.SndCwnd, s.SndWnd = 40, 1<<24
	start := s.SndNxt
	at := func(index int) seqnum.Value { return start.Add(seqnum.Size(index * ptoTestPayloadSize)) }
	for range 12 {
		c.write(bytes.Repeat([]byte{0x46}, segment*ptoTestPayloadSize))
	}
	c.advance(100 * time.Millisecond)
	// the first packet of each of two segments arrives after the two that follow it
	c.receiveSack(t, at(0), at(1), at(3))
	c.receive(t, at(3), s.SndWnd, nil)
	c.receive(t, at(segment), s.SndWnd, nil)
	c.receiveSack(t, at(segment), at(segment+1), at(segment+3))
	c.receive(t, at(2*segment), s.SndWnd, nil)
	if onTheirWay := int(at(2*segment).Size(s.SndNxt)) / ptoTestPayloadSize; s.SndCwnd < onTheirWay {
		t.Fatalf("%d packets are on their way, the window is %d", onTheirWay, s.SndCwnd)
	}
}
