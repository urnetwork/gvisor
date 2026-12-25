package tcp

import (
	"bytes"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// As many packets as the test's link takes at once.
const timeoutTestFlight = 16

// A flight of which nothing arrives, up to the timeout and its first repeat. The caller
// holds the endpoint's lock.
func (c *ptoTestContext) loseFlight(t *testing.T, congestionControl tcpip.CongestionControlOption) (at func(int) seqnum.Value) {
	t.Helper()
	s := c.ep.snd
	s.cc = s.initCongestionControl(congestionControl)
	s.SndCwnd = timeoutTestFlight
	start := s.SndNxt
	at = func(index int) seqnum.Value { return start.Add(seqnum.Size(index * ptoTestPayloadSize)) }
	for range 2 * timeoutTestFlight {
		c.write(bytes.Repeat([]byte{0x48}, ptoTestPayloadSize))
	}
	if sent := c.sent(); len(sent) != timeoutTestFlight {
		t.Fatalf("sent %d packets, want %d", len(sent), timeoutTestFlight)
	}
	for c.ep.stack.Stats().TCP.Timeouts.Value() == 0 {
		c.sent()
		c.advance(10 * time.Millisecond)
	}
	return at
}

// After a timeout a transfer is back at half its speed within a few round trips: the
// packets lost with the first flight don't slow it down a second time.
func TestTransferRegainsItsSpeedAfterATimeout(t *testing.T) {
	for _, congestionControl := range []tcpip.CongestionControlOption{"reno", "cubic"} {
		requireSpeedAfterTimeout(t, congestionControl)
	}
}

func requireSpeedAfterTimeout(t *testing.T, congestionControl tcpip.CongestionControlOption) {
	t.Helper()
	c := newPTOTestContext(t)
	c.ep.mu.Lock()
	defer c.ep.mu.Unlock()
	at := c.loseFlight(t, congestionControl)
	s := c.ep.snd
	threshold := s.Ssthresh
	if threshold < timeoutTestFlight/2 || s.SndCwnd != 1 {
		t.Fatalf("%s: after the timeout the window is %d and the threshold %d", congestionControl, s.SndCwnd, threshold)
	}
	arrived := 0
	for roundTrip := 1; roundTrip <= 4; roundTrip++ {
		arrived = c.receiveFlight(t, at, arrived)
		if want := min(1<<roundTrip, threshold); s.Ssthresh != threshold || s.SndCwnd < want {
			t.Errorf("%s: %d round trips after the timeout the window is %d and the threshold %d, want %d and %d",
				congestionControl, roundTrip, s.SndCwnd, s.Ssthresh, want, threshold)
			return
		}
	}
}

// Everything that was sent arrives a round trip later. Returns how many packets have
// arrived in all.
func (c *ptoTestContext) receiveFlight(t *testing.T, at func(int) seqnum.Value, arrived int) int {
	t.Helper()
	count := len(c.sent())
	c.advance(100 * time.Millisecond)
	for range count {
		arrived++
		c.receive(t, at(arrived), c.ep.snd.SndWnd, nil)
	}
	return arrived
}

// A repeat that is lost again after the timeout is a new loss and slows the transfer down.
func TestLossOfARepeatAfterATimeoutCounts(t *testing.T) {
	for _, congestionControl := range []tcpip.CongestionControlOption{"reno", "cubic"} {
		requireLossAfterTimeout(t, congestionControl)
	}
}

func requireLossAfterTimeout(t *testing.T, congestionControl tcpip.CongestionControlOption) {
	t.Helper()
	c := newPTOTestContext(t)
	c.ep.mu.Lock()
	defer c.ep.mu.Unlock()
	at := c.loseFlight(t, congestionControl)
	s := c.ep.snd
	arrived := 0
	for range 2 {
		arrived = c.receiveFlight(t, at, arrived)
	}
	// the first repeat of this flight is lost, the rest arrives
	threshold, count := s.Ssthresh, len(c.sent())
	if count < 4 {
		t.Fatalf("%s: a flight of %d packets, want 4 at least", congestionControl, count)
	}
	c.advance(100 * time.Millisecond)
	c.receiveSack(t, at(arrived), at(arrived+1), at(arrived+count))
	c.advance(50 * time.Millisecond)
	if !s.FastRecovery.Active || threshold <= s.Ssthresh {
		t.Errorf("%s: after the loss the threshold is %d, want less than %d", congestionControl, s.Ssthresh, threshold)
	}
}
