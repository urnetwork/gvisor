package tcp

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// As many packets as the test's link takes at once.
const timeoutTestFlight = 16

// A flight of which nothing arrives, up to the given number of timeouts, each with its
// repeat. The caller holds the endpoint's lock.
func (c *ptoTestContext) loseFlight(t *testing.T, congestionControl tcpip.CongestionControlOption, timeouts int) (at func(int) seqnum.Value) {
	t.Helper()
	at = c.sendFlight(t, congestionControl)
	c.waitForTimeouts(timeouts)
	return at
}

// Sends a flight, with as much again waiting behind it. The caller holds the endpoint's
// lock.
func (c *ptoTestContext) sendFlight(t *testing.T, congestionControl tcpip.CongestionControlOption) (at func(int) seqnum.Value) {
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
	return at
}

// Nothing arrives until the timer has fired the given number of times in all.
func (c *ptoTestContext) waitForTimeouts(timeouts int) {
	for c.ep.stack.Stats().TCP.Timeouts.Value() < uint64(timeouts) {
		c.sent()
		c.advance(10 * time.Millisecond)
	}
}

// After a timeout a transfer is back at half its speed within a few round trips: the
// packets lost with the first flight don't slow it down a second time.
func TestTransferRegainsItsSpeedAfterATimeout(t *testing.T) {
	for _, congestionControl := range []tcpip.CongestionControlOption{"reno", "cubic"} {
		requireSpeedAfterTimeouts(t, congestionControl, 1, true)
	}
}

// The same when nothing arrives for so long that the first repeat times out too, with a
// receiver that offers SACK and with one that doesn't.
func TestTransferRegainsItsSpeedAfterTwoTimeouts(t *testing.T) {
	for _, congestionControl := range []tcpip.CongestionControlOption{"reno", "cubic"} {
		requireSpeedAfterTimeouts(t, congestionControl, 2, true)
		requireSpeedAfterTimeouts(t, congestionControl, 2, false)
	}
}

func requireSpeedAfterTimeouts(t *testing.T, congestionControl tcpip.CongestionControlOption, timeouts int, sack bool) {
	t.Helper()
	c := newPTOTestContext(t)
	c.ep.mu.Lock()
	defer c.ep.mu.Unlock()
	c.ep.SACKPermitted = sack
	at := c.loseFlight(t, congestionControl, timeouts)
	s := c.ep.snd
	threshold := s.Ssthresh
	if threshold < timeoutTestFlight/2 || s.SndCwnd != 1 {
		t.Fatalf("%s, SACK %t: after timeout %d the window is %d and the threshold %d, want 1 and %d at least",
			congestionControl, sack, timeouts, s.SndCwnd, threshold, timeoutTestFlight/2)
	}
	c.requireGrowth(t, fmt.Sprintf("%s, SACK %t, %d timeouts", congestionControl, sack, timeouts), at, 0, threshold)
}

// Every round trip doubles the window up to the threshold, and the threshold stays.
//
// +checklocks:c.ep.mu
func (c *ptoTestContext) requireGrowth(t *testing.T, name string, at func(int) seqnum.Value, arrived int, threshold int) {
	t.Helper()
	s := c.ep.snd
	for roundTrip := 1; roundTrip <= 4; roundTrip++ {
		arrived = c.receiveFlight(t, at, arrived)
		if want := min(1<<roundTrip, threshold); s.Ssthresh != threshold || s.SndCwnd < want {
			t.Errorf("%s: after %d round trips the window is %d and the threshold %d, want %d and %d",
				name, roundTrip, s.SndCwnd, s.Ssthresh, want, threshold)
			return
		}
	}
}

// While a receiver keeps its window closed, the timer goes on asking whether it has
// opened. That doesn't lower the threshold round by round, so the transfer regains its
// speed once the window opens.
func TestTransferRegainsItsSpeedAfterAClosedWindow(t *testing.T) {
	for _, sack := range []bool{true, false} {
		// the window closes while packets are missing
		requireSpeedAfterClosedWindow(t, "reno", sack, timeoutTestFlight/4)
		requireSpeedAfterClosedWindow(t, "cubic", sack, timeoutTestFlight/4)
		// and with the whole flight there
		requireSpeedAfterClosedWindow(t, "cubic", sack, timeoutTestFlight)
	}
}

func requireSpeedAfterClosedWindow(t *testing.T, congestionControl tcpip.CongestionControlOption, sack bool, arrived int) {
	t.Helper()
	name := fmt.Sprintf("%s, SACK %t, closed after %d packets", congestionControl, sack, arrived)
	c := newPTOTestContext(t)
	c.ep.mu.Lock()
	defer c.ep.mu.Unlock()
	c.ep.SACKPermitted = sack
	at := c.sendFlight(t, congestionControl)
	s := c.ep.snd
	window := s.SndWnd
	c.receive(t, at(arrived), 0, nil)
	threshold := 0
	for round := 1; round <= 3; round++ {
		c.waitForTimeouts(round)
		c.sent()
		c.receive(t, at(arrived), 0, nil)
		if round == 1 {
			threshold = s.Ssthresh
		}
		if threshold < timeoutTestFlight/4 || s.Ssthresh != threshold {
			t.Errorf("%s: in round %d the threshold is %d, after the first it was %d", name, round, s.Ssthresh, threshold)
			return
		}
	}
	c.receive(t, at(arrived), window, nil)
	c.requireGrowth(t, name, at, arrived, threshold)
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
	at := c.loseFlight(t, congestionControl, 1)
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

// A timeout after new data has arrived is a new loss: the threshold falls to about half of
// the window that the transfer had reached.
func TestTimeoutAfterNewDataCounts(t *testing.T) {
	for _, congestionControl := range []tcpip.CongestionControlOption{"reno", "cubic"} {
		requireTimeoutAfterNewData(t, congestionControl, true)
		requireTimeoutAfterNewData(t, congestionControl, false)
	}
}

func requireTimeoutAfterNewData(t *testing.T, congestionControl tcpip.CongestionControlOption, sack bool) {
	t.Helper()
	c := newPTOTestContext(t)
	c.ep.mu.Lock()
	defer c.ep.mu.Unlock()
	c.ep.SACKPermitted = sack
	at := c.loseFlight(t, congestionControl, 1)
	s := c.ep.snd
	arrived := 0
	for range 2 {
		arrived = c.receiveFlight(t, at, arrived)
	}
	window := s.SndCwnd
	c.waitForTimeouts(2)
	if s.SndCwnd != 1 || window <= s.Ssthresh {
		t.Errorf("%s, SACK %t: after a timeout at a window of %d the window is %d and the threshold %d, want 1 and less than %d",
			congestionControl, sack, window, s.SndCwnd, s.Ssthresh, window)
	}
}
