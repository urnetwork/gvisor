// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tcp

import (
	"bytes"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// Send and acknowledge real packets until the ordinary RTT estimator has
// converged. Expire any old timer callback before the next application flight.
//
// +checklocks:c.ep.mu
func warmPTOBoundSender(t *testing.T, c *ptoTestContext, rtt time.Duration) {
	t.Helper()
	s := c.ep.snd
	data := bytes.Repeat([]byte{0xab}, ptoTestPayloadSize)
	for range 16 {
		seq := s.SndNxt
		c.write(data)
		c.expectPacket(t, seq, data)
		c.advance(rtt)
		c.expectNoPacket(t)
		c.receive(t, seq.Add(ptoTestPayloadSize), s.SndWnd, nil)
		c.expectNoPacket(t)
	}
	c.advance(s.RTO + time.Nanosecond)
	c.expectNoPacket(t)
	if !s.RTTState.SRTTInited || s.rc.minRTT != rtt || s.RTO <= rtt ||
		s.Outstanding != 0 || s.SndUna != s.SndNxt || s.writeList.Front() != nil ||
		s.resendTimer.enabled() || s.probeTimer.enabled() || s.rc.tlpRxtOut {
		t.Fatalf("invalid idle sender: sample=%s SRTT=%s RTO=%s outstanding=%d RTO-armed=%t PTO-armed=%t TLP=%t",
			s.rc.minRTT, s.RTTState.SRTT, s.RTO, s.Outstanding, s.resendTimer.enabled(), s.probeTimer.enabled(), s.rc.tlpRxtOut)
	}
}

// RFC 8985 section 7.2 bounds the first probe by the counterfactual RTO even
// when an idle sender only starts a probe timer for this application flight.
func TestPTOFirstWarmedFlightRespectsRTO(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rtt      time.Duration
		segments int
		capped   bool
	}{
		{name: "CappedOneSegment", rtt: 125 * time.Millisecond, segments: 1, capped: true},
		{name: "CappedTwoSegments", rtt: 125 * time.Millisecond, segments: 2, capped: true},
		{name: "UncappedTwoSegments", rtt: 40 * time.Millisecond, segments: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newPTOTestContext(t)
			c.ep.mu.Lock()
			defer c.ep.mu.Unlock()
			warmPTOBoundSender(t, c, tc.rtt)
			s := c.ep.snd
			pto := 2 * s.RTTState.SRTT
			if tc.segments == 1 {
				pto += wcDelayedACKTimeout
			}
			rto := s.RTO
			if (pto > rto) != tc.capped || !s.shouldSchedulePTO() {
				t.Fatalf("invalid flight premise: SRTT=%s PTO=%s RTO=%s cap=%t", s.RTTState.SRTT, pto, rto, tc.capped)
			}
			start := c.clock.NowMonotonic()
			firstSeq := s.SndNxt
			lastSeq := firstSeq.Add(seqnum.Size((tc.segments - 1) * ptoTestPayloadSize))
			data := bytes.Repeat([]byte{0xcd}, tc.segments*ptoTestPayloadSize)
			last := data[(tc.segments-1)*ptoTestPayloadSize:]
			for i := range last {
				last[i] = 0xef
			}
			c.write(data)
			for i := range tc.segments {
				low := i * ptoTestPayloadSize
				c.expectPacket(t, firstSeq.Add(seqnum.Size(low)), data[low:low+ptoTestPayloadSize])
			}
			c.expectNoPacket(t)
			if s.Outstanding != tc.segments || s.writeNext != nil || s.resendTimer.enabled() || !s.probeTimer.enabled() {
				t.Fatalf("invalid first flight: outstanding=%d unsent=%t RTO-armed=%t PTO-armed=%t",
					s.Outstanding, s.writeNext != nil, s.resendTimer.enabled(), s.probeTimer.enabled())
			}

			probeTarget := s.probeTimer.target
			timeouts := c.ep.stack.Stats().TCP.Timeouts.Value()
			want := min(pto, rto)
			c.advance(want - time.Nanosecond)
			c.expectNoPacket(t)
			c.advance(time.Nanosecond)
			if c.link.NumQueued() == 0 {
				// For the stock red, verify it actually sends the unchanged
				// tail at the later raw PTO instead of just reading a field.
				if !tc.capped || probeTarget != start.Add(pto) || !s.probeTimer.enabled() || s.resendTimer.enabled() {
					t.Fatalf("missing probe at %s with unexpected timers: probe=%s RTO-armed=%t",
						want, probeTarget.Sub(start), s.resendTimer.enabled())
				}
				c.advance(pto - want - time.Nanosecond)
				c.expectNoPacket(t)
				c.advance(time.Nanosecond)
				c.expectPacket(t, lastSeq, last)
				c.expectNoPacket(t)
				expectPTOBoundHandoff(t, c, timeouts)
				t.Fatalf("PTO_FIRST_WARMED_FLIGHT_AFTER_RTO segments=%d srtt=%s rto=%s emitted=%s tail_seq=%d",
					tc.segments, s.RTTState.SRTT, rto, c.clock.NowMonotonic().Sub(start), lastSeq)
			}
			c.expectPacket(t, lastSeq, last)
			c.expectNoPacket(t)
			if probeTarget != start.Add(want) {
				t.Fatalf("probe target=%s, want %s", probeTarget.Sub(start), want)
			}
			expectPTOBoundHandoff(t, c, timeouts)
			t.Logf("PTO_WARMED_FLIGHT_AT_BOUND segments=%d srtt=%s rto=%s emitted=%s tail_seq=%d",
				tc.segments, s.RTTState.SRTT, rto, c.clock.NowMonotonic().Sub(start), lastSeq)
		})
	}
}

// +checklocks:c.ep.mu
func expectPTOBoundHandoff(t *testing.T, c *ptoTestContext, timeouts uint64) {
	t.Helper()
	s := c.ep.snd
	if !s.rc.tlpRxtOut || s.probeTimer.enabled() || !s.resendTimer.enabled() ||
		s.resendTimer.target != c.clock.NowMonotonic().Add(s.RTO) ||
		c.ep.stack.Stats().TCP.Timeouts.Value() != timeouts {
		t.Fatalf("probe did not hand off normally: TLP=%t PTO-armed=%t RTO-armed=%t timeouts=%d",
			s.rc.tlpRxtOut, s.probeTimer.enabled(), s.resendTimer.enabled(), c.ep.stack.Stats().TCP.Timeouts.Value())
	}
}

func TestPTOKeepsEarlierArmedResendDeadline(t *testing.T) {
	c := newPTOTestContext(t)
	c.ep.mu.Lock()
	defer c.ep.mu.Unlock()
	warmPTOBoundSender(t, c, 40*time.Millisecond)
	s := c.ep.snd
	firstSeq := s.SndNxt
	secondSeq := firstSeq.Add(ptoTestPayloadSize)
	data := bytes.Repeat([]byte{0xab}, 2*ptoTestPayloadSize)
	timeouts := c.ep.stack.Stats().TCP.Timeouts.Value()
	c.write(data)
	c.expectPacket(t, firstSeq, data[:ptoTestPayloadSize])
	c.expectPacket(t, secondSeq, data[ptoTestPayloadSize:])
	c.advance(2 * s.RTTState.SRTT)
	c.expectPacket(t, secondSeq, data[ptoTestPayloadSize:])
	expectPTOBoundHandoff(t, c, timeouts)
	previousRTO := s.resendTimer.target

	const remaining = 50 * time.Millisecond
	c.advance(s.RTO - remaining)
	c.expectNoPacket(t)
	if !s.resendTimer.enabled() || s.resendTimer.target.Sub(c.clock.NowMonotonic()) != remaining ||
		2*s.RTTState.SRTT <= remaining || s.RTO <= remaining {
		t.Fatal("earlier real resend deadline no longer precedes either relative interval")
	}
	c.write(data[:ptoTestPayloadSize])
	c.expectPacket(t, secondSeq.Add(ptoTestPayloadSize), data[:ptoTestPayloadSize])
	c.expectNoPacket(t)
	if s.Outstanding != 3 || !s.probeTimer.enabled() || s.resendTimer.enabled() || s.probeTimer.target != previousRTO {
		t.Fatalf("already-armed deadline moved: outstanding=%d PTO-armed=%t RTO-armed=%t target=%s, want %s",
			s.Outstanding, s.probeTimer.enabled(), s.resendTimer.enabled(), s.probeTimer.target, previousRTO)
	}
	t.Log("PTO_PRESERVES_EARLIER_ARMED_RESEND")
}
