package tcp

import (
	"testing"
	"time"
)

func TestCubicKeepsIdleTimeOutOfWindowGrowth(t *testing.T) {
	measure := func(idle time.Duration) int {
		ctx := privateRACKSafetyContextWithResolution(t, 0)
		ctx.ep.mu.Lock()
		defer ctx.ep.mu.Unlock()
		sender := ctx.ep.snd
		sender.cc = newCubicCC(sender)
		sender.Ssthresh = 5
		sender.SndCwnd = InitialCwnd
		for _, pause := range []time.Duration{0, idle} {
			ctx.advance(pause)
			sequence := sender.SndNxt
			payload := []byte{0x42}
			ctx.write(payload)
			ctx.expectPacket(t, sequence, payload)
			ctx.advance(100 * time.Millisecond)
			ctx.receive(t, sender.SndNxt, 65535, nil)
			ctx.expectNoPacket(t)
		}
		return sender.SndCwnd
	}
	if active, resumed := measure(0), measure(25*time.Second); active != resumed {
		t.Fatalf("same packets and RTT grew cwnd to %d with idle time and %d without it", resumed, active)
	}
}
