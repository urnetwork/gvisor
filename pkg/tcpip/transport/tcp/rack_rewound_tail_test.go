package tcp

import (
	"bytes"
	"testing"
	"time"
)

func TestRackRecoverySendsRewoundTailOnce(t *testing.T) {
	ctx := privateRACKSafetyContextWithResolution(t, 0)
	ctx.ep.mu.Lock()
	defer ctx.ep.mu.Unlock()
	sender := ctx.ep.snd
	firstSequence := sender.SndNxt
	tailSequence := firstSequence.Add(ptoTestPayloadSize)
	first := bytes.Repeat([]byte{0x41}, ptoTestPayloadSize)
	tail := bytes.Repeat([]byte{0x42}, ptoTestPayloadSize/2)
	ctx.write(append(first, tail...))
	ctx.expectPacket(t, firstSequence, first)
	ctx.expectPacket(t, tailSequence, tail)
	ctx.advance(sender.probeTimer.target.Sub(ctx.clock.NowMonotonic()))
	ctx.expectPacket(t, tailSequence, tail)
	ctx.expectNoPacket(t)
	ctx.advance(sender.resendTimer.target.Sub(ctx.clock.NowMonotonic()))
	ctx.expectPacket(t, firstSequence, first)
	ctx.expectNoPacket(t)
	if sender.writeNext == nil || sender.writeNext.sequenceNumber != tailSequence {
		t.Fatal("RTO did not leave the previously transmitted tail at the write cursor")
	}
	ctx.advance(100 * time.Millisecond)
	ctx.receive(t, tailSequence, 65535, nil)
	ctx.expectPacket(t, tailSequence, tail)
	ctx.expectNoPacket(t)
	if !sender.resendTimer.enabled() {
		t.Fatal("repair did not leave a retransmission deadline")
	}
	ctx.advance(sender.resendTimer.target.Sub(ctx.clock.NowMonotonic()))
	ctx.expectPacket(t, tailSequence, tail)
	ctx.expectNoPacket(t)
}
