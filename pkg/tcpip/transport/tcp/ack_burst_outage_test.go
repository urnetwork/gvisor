package tcp

import (
	"bytes"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// A pair of adjacent cumulative ACKs must not release a flight into all
// remaining slots of the shared uplink before independent recovery can send.
// Model the five other packets still propagating at the instant ACKs arrive. The H1
// transmissions themselves come from the real TCP sender and output route.
func TestOutageAckBurstLeavesUplinkSlotForDiscovery(t *testing.T) {
	ctx := newPTOTestContext(t)
	ctx.ep.ops.SetDelayOption(false)
	ctx.ep.mu.Lock()
	defer ctx.ep.mu.Unlock()

	sender := ctx.ep.snd
	start := sender.SndNxt
	payload := bytes.Repeat([]byte{0x41}, ptoTestPayloadSize)
	for i := range 10 {
		ctx.write(payload)
		ctx.expectPacket(t, start.Add(seqnum.Size(i*len(payload))), payload)
	}
	for range 4 {
		ctx.write(payload)
	}
	ctx.expectNoPacket(t)
	if endpoint, ok := any(ctx.ep).(interface{ EnableCarrierPacing() }); ok {
		ctx.ep.mu.Unlock()
		endpoint.EnableCarrierPacing()
		ctx.ep.mu.Lock()
	}
	ctx.advance(100 * time.Millisecond)
	for i := 1; i <= 2; i++ {
		ctx.receive(t, start.Add(seqnum.Size(i*len(payload))), 65535, nil)
	}

	emitted := 0
	for packet := ctx.link.Read(); packet != nil; packet = ctx.link.Read() {
		tcp := header.TCP(packet.TransportHeader().Slice())
		got := tcp.SequenceNumber()
		want := uint32(start.Add(seqnum.Size((10 + emitted) * len(payload))))
		size := packet.Data().Size()
		packet.DecRef()
		if got != want || size != len(payload) {
			t.Fatalf("unexpected wire data after the ACKs: sequence %d, bytes %d, want sequence %d and %d bytes", got, size, want, len(payload))
		}
		emitted++
	}
	const occupied, capacity = 5, 9
	if occupied+emitted >= capacity {
		t.Fatalf("provider lookup cannot enter the shared uplink: %d resident + %d TCP packets released by two ACKs, capacity %d", occupied, emitted, capacity)
	}
	if emitted == 0 {
		t.Fatal("ACKs did not release any immediately eligible data")
	}
	// At the fixture's 100 ms RTT and 12-packet window, the remaining
	// three packets must leave well before the loss-recovery timer fires.
	ctx.advance(40 * time.Millisecond)
	for i := emitted; i < 4; i++ {
		ctx.expectPacket(t, start.Add(seqnum.Size((10+i)*len(payload))), payload)
	}
	ctx.expectNoPacket(t)
}

func TestCarrierPacingLeavesApplicationLimitedWritesImmediate(t *testing.T) {
	ctx := newPTOTestContext(t)
	ctx.ep.ops.SetDelayOption(false)
	ctx.ep.EnableCarrierPacing()
	ctx.ep.mu.Lock()
	defer ctx.ep.mu.Unlock()

	start := ctx.ep.snd.SndNxt
	payload := bytes.Repeat([]byte{0x42}, ptoTestPayloadSize)
	ctx.write(payload)
	ctx.expectPacket(t, start, payload)
	ctx.write(payload)
	ctx.expectPacket(t, start.Add(seqnum.Size(len(payload))), payload)
	ctx.expectNoPacket(t)
}

// The pacing timer fires while the connection is being closed under the endpoint
// lock, so closing comes too late to stop it. Its handler runs once the lock is
// free, on a connection that is gone.
func TestCarrierPacingTimerFiresAsTheConnectionCloses(t *testing.T) {
	ctx := newPTOTestContext(t)
	ctx.ep.ops.SetDelayOption(false)
	ctx.ep.EnableCarrierPacing()
	ctx.ep.mu.Lock()
	defer ctx.ep.mu.Unlock()

	start := ctx.ep.snd.SndNxt
	payload := bytes.Repeat([]byte{0x43}, ptoTestPayloadSize)
	for i := range 14 {
		ctx.write(payload)
		if i < 10 {
			ctx.expectPacket(t, start.Add(seqnum.Size(i*len(payload))), payload)
		}
	}
	ctx.expectNoPacket(t)

	pacer := ctx.ep.newDataPacer
	fired := make(chan struct{})
	expired := pacer.timer.callback
	pacer.timer.callback = func() {
		close(fired)
		expired()
	}
	ctx.advance(100 * time.Millisecond)
	ctx.receive(t, start.Add(seqnum.Size(len(payload))), 65535, nil)
	if !pacer.timer.enabled() {
		t.Fatal("premise: no write waits for the pacing timer")
	}
	for packet := ctx.link.Read(); packet != nil; packet = ctx.link.Read() {
		packet.DecRef()
	}

	wait := pacer.timer.target.Sub(ctx.clock.NowMonotonic())
	advanced := make(chan struct{})
	go func() {
		defer close(advanced)
		ctx.clock.Advance(wait)
	}()
	<-fired
	ctx.ep.resetConnectionLocked(&tcpip.ErrConnectionReset{})
	if !pacer.timer.isUninitialized() {
		t.Fatal("premise: closing did not clean up the pacing timer")
	}
	ctx.ep.mu.Unlock()
	<-advanced
	ctx.ep.mu.Lock()
	ctx.expectNoPacket(t)
}
