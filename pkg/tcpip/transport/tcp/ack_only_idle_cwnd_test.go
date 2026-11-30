package tcp

import (
	"bytes"
	"testing"
	"time"
)

func TestAckOnlyDoesNotKeepIdleCongestionWindow(t *testing.T) {
	for _, receiveBeforeWrite := range []bool{false, true} {
		name := "no receive"
		if receiveBeforeWrite {
			name = "ack only before write"
		}
		t.Run(name, func(t *testing.T) {
			ctx := privateRACKSafetyContextWithResolution(t, 0)
			ctx.ep.mu.Lock()
			defer ctx.ep.mu.Unlock()
			sender := ctx.ep.snd
			sender.SndCwnd = InitialCwnd + 4
			idleTimeout := sender.RTO
			ctx.advance(idleTimeout / 2)
			if receiveBeforeWrite {
				ctx.receive(t, sender.SndUna, 65535, []byte{0x01})
				ack := ctx.link.Read()
				if ack == nil {
					t.Fatal("incoming data did not produce an ACK")
				}
				ack.DecRef()
				ctx.expectNoPacket(t)
			}
			ctx.advance(idleTimeout - idleTimeout/2 + time.Millisecond)
			payloadSize := sender.MaxPayloadSize
			ctx.write(bytes.Repeat([]byte{0x22}, (InitialCwnd+4)*payloadSize))
			count := 0
			for packet := ctx.link.Read(); packet != nil; packet = ctx.link.Read() {
				packet.DecRef()
				count++
			}
			if count != InitialCwnd || sender.SndCwnd != InitialCwnd {
				t.Fatalf("idle restart emitted %d packets with cwnd %d, want %d", count, sender.SndCwnd, InitialCwnd)
			}
		})
	}
}
