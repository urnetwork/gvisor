// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

// Inbound dispatch must not copy a complete packet for its temporary parser
// view, but a genuine independent view still owns the original bytes.
package ipv4

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// Observes synchronous UDP dispatch without installing a receiver that
// retains another packet or chunks of its data.
type ipv4IngressFixture struct {
	stack            *stack.Stack
	link             *channel.Endpoint
	localAddress     tcpip.Address
	deliveryCount    int
	deliveredId      stack.TransportEndpointID
	deliveredHeader  *byte
	deliveredPayload []byte
}

// Sets the same local-source check used by the TUN stack.
func newIpv4IngressFixture(t *testing.T) *ipv4IngressFixture {
	t.Helper()
	fixture := &ipv4IngressFixture{
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			HandleLocal:        true,
		}),
		link:         channel.New(4, 1500, ""),
		localAddress: tcpip.AddrFrom4([4]byte{192, 0, 2, 11}),
	}
	t.Cleanup(func() {
		fixture.stack.Close()
		fixture.link.Close()
		fixture.stack.Wait()
	})
	fixture.stack.SetTransportProtocolHandler(header.UDPProtocolNumber, func(id stack.TransportEndpointID, packet *stack.PacketBuffer) bool {
		fixture.deliveryCount++
		fixture.deliveredId = id
		fixture.deliveredHeader = &packet.NetworkHeader().Slice()[0]
		fixture.deliveredPayload = packet.Data().AsRange().ToSlice()
		return true
	})
	const nicId = tcpip.NICID(1)
	if err := fixture.stack.CreateNIC(nicId, fixture.link); err != nil {
		t.Fatalf("create NIC: %v", err)
	}
	if err := fixture.stack.AddProtocolAddress(nicId, tcpip.ProtocolAddress{
		Protocol:          ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: fixture.localAddress, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("assign synthetic local address: %v", err)
	}
	return fixture
}

// Installs a real ipv4 prerouting rule, leaving the rest of the table intact.
func (self *ipv4IngressFixture) setPreroutingRule(target stack.Target) {
	tables := self.stack.IPTables()
	table := tables.GetTable(stack.NATID, false)
	table.Rules = append([]stack.Rule(nil), table.Rules...)
	table.Rules[table.BuiltinChains[stack.Prerouting]] = stack.Rule{Filter: stack.EmptyFilter4(), Target: target}
	tables.ReplaceTable(stack.NATID, table, false)
}

// Keeps only an address for identity comparison; it does not create a second
// gVisor view into the packet before the real receive path.
type ipv4IngressTestPacket struct {
	packet       *stack.PacketBuffer
	originalRoot *byte
	payload      []byte
	releases     int
}

// Builds one valid contiguous tunnel-MTU datagram. The checksum control
// changes only the IP checksum after the bytes have been constructed.
func newIpv4IngressTestPacket(t *testing.T, sourceAddress, destinationAddress tcpip.Address, invalidChecksum bool) *ipv4IngressTestPacket {
	t.Helper()
	const packetSize = 1280
	wire := make([]byte, packetSize)
	udpBytes := wire[header.IPv4MinimumSize:]
	payload := udpBytes[header.UDPMinimumSize:]
	for index := range payload {
		payload[index] = byte(index*37 + 11)
	}
	header.UDP(udpBytes).Encode(&header.UDPFields{SrcPort: 42000, DstPort: 443, Length: uint16(len(udpBytes))})
	ipHeader := header.IPv4(wire[:header.IPv4MinimumSize])
	ipHeader.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(wire)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     sourceAddress,
		DstAddr:     destinationAddress,
	})
	checksum := ^ipHeader.CalculateChecksum()
	if invalidChecksum {
		checksum ^= 1
	}
	ipHeader.SetChecksum(checksum)

	view := buffer.NewViewWithData(wire)
	owner := &ipv4IngressTestPacket{originalRoot: &view.AsSlice()[0], payload: payload}
	owner.packet = stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload:   buffer.MakeWithView(view),
		OnRelease: func() { owner.releases++ },
	})
	t.Cleanup(func() {
		if owner.packet != nil {
			owner.packet.DecRef()
		}
	})
	return owner
}

// The link borrows the creator's reference on both delivery and drop.
func (self *ipv4IngressTestPacket) requireOneRelease(t *testing.T) {
	t.Helper()
	if self.releases != 0 {
		t.Fatalf("the link released the borrowed packet %d times", self.releases)
	}
	self.packet.DecRef()
	self.packet = nil
	if self.releases != 1 {
		t.Fatalf("releasing the only packet owner ran %d release callbacks", self.releases)
	}
}

// Checks the actual forwarded tuple and body independently of pointer identity.
func (self *ipv4IngressFixture) requireDelivered(t *testing.T, packet *ipv4IngressTestPacket, sourceAddress tcpip.Address, destinationPort uint16) {
	t.Helper()
	want := stack.TransportEndpointID{
		RemoteAddress: sourceAddress,
		RemotePort:    42000,
		LocalAddress:  self.localAddress,
		LocalPort:     destinationPort,
	}
	if self.deliveryCount != 1 || self.deliveredId != want || !bytes.Equal(self.deliveredPayload, packet.payload) {
		t.Fatalf("dispatches=%d, tuple correct=%t, payload preserved=%t",
			self.deliveryCount, self.deliveredId == want, bytes.Equal(self.deliveredPayload, packet.payload))
	}
}

// With no independent view, the ordinary link-to-UDP path must keep the
// original contiguous storage across the IPv4 header refresh.
func TestIpv4IngressReleasesTemporaryParserViewBeforeDispatch(t *testing.T) {
	fixture := newIpv4IngressFixture(t)
	sourceAddress := tcpip.AddrFrom4([4]byte{198, 51, 100, 21})
	packet := newIpv4IngressTestPacket(t, sourceAddress, fixture.localAddress, false)
	fixture.link.InjectInbound(ProtocolNumber, packet.packet)
	fixture.requireDelivered(t, packet, sourceAddress, 443)
	if fixture.deliveredHeader != packet.originalRoot {
		t.Fatal("the inbound parser's own view forced a copy of the packet")
	}
	packet.requireOneRelease(t)
}

// Holds a real extra owner through the stock destination-NAT target, after
// IPv4 validation has finished. Unlike the parser view, this view is needed.
type ipv4IngressRetainingDnat struct {
	target stack.DNATTarget
	held   *buffer.View
}

// The prerouting hook invokes the actual translator and its normal verdict.
func (self *ipv4IngressRetainingDnat) Action(packet *stack.PacketBuffer, hook stack.Hook, route *stack.Route, addressEndpoint stack.AddressableEndpoint) (stack.RuleVerdict, int) {
	self.held = packet.NetworkHeader().View()
	return self.target.Action(packet, hook, route, addressEndpoint)
}

// A packet for an unassigned destination is delivered only if its translated
// header is read after prerouting. An independent clone keeps the old header.
func TestIpv4IngressRefreshesDnatHeaderAndRetainsIndependentView(t *testing.T) {
	fixture := newIpv4IngressFixture(t)
	sourceAddress := tcpip.AddrFrom4([4]byte{198, 51, 100, 21})
	originalDestination := tcpip.AddrFrom4([4]byte{203, 0, 113, 57})
	const translatedPort = 8443
	target := &ipv4IngressRetainingDnat{target: stack.DNATTarget{
		Addr:            fixture.localAddress,
		Port:            translatedPort,
		NetworkProtocol: ProtocolNumber,
		ChangeAddress:   true,
		ChangePort:      true,
	}}
	t.Cleanup(func() {
		if target.held != nil {
			target.held.Release()
		}
	})
	fixture.setPreroutingRule(target)
	packet := newIpv4IngressTestPacket(t, sourceAddress, originalDestination, false)
	fixture.link.InjectInbound(ProtocolNumber, packet.packet)
	fixture.requireDelivered(t, packet, sourceAddress, translatedPort)
	if target.held == nil || fixture.deliveredHeader == &target.held.AsSlice()[0] {
		t.Fatal("the translation did not isolate an independently held view")
	}
	if got := header.IPv4(packet.packet.NetworkHeader().Slice()); !got.IsChecksumValid() || got.DestinationAddress() != fixture.localAddress {
		t.Fatal("the translated IPv4 header is not valid")
	}
	packet.requireOneRelease(t)
	if got := header.IPv4(target.held.AsSlice()); !got.IsChecksumValid() || got.DestinationAddress() != originalDestination {
		t.Fatal("prerouting or packet release changed the retained original header")
	}
}

// Each existing drop keeps its counter and releases the parser view. Accessing
// the sole surviving packet header must not copy for a view left behind.
func TestIpv4IngressDropPathsReleaseTheirParserView(t *testing.T) {
	externalAddress := tcpip.AddrFrom4([4]byte{198, 51, 100, 21})
	loopbackAddress := tcpip.AddrFrom4([4]byte{127, 0, 0, 1})
	for _, reason := range []string{"checksum", "loopback-source", "loopback-destination", "self-source", "prerouting"} {
		fixture := newIpv4IngressFixture(t)
		sourceAddress, destinationAddress := externalAddress, fixture.localAddress
		stats := fixture.stack.Stats().IP
		var counter *tcpip.StatCounter
		switch reason {
		case "checksum":
			counter = stats.MalformedPacketsReceived
		case "loopback-source":
			sourceAddress, counter = loopbackAddress, stats.InvalidSourceAddressesReceived
		case "loopback-destination":
			destinationAddress, counter = loopbackAddress, stats.InvalidDestinationAddressesReceived
		case "self-source":
			sourceAddress, counter = fixture.localAddress, stats.InvalidSourceAddressesReceived
		case "prerouting":
			counter = stats.IPTablesPreroutingDropped
			fixture.setPreroutingRule(&stack.DropTarget{NetworkProtocol: ProtocolNumber})
		}
		packet := newIpv4IngressTestPacket(t, sourceAddress, destinationAddress, reason == "checksum")
		fixture.link.InjectInbound(ProtocolNumber, packet.packet)
		if counter.Value() != 1 || fixture.deliveryCount != 0 {
			t.Fatalf("%s: drop counter=%d, dispatches=%d", reason, counter.Value(), fixture.deliveryCount)
		}
		if got := packet.packet.NetworkHeader().Slice(); len(got) == 0 || &got[0] != packet.originalRoot {
			t.Fatalf("%s: a parser view still forced a copy after drop", reason)
		}
		packet.requireOneRelease(t)
	}
}
