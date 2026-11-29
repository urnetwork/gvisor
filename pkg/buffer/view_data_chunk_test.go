// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package buffer

import (
	"bytes"
	"testing"
)

// A view of data in a dirty pooled chunk is exactly the data; growing it
// exposes zeros.
func TestNewViewWithDataClearsTheChunkBeyondItsData(t *testing.T) {
	for _, size := range []int{0, 1, 63, 64, 65, 1100, 2048, 4000, MaxChunkSize, MaxChunkSize + 1} {
		dirty := NewViewSize(max(size, 1))
		copy(dirty.chunk.data, bytes.Repeat([]byte{0xa5}, len(dirty.chunk.data)))
		dirty.Release()
		data := bytes.Repeat([]byte{0x3c}, size)
		v := NewViewWithData(data)
		if !bytes.Equal(v.AsSlice(), data) || v.Size() != size || v.chunk.ReadRefs() != 1 || v.sharesChunk() {
			t.Fatalf("size %d: not its data in its own chunk", size)
		}
		tail := v.AvailableSize()
		v.Grow(tail)
		if !bytes.Equal(v.AsSlice()[size:], make([]byte, tail)) {
			t.Fatalf("size %d: %d grown bytes are not zero", size, tail)
		}
		v.Release()
	}
}
