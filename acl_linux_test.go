package main

import (
	"encoding/binary"
	"testing"
)

func TestPOSIXACL(t *testing.T) {
	makeACL := func(uid uint32, rights, mask uint16) []byte {
		le := binary.LittleEndian
		b := le.AppendUint32(nil, 2)
		for _, item := range [][3]uint32{{1, 7, ^uint32(0)}, {2, uint32(rights), uid}, {4, 5, ^uint32(0)}, {16, uint32(mask), ^uint32(0)}, {32, 5, ^uint32(0)}} {
			b = le.AppendUint16(b, uint16(item[0]))
			b = le.AppendUint16(b, uint16(item[1]))
			b = le.AppendUint32(b, item[2])
		}
		return b
	}
	safe := makeACL(2002, 7, 5)
	if !safeACL(safe, 7, 5) || !serviceTraversal(safe) || safeACL(safe, 7, 0) {
		t.Fatal("mask handling")
	}
	if serviceTraversal(makeACL(1000, 4, 5)) || !serviceTraversal(makeACL(1000, 7, 5)) {
		t.Fatal("service uid precedence")
	}
	for _, v := range [][]byte{nil, safe[:len(safe)-1], makeACL(2222, 7, 7), makeACL(^uint32(0), 5, 5), makeACL(1, 8, 5)} {
		if safeACL(v, 7, 5) {
			t.Fatal("accepted invalid or writable ACL")
		}
	}
	for _, i := range []int{0, 4, 6, 12, 20, 28, 36} {
		bad := append([]byte(nil), safe...)
		bad[i] = 255
		if safeACL(bad, 7, 5) {
			t.Fatalf("malformed entry %d", i)
		}
	}
}
