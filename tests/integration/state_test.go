//go:build integration

package integration

import (
	"encoding/binary"
	"os"
	"testing"
)

func TestState(t *testing.T) {
	h := isolate(t)
	h.install("testdata/state")
	// Classic little-endian pcap, LINKTYPE_RAW. Interleave two UDP flows;
	// frame 3 is rejected after staging writes, frame 4 reverses frame 1.
	var capture []byte
	words := func(values ...uint32) {
		for _, v := range values {
			capture = binary.LittleEndian.AppendUint32(capture, v)
		}
	}
	words(0xa1b2c3d4, 0x00040002, 0, 0, 65535, 101)
	packet := func(src, dst byte, sport, dport uint16, payload byte) {
		words(1, 0, 29, 29)
		capture = append(capture, 0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0xf6, 0xcc,
			192, 0, 2, src, 192, 0, 2, dst)
		capture = binary.BigEndian.AppendUint16(capture, sport)
		capture = binary.BigEndian.AppendUint16(capture, dport)
		capture = append(capture, 0, 9, 0, 0, payload)
	}
	packet(1, 2, 51000, 49064, 1)
	packet(1, 2, 51001, 49064, 1)
	packet(1, 2, 51000, 49064, 0)
	packet(2, 1, 49064, 51000, 1)
	packet(1, 2, 51001, 49064, 1)
	if err := os.WriteFile(h.capture, capture, 0600); err != nil {
		t.Fatal(err)
	}
	for _, pass := range []struct{ name, flags string }{
		{name: "single", flags: " visited=false replay=false saved=false"},
		{name: "two-pass", flags: " visited=true replay=true saved=true"},
	} {
		t.Run(pass.name, func(t *testing.T) {
			run := *h
			run.t = t
			args := []string{"-Y", "wbstate", "-T", "fields", "-e", "frame.number", "-e", "_ws.col.info"}
			if pass.name == "two-pass" {
				args = append(args, "-2")
			}
			equal(t, run.read(args...), "1\t1/1/1"+pass.flags+"\n2\t2/1/1"+pass.flags+
				"\n4\t3/2/1"+pass.flags+"\n5\t4/2/1"+pass.flags)
		})
	}
}
