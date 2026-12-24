//go:build integration

package integration

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

type tcpSegment struct {
	seq  uint32
	data string
}

// A raw-IP pcap with a SYN and one direction of TCP data. Explicit sequence
// numbers let the traces contain gaps and duplicates independent of file order.
func tcpCapture(t *testing.T, h *host, segments ...tcpSegment) {
	t.Helper()
	var capture []byte
	words := func(values ...uint32) {
		for _, v := range values {
			capture = binary.LittleEndian.AppendUint32(capture, v)
		}
	}
	words(0xa1b2c3d4, 0x00040002, 0, 0, 65535, 101)
	for i, seg := range append([]tcpSegment{{}}, segments...) {
		pkt := []byte{
			0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
			0xc3, 0x50, 0xbf, 0x72, 0, 0, 0, 0, 0, 0, 0, 1, 0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0,
		}
		if i == 0 {
			pkt[31], pkt[33] = 0, 0x02
		}
		pkt = append(pkt, seg.data...)
		binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
		binary.BigEndian.PutUint32(pkt[24:], seg.seq)
		binary.BigEndian.PutUint16(pkt[10:], tcpChecksum(pkt[:20], 0))
		binary.BigEndian.PutUint16(pkt[36:], tcpChecksum(pkt[12:], uint32(6+len(pkt)-20)))
		words(1, uint32(i)*100, uint32(len(pkt)), uint32(len(pkt)))
		capture = append(capture, pkt...)
	}
	if err := os.WriteFile(h.capture, capture, 0600); err != nil {
		t.Fatal(err)
	}
}

func tcpChecksum(data []byte, sum uint32) uint16 {
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func TestTCP(t *testing.T) {
	h := isolate(t)
	h.install("testdata/tcp")
	const selector = "tcp.port==49010,"
	t.Run("Decode As", func(t *testing.T) {
		tcpCapture(t, h, tcpSegment{seq: 1, data: "\x00\x02ok"})
		equal(t, h.fields("wbtcp || wbalternate", "frame.number"), "")
		for _, name := range []string{"wbtcp", "wbalternate"} {
			equal(t, h.read("-d", selector+name, "-Y", name, "-T", "fields", "-e", "frame.number", "-e", name+".message"), "2\tok")
		}
	})
	for _, tc := range []struct {
		name, want string
		segments   []tcpSegment
		wire       string
	}{
		{name: "segmented", want: "4\thello",
			segments: []tcpSegment{{seq: 1, data: "\x00\x05he"}, {seq: 5, data: "ll"}, {seq: 7, data: "o"}}},
		{name: "split header", want: "4\thello",
			segments: []tcpSegment{{seq: 1, data: "\x00"}, {seq: 2, data: "\x05he"}, {seq: 5, data: "llo"}}},
		{name: "multiple PDUs", want: "2\tone,two",
			segments: []tcpSegment{{seq: 1, data: "\x00\x03one\x00\x03two"}}},
		{name: "complete and partial", want: "2\tone\n3\ttwo",
			segments: []tcpSegment{{seq: 1, data: "\x00\x03one\x00\x03t"}, {seq: 9, data: "wo"}}},
		{name: "retransmission", want: "4\thello", wire: "1\t4\n1\t4\n5\t3",
			segments: []tcpSegment{{seq: 1, data: "\x00\x05he"}, {seq: 1, data: "\x00\x05he"}, {seq: 5, data: "llo"}}},
		{name: "out of order", want: "4\thello", wire: "1\t3\n6\t2\n4\t2",
			segments: []tcpSegment{{seq: 1, data: "\x00\x05h"}, {seq: 6, data: "lo"}, {seq: 4, data: "el"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tcpCapture(t, h, tc.segments...)
			args := []string{"-d", selector + "wbtcp", "-o", "tcp.desegment_tcp_streams:TRUE", "-o", "tcp.reassemble_out_of_order:TRUE"}
			if tc.wire != "" {
				// Sequence ranges prove the gap/duplicate without relying on TCP's timing heuristics.
				equal(t, h.read(append(args, "-Y", "tcp.len > 0", "-T", "fields", "-e", "tcp.seq_raw", "-e", "tcp.len")...), tc.wire)
			}
			args = append(args, "-Y", "wbtcp", "-T", "fields", "-e", "frame.number", "-e", "wbtcp.message")
			equal(t, h.read(args...), tc.want)
			equal(t, h.read(append(args, "-2")...), tc.want)
		})
	}
	t.Run("disabled", func(t *testing.T) {
		tcpCapture(t, h, tcpSegment{seq: 1, data: "\x00\x05he"}, tcpSegment{seq: 5, data: "llo"})
		equal(t, h.read("-d", selector+"wbtcp", "-o", "tcp.desegment_tcp_streams:FALSE", "-Y", "wbtcp", "-T", "fields", "-e", "frame.number"), "")
	})
	t.Run("unsupported Decode As", func(t *testing.T) {
		for line := range strings.SplitSeq(h.run("-G", "dissector-tables"), "\n") {
			table, _, _ := strings.Cut(line, "\t")
			if !strings.HasSuffix(line, "Decode As not supported") || !strings.HasPrefix(table, "tcp.") {
				continue
			}
			h.env = append(h.env, "WB_INVALID="+table)
			_, diag := h.tshark("-G", "protocols")
			if !strings.Contains(diag, "wirebridge: "+table+":") {
				t.Fatalf("unsupported table not rejected: %s", diag)
			}
			return
		}
		t.Fatal("no unsupported TCP table found")
	})
}
