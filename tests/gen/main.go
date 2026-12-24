// Command gen writes the synthetic Ethernet capture used by the examples.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func main() {
	out := flag.String("out", "testdata/mmt.pcapng", "destination pcapng file")
	flag.Parse()
	if err := os.MkdirAll(filepath.Dir(*out), 0755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, capture(), 0644); err != nil {
		log.Fatal(err)
	}
}

func capture() []byte {
	var file []byte
	block := func(kind uint32, words []uint32, data []byte) {
		padding := -len(data) & 3
		size := uint32(12 + 4*len(words) + len(data) + padding)
		file = binary.LittleEndian.AppendUint32(file, kind)
		file = binary.LittleEndian.AppendUint32(file, size)
		for _, v := range words {
			file = binary.LittleEndian.AppendUint32(file, v)
		}
		file = append(file, data...)
		file = append(file, make([]byte, padding)...)
		file = binary.LittleEndian.AppendUint32(file, size)
	}
	block(0x0a0d0d0a, []uint32{0x1a2b3c4d, 1, 0xffffffff, 0xffffffff}, nil)
	block(1, []uint32{1, 65535}, nil) // Ethernet, microsecond timestamps
	var frame uint32
	packet := func(data []byte, cut int) {
		frame++
		captured := data[:len(data)-cut]
		block(6, []uint32{0, 0, frame * 1000, uint32(len(captured)), uint32(len(data))}, captured)
	}
	udp := func(port uint16, payload []byte, cut int) {
		segment := make([]byte, 8+len(payload))
		binary.BigEndian.PutUint16(segment, 51000+uint16(frame))
		binary.BigEndian.PutUint16(segment[2:], port)
		binary.BigEndian.PutUint16(segment[4:], uint16(len(segment)))
		copy(segment[8:], payload)
		packet(ipv4(17, segment), cut)
	}

	mmt := []byte{0x2a, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8}
	udp(9000, mmt, 0)
	udp(49000, mmt, 0)
	udp(9000, mmt[:4], 0)
	udp(9000, mmt, 8) // captured length differs from reported length
	udp(9000, nil, 0)

	nested := []byte{7, 9, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12,
		0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
		0xfe, 0xd4, 0xfe, 0xc0, 0x1d, 0xfe, 0xff,
		0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 1, 0}
	udp(49001, append(nested, "OKπ!go!\x00\xde\xad\xbe\xef"...), 0)
	udp(49002, []byte("WBd"), 0)
	udp(49000, []byte("WBh"), 0)
	udp(49000, []byte("NO!"), 0)

	// Two media_type sub-buffers share one TCP segment and frame number.
	post := func(body string) string {
		return fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-wirebridge\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}
	tcp := []byte{0xc3, 0x50, 0, 80, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0}
	packet(ipv4(6, append(tcp, post("WBa")+post("WBb")...)), 0)

	udp(49003, []byte("A1"), 0)
	udp(49004, []byte("B2"), 0)
	udp(49000, []byte("A3"), 0)
	udp(49000, []byte("B4"), 0)

	probe := []byte("META")
	udp(49005, probe, 0)
	udp(49005, probe, 3)
	packet(ethernet(0x88b5, probe), 0)
	udp(49005, append(probe, make([]byte, 60000)...), 0)
	for op := byte(0); op < 16; op++ {
		udp(49005, []byte{op, 'x'}, 0)
	}
	udp(49005, probe, 0) // dissection must survive all preceding bad callbacks
	return file
}

func ethernet(kind uint16, payload []byte) []byte {
	frame := []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1}
	return append(binary.BigEndian.AppendUint16(frame, kind), payload...)
}

func ipv4(protocol byte, segment []byte) []byte {
	ip := []byte{0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, protocol, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2}
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(segment)))
	binary.BigEndian.PutUint16(ip[10:], checksum(ip, 0))
	if protocol == 6 {
		pseudo := uint32(protocol) + uint32(len(segment))
		for i := 12; i < len(ip); i += 2 {
			pseudo += uint32(binary.BigEndian.Uint16(ip[i:]))
		}
		binary.BigEndian.PutUint16(segment[16:], checksum(segment, pseudo))
	}
	return ethernet(0x0800, append(ip, segment...))
}

func checksum(data []byte, sum uint32) uint16 {
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
