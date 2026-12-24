// Package wirebridge registers Go dissectors as a native Wireshark plugin.
// Register protocols in init in a main package, leave main empty and build
// with CGO_ENABLED=1 go build -buildmode=c-shared -o plugin.so .
//
// Dissect and Match receive Go-owned, read-only packet snapshots and may run
// repeatedly, out of order or concurrently. Return a zero Result to decline
// a packet. A successful dissection returns an accepted Result whose fields
// refer to registered IDs and ranges within the captured packet data.
package wirebridge
