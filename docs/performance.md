# MMT copy and batch benchmark

Measured on Linux 7.3.9-1-cachyos amd64, Intel Core i7-9850H, Go 1.27.5, GCC 16.2.1 and Wireshark 5.0.1. Each entry is the median of five runs. Latency is elapsed time per packet averaged over each loop, not a tail percentile.

| Path | Packets/s | Latency (ns/packet) | Go heap bytes/packet | Go allocations/packet |
| --- | ---: | ---: | ---: | ---: |
| C reference | 14,582,037 | 68.58 | 0 | 0 |
| Go copy and batch | 1,253,170 | 798.0 | 312 | 3 |

## Reproduction and scope

From the module root with the SDK build prerequisites installed:

```sh
tests/bench/run.sh
sh native/tests/sanitize.sh
CC=clang sh native/tests/sanitize.sh
```

The benchmark runs five 200 ms samples per implementation with `GOMAXPROCS=1` (Go's `-cpu 1`, not CPU affinity). The `wbbench` tag keeps benchmark helpers out of normal builds. Both loops start in C with the same prepared packet: `2a 01020304 0102030405060708` (13 bytes, UDP destination 9000, no addresses or layers). Both produce `MMT`, `Type: 42` and three fields: type at offset 0, connection ID at 1 and packet number at 5, with widths 1, 4 and 8. Setup checks the batches against each other before timing.

* **C** checks the header length, formats the info text, fills a stack batch using known field slots and calls the production C validator.
* **Go** enters the SDK from C for each packet, copies the payload into Go, dispatches through the registry with caching off, formats the text and returns field IDs and ranges. Timing includes Go validation, conversion to a C-owned batch, the same C validator and batch release.

On Linux amd64 the C result occupies 133 logical bytes: 72 for `wb_result`, 48 for three `wb_item` records and 13 for the two NUL-terminated strings. The Go path requests three C heap allocations for the 61 bytes outside the result header (two strings and one item array, excluding allocator overhead). The reference uses stack and literal storage with no explicit heap allocations. `-benchmem` counts Go heap allocations only.

This measures a warm, single-threaded dispatch loop, not capture throughput or UI latency. It excludes registration, packet snapshot construction, EPAN tree and column updates, file I/O and rendering. It does not measure Wirego.

## Buffer ownership

Keep the owned copy. This comparison includes callback transitions, validation, formatting and batch construction; it cannot attribute the difference to the 13-byte copy. There is no profile here showing a need to expose borrowed memory. A borrowed slice would expire when the callback returns and could not safely be retained or handed to a goroutine.

## Native memory checks

The standalone harness links the production `validate.c` without Go or EPAN. It runs assertions with AddressSanitizer, leak detection and UndefinedBehaviorSanitizer. Cases cover malformed ranges, truncated C strings, numeric widths, invalid slots, depth jumps, maximum payload, field and text sizes, unterminated text, and releasing a rejected batch twice. GCC 16.2.1 and Clang 23.1.7 passed on Linux amd64. This is not sanitizer coverage of the entire plugin.
