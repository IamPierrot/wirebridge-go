//go:build wbbench

package native

/*
#include "bridge.h"
#include <stdio.h>
#include <string.h>

static wb_registry wb_bench_registry;
static const uint8_t wb_mmt[] = {0x2a, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8};
static wb_packet wb_sample = {
    .data = wb_mmt, .captured = sizeof wb_mmt, .reported = sizeof wb_mmt,
    .number = 1, .has_ports = true, .src_port = 12345, .dst_port = 9000,
};

static bool wb_reference(const wb_packet *p, wb_result *out, wb_item fields[3], char info[16]) {
    if (p->captured < 13) return false;
    snprintf(info, 16, "Type: %u", (unsigned)p->data[0]);
    fields[0] = (wb_item){0, 0, 1, 1};
    fields[1] = (wb_item){1, 1, 4, 1};
    fields[2] = (wb_item){2, 5, 8, 1};
    *out = (wb_result){p->captured, 3, "MMT", info, fields};
    return true;
}

static bool wb_prepare_mmt(void) {
    if (wb_freeze(&wb_bench_registry) != WB_OK || wb_bench_registry.count != 1) return false;
    wb_result ref, got = {0};
    wb_item fields[3];
    char info[16];
    bool ok = wb_reference(&wb_sample, &ref, fields, info) &&
        wb_dispatch(0, -1, &wb_sample, &got) == WB_OK &&
        wb_validate(wb_bench_registry.protocols, &wb_sample, &got) &&
        got.consumed == ref.consumed && got.count == ref.count &&
        got.protocol && !strcmp(got.protocol, ref.protocol) &&
        got.info && !strcmp(got.info, ref.info) &&
        !memcmp(got.fields, fields, sizeof fields);
    wb_release(&got);
    return ok;
}

static bool wb_run_mmt(uint64_t n, bool use_go) {
    const wb_protocol *proto = wb_bench_registry.protocols;
    while (n--) {
        wb_result out = {0};
        if (use_go) {
            bool ok = wb_dispatch(0, -1, &wb_sample, &out) == WB_OK &&
                wb_validate(proto, &wb_sample, &out);
            wb_release(&out);
            if (!ok) return false;
        } else {
            wb_item fields[3];
            char info[16];
            if (!wb_reference(&wb_sample, &out, fields, info) ||
                !wb_validate(proto, &wb_sample, &out)) return false;
        }
    }
    return true;
}
*/
import "C"

func prepareMMT() bool { return bool(C.wb_prepare_mmt()) }

func runMMT(n int, useGo bool) bool { return bool(C.wb_run_mmt(C.uint64_t(n), C.bool(useGo))) }
