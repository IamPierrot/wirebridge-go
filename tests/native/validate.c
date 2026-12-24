#include "bridge.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

static void check_ranges(void)
{
    const uint8_t data[] = {'a', 0, 'b', 0};
    wb_packet p = {.data = data, .captured = sizeof data, .reported = UINT32_MAX};
    wb_field field = {.kind = WB_CSTRING};
    wb_protocol spec = {.fields = &field, .field_count = 1};
    wb_item items[] = {{0, 0, 2, 1}, {0, 2, 2, 2}};
    wb_result r = {.fields = items, .count = 2, .consumed = sizeof data};
    assert(wb_validate(&spec, &p, &r));
    const wb_item invalid[] = {
        {1, 2, 2, 2}, {0, 2, 2, 0}, {0, 2, 2, 3},
        {0, 0, 4, 2}, {0, 2, 1, 2}, {0, 4, 0, 2},
        {0, 4, 1, 2}, {0, 2, UINT32_MAX, 2}, {0, UINT32_MAX, 2, 2},
    };
    for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++) {
        items[1] = invalid[i];
        assert(!wb_validate(&spec, &p, &r));
    }
    items[1] = (wb_item){0, 3, 1, 1};
    assert(wb_validate(&spec, &p, &r));
    r.consumed = p.captured + 1;
    assert(!wb_validate(&spec, &p, &r));
    r.consumed = 0;
    assert(!wb_validate(&spec, &p, &r));
    r.consumed = 1;
    r.fields = NULL;
    assert(!wb_validate(&spec, &p, &r));
    r.count = 0;
    assert(wb_validate(&spec, &p, &r));
    p.data = NULL;
    assert(!wb_validate(&spec, &p, &r));
}

static void check_types(void)
{
    const uint8_t data[9] = {0};
    wb_packet p = {.data = data, .captured = sizeof data};
    wb_field field = {0};
    wb_protocol spec = {.fields = &field, .field_count = 1};
    wb_item item = {.depth = 1};
    wb_result r = {.consumed = sizeof data, .fields = &item, .count = 1};
    const uint32_t widths[] = {
        [WB_BOOL] = 1, [WB_U8] = 1, [WB_I8] = 1, [WB_U16] = 2, [WB_I16] = 2,
        [WB_U32] = 4, [WB_I32] = 4, [WB_U64] = 8, [WB_I64] = 8,
    };
    for (field.kind = WB_BOOL; field.kind <= WB_I64; field.kind++) {
        for (item.length = 0; item.length <= sizeof data; item.length++) {
            assert(wb_validate(&spec, &p, &r) == (item.length == widths[field.kind]));
        }
    }
    item.offset = p.captured;
    item.length = 0;
    const uint16_t variable[] = {WB_NONE, WB_BYTES, WB_STRING};
    for (size_t i = 0; i < sizeof variable / sizeof *variable; i++) {
        field.kind = variable[i];
        assert(wb_validate(&spec, &p, &r));
    }
    field.kind = UINT16_MAX;
    assert(!wb_validate(&spec, &p, &r));
}

static void check_values(void)
{
    const uint8_t data[9] = {0};
    wb_packet p = {.data = data, .captured = sizeof data};
    wb_field field = {.kind = WB_U8};
    wb_protocol spec = {.fields = &field, .field_count = 1};
    wb_item items[] = {{.depth = 1}, {.depth = 2}};
    wb_value values[] = {{.kind = WB_U64, .number = 255, .generated = true}, {0}};
    wb_result r = {.consumed = 1, .fields = items, .values = values, .count = 1};
    assert(wb_validate(&spec, &p, &r));
    values[0].number++;
    assert(!wb_validate(&spec, &p, &r));
    values[0].kind = WB_I64;
    values[0].number = 0;
    assert(!wb_validate(&spec, &p, &r));
    field.kind = WB_BITS;
    items[0].length = 9;
    values[0] = (wb_value){.bit_offset = 7, .bit_length = 64};
    assert(wb_validate(&spec, &p, &r));
    values[0].bit_offset = 8;
    assert(!wb_validate(&spec, &p, &r));
    values[0].bit_offset = 0;
    assert(!wb_validate(&spec, &p, &r));
    field.kind = WB_EXPERT;
    values[0] = (wb_value){.kind = WB_EXPERT, .data = "warning", .size = 7};
    assert(wb_validate(&spec, &p, &r));
    r.count++;
    assert(!wb_validate(&spec, &p, &r));
    r.count--;
    values[0].size--;
    assert(!wb_validate(&spec, &p, &r));
    field.kind = WB_IPV6;
    values[0] = (wb_value){.kind = WB_IPV6, .size = 16};
    assert(!wb_validate(&spec, &p, &r));
    field.kind = WB_TIME;
    values[0] = (wb_value){.kind = WB_TIME, .nanos = 1000000000};
    assert(!wb_validate(&spec, &p, &r));
}

static void check_child_calls(void)
{
    const uint8_t data[] = {1, 2};
    wb_packet p = {.data = data, .captured = sizeof data, .reported = UINT32_MAX};
    wb_protocol spec = {0};
    wb_call calls[] = {
        {.handle = "data", .length = 2},
        {.binding = {.table = "ex.number", .number = UINT32_MAX}, .length = 1},
        {.binding = {.table = "ex.name", .kind = WB_STR, .key = "ok"}, .offset = 1, .length = 1},
    };
    wb_result r = {.consumed = 2, .call_count = 3, .calls = calls};
    assert(wb_validate(&spec, &p, &r));
    const wb_call bad[] = {
        {.length = 1},
        {.handle = "data", .offset = UINT32_MAX, .length = 1},
        {.handle = "data", .offset = 1, .length = UINT32_MAX},
        {.handle = "data", .length = 0},
        {.handle = "data", .binding = {.table = "ex.number"}, .length = 1},
        {.binding = {.table = "ex.number", .key = "bad"}, .length = 1},
        {.binding = {.table = "ex.name", .kind = WB_STR}, .length = 1},
        {.binding = {.table = "ex.name", .kind = WB_STR, .key = "ok", .number = 1}, .length = 1},
        {.binding = {.table = "ex.name", .kind = UINT8_MAX}, .length = 1},
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        calls[2] = bad[i];
        assert(!wb_validate(&spec, &p, &r));
    }
    r.calls = NULL;
    assert(!wb_validate(&spec, &p, &r));
    r.calls = calloc(WB_MAX_CALLS, sizeof *r.calls);
    r.call_text = malloc(5);
    assert(r.calls && r.call_text);
    memcpy(r.call_text, "data", 5);
    r.call_count = WB_MAX_CALLS;
    for (uint32_t i = 0; i < r.call_count; i++) {
        r.calls[i] = (wb_call){.handle = r.call_text, .length = 1};
    }
    assert(wb_validate(&spec, &p, &r));
    r.call_count++;
    assert(!wb_validate(&spec, &p, &r));
    wb_release(&r);
    assert(!r.calls && !r.call_text && !r.call_count);
}

static void check_limits_and_release(void)
{
    uint8_t *data = calloc(WB_MAX_PAYLOAD, 1);
    wb_field *fields = calloc(WB_MAX_FIELDS, sizeof *fields);
    wb_packet p = {.data = data, .captured = WB_MAX_PAYLOAD};
    wb_protocol spec = {.fields = fields, .field_count = WB_MAX_FIELDS};
    wb_result r = {
        .consumed = WB_MAX_PAYLOAD, .count = WB_MAX_FIELDS,
        .fields = calloc(WB_MAX_FIELDS, sizeof *r.fields),
        .values = calloc(WB_MAX_FIELDS, sizeof *r.values),
        .protocol = malloc(WB_MAX_TEXT + 1), .info = malloc(WB_MAX_TEXT + 1),
    };
    assert(data && fields && r.fields && r.values && r.protocol && r.info);
    memset(r.protocol, 'p', WB_MAX_TEXT + 1);
    memset(r.info, 'i', WB_MAX_TEXT + 1);
    r.protocol[WB_MAX_TEXT] = r.info[WB_MAX_TEXT] = 0;
    fields[WB_MAX_FIELDS - 1].kind = WB_CSTRING;
    for (uint32_t i = 0; i < r.count; i++) {
        r.fields[i] = (wb_item){WB_MAX_FIELDS - 1, WB_MAX_PAYLOAD - 1, 1, i % WB_MAX_DEPTH + 1};
    }
    assert(wb_validate(&spec, &p, &r));
    r.fields[WB_MAX_DEPTH].depth = WB_MAX_DEPTH + 1;
    assert(!wb_validate(&spec, &p, &r));
    r.fields[WB_MAX_DEPTH].depth = 1;
    r.count++;
    assert(!wb_validate(&spec, &p, &r));
    r.count--;
    spec.field_count++;
    assert(!wb_validate(&spec, &p, &r));
    spec.field_count--;
    p.captured++;
    assert(!wb_validate(&spec, &p, &r));
    p.captured--;
    r.protocol[WB_MAX_TEXT] = 'p';
    assert(!wb_validate(&spec, &p, &r));
    r.protocol[WB_MAX_TEXT] = 0;
    r.info[WB_MAX_TEXT] = 'i';
    assert(!wb_validate(&spec, &p, &r));
    wb_release(&r);
    assert(!r.fields && !r.values && !r.protocol && !r.info && !r.count && !r.consumed);
    wb_release(&r);
    free(fields);
    free(data);
}

int main(void)
{
    check_ranges();
    check_types();
    check_values();
    check_child_calls();
    check_limits_and_release();
}
