#include "bridge.h"
#include <stdlib.h>
#include <string.h>

static bool valid_length(const wb_field *field, const uint8_t *data, uint32_t length)
{
    switch (field->kind) {
    case WB_BOOL: case WB_U8: case WB_I8: return length == 1;
    case WB_U16: case WB_I16: return length == 2;
    case WB_U32: case WB_I32: case WB_FLOAT: case WB_IPV4: return length == 4;
    case WB_U64: case WB_I64: case WB_DOUBLE: return length == 8;
    case WB_TIME: return length == 4 || length == 8;
    case WB_MAC: return length == 6;
    case WB_IPV6: return length == 16;
    case WB_CSTRING:
        return length && data[length - 1] == 0 && !memchr(data, 0, length - 1);
    case WB_STRING: case WB_NONE: case WB_BYTES: return true;
    default: return false;
    }
}

static bool valid_value(const wb_field *field, const wb_value *v, const uint8_t *data, uint32_t length)
{
    if (field->kind == WB_BITS) {
        return v && !v->kind && v->bit_offset < 8 && v->bit_length && v->bit_length <= 64 &&
               length == (v->bit_offset + v->bit_length + 7u) / 8u;
    }
    if (v && (v->bit_offset || v->bit_length || v->size > WB_MAX_TEXT)) return false;
    if (field->kind == WB_EXPERT) {
        return !v || (!v->generated && (!v->kind || (v->kind == WB_EXPERT && v->data &&
               v->size && strnlen(v->data, v->size + 1) == v->size)));
    }
    if (!v || !v->kind) return valid_length(field, data, length);

    int64_t n = (int64_t)v->number;
    switch (field->kind) {
    case WB_BOOL: return v->kind == WB_BOOL && v->number <= 1;
    case WB_U8: return v->kind == WB_U64 && v->number <= UINT8_MAX;
    case WB_U16: return v->kind == WB_U64 && v->number <= UINT16_MAX;
    case WB_U32: return v->kind == WB_U64 && v->number <= UINT32_MAX;
    case WB_U64: return v->kind == WB_U64;
    case WB_I8: return v->kind == WB_I64 && n >= INT8_MIN && n <= INT8_MAX;
    case WB_I16: return v->kind == WB_I64 && n >= INT16_MIN && n <= INT16_MAX;
    case WB_I32: return v->kind == WB_I64 && n >= INT32_MIN && n <= INT32_MAX;
    case WB_I64: return v->kind == WB_I64;
    case WB_STRING: case WB_CSTRING:
        return v->kind == WB_STRING && v->data && strnlen(v->data, v->size + 1) == v->size;
    case WB_BYTES: case WB_IPV4: case WB_IPV6: case WB_MAC:
        return v->kind == field->kind && v->data &&
               valid_length(field, (const uint8_t *)v->data, v->size);
    case WB_FLOAT: return v->kind == WB_FLOAT && v->number <= UINT32_MAX;
    case WB_DOUBLE: return v->kind == WB_DOUBLE;
    case WB_TIME: return v->kind == WB_TIME && v->nanos < 1000000000u;
    default: return false;
    }
}

bool wb_validate(const wb_protocol *spec, const wb_packet *packet, const wb_result *result)
{
    if (!spec || !packet || !result || !packet->data || packet->captured > WB_MAX_PAYLOAD ||
        !result->consumed || result->consumed > packet->captured ||
        spec->field_count > WB_MAX_FIELDS || (spec->field_count && !spec->fields) ||
        result->count > WB_MAX_FIELDS || (result->count && !result->fields) ||
        (result->protocol && strnlen(result->protocol, WB_MAX_TEXT + 1) > WB_MAX_TEXT) ||
        (result->info && strnlen(result->info, WB_MAX_TEXT + 1) > WB_MAX_TEXT)) {
        return false;
    }
    uint32_t limit = packet->captured;
    if (result->desegment_length) {
        if (!packet->can_desegment || packet->reported != limit || result->consumed != limit ||
            result->desegment_offset >= limit || (!result->desegment_offset && result->count)) {
            return false;
        }
        uint32_t room = WB_MAX_PAYLOAD - (limit - result->desegment_offset);
        if (!room || result->desegment_length < WB_ONE_MORE_SEGMENT || result->desegment_length > (int32_t)room) {
            return false;
        }
        limit = result->desegment_offset;
    } else if (result->desegment_offset) {
        return false;
    }
    uint32_t depth = 0;
    for (uint32_t i = 0; i < result->count; i++) {
        const wb_item *item = &result->fields[i];
        if (!item->depth || item->depth > depth + 1 || item->depth > WB_MAX_DEPTH ||
            item->slot >= spec->field_count || item->offset > limit ||
            item->length > limit - item->offset ||
            (i && item->depth > depth && spec->fields[result->fields[i - 1].slot].kind == WB_EXPERT) ||
            !valid_value(&spec->fields[item->slot], result->values ? &result->values[i] : NULL,
                         packet->data + item->offset, item->length)) {
            return false;
        }
        depth = item->depth;
    }
    return true;
}

void wb_release(wb_result *result)
{
    free(result->fields);
    free(result->values);
    free(result->protocol);
    free(result->info);
    *result = (wb_result){0};
}
