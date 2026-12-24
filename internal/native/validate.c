#include "bridge.h"
#include <stdlib.h>
#include <string.h>

static bool valid_length(const wb_field *field, const uint8_t *data, uint32_t length)
{
    switch (field->kind) {
    case WB_BOOL: case WB_U8: case WB_I8: return length == 1;
    case WB_U16: case WB_I16: return length == 2;
    case WB_U32: case WB_I32: return length == 4;
    case WB_U64: case WB_I64: return length == 8;
    case WB_CSTRING:
        return length && data[length - 1] == 0 && !memchr(data, 0, length - 1);
    case WB_STRING: case WB_NONE: case WB_BYTES: return true;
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
            !valid_length(&spec->fields[item->slot], packet->data + item->offset, item->length)) {
            return false;
        }
        depth = item->depth;
    }
    return true;
}

void wb_release(wb_result *result)
{
    free(result->fields);
    free(result->protocol);
    free(result->info);
    *result = (wb_result){0};
}
