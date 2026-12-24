#include "native.h"
#include <string.h>

proto_item *wb_add_value(proto_tree *tree, packet_info *pi, tvbuff_t *tvb, wb_handle *h,
                         const wb_field *f, const wb_item *item, const wb_value *v)
{
    unsigned start = item->offset, length = item->length;
    if (f->kind == WB_EXPERT) {
        return proto_tree_add_expert_format(tree, pi, &h->expert, tvb, start, length,
                                            "%s", v && v->kind ? v->data : f->name);
    }
    if (f->kind == WB_BITS) {
        return proto_tree_add_bits_item(tree, h->hf, tvb, start * 8 + v->bit_offset,
                                        v->bit_length, h->encoding);
    }
    if (!v || !v->kind) {
        return proto_tree_add_item(tree, h->hf, tvb, start, length, h->encoding);
    }
    uint64_t n = v->number;
    switch (f->kind) {
    case WB_BOOL:
        return proto_tree_add_boolean(tree, h->hf, tvb, start, length, n && f->bitmask ? f->bitmask : n);
    case WB_U8: case WB_U16: case WB_U32:
        return proto_tree_add_uint(tree, h->hf, tvb, start, length, (uint32_t)n);
    case WB_U64:
        return proto_tree_add_uint64(tree, h->hf, tvb, start, length, n);
    case WB_I8: case WB_I16: case WB_I32:
        return proto_tree_add_int(tree, h->hf, tvb, start, length, (int32_t)n);
    case WB_I64:
        return proto_tree_add_int64(tree, h->hf, tvb, start, length, (int64_t)n);
    case WB_STRING: case WB_CSTRING:
        return proto_tree_add_string(tree, h->hf, tvb, start, length, v->data);
    case WB_BYTES:
        return proto_tree_add_bytes_with_length(tree, h->hf, tvb, start, length,
                                                (const uint8_t *)v->data, v->size);
    case WB_MAC:
        return proto_tree_add_ether(tree, h->hf, tvb, start, length, (const uint8_t *)v->data);
    case WB_IPV4: {
        ws_in4_addr a;
        memcpy(&a, v->data, sizeof a);
        return proto_tree_add_ipv4(tree, h->hf, tvb, start, length, a);
    }
    case WB_IPV6: {
        ws_in6_addr a;
        memcpy(&a, v->data, sizeof a);
        return proto_tree_add_ipv6(tree, h->hf, tvb, start, length, &a);
    }
    case WB_FLOAT: {
        uint32_t bits = (uint32_t)n;
        float value;
        memcpy(&value, &bits, sizeof value);
        return proto_tree_add_float(tree, h->hf, tvb, start, length, value);
    }
    case WB_DOUBLE: {
        double value;
        memcpy(&value, &n, sizeof value);
        return proto_tree_add_double(tree, h->hf, tvb, start, length, value);
    }
    case WB_TIME: {
        nstime_t value = {.secs = (int64_t)n, .nsecs = (int)v->nanos};
        return proto_tree_add_time(tree, h->hf, tvb, start, length, &value);
    }
    default: g_assert_not_reached();
    }
}
