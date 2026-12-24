#include "native.h"
#include <epan/exceptions.h>

// EPAN aborts on duplicate table names. Check the entire bundle before any
// registration, including bindings which might otherwise replace a native key.
bool wb_check_tables(const wb_registry *registry)
{
    const char *names[WB_MAX_TABLES];
    uint32_t count = 0;
    for (uint32_t i = 0; i < registry->count; i++) {
        const wb_protocol *spec = &registry->protocols[i];
        if (spec->table_count > WB_MAX_TABLES - count || (spec->table_count && !spec->tables)) {
            return false;
        }
        for (uint32_t j = 0; j < spec->table_count; j++) {
            const wb_table *t = &spec->tables[j];
            if (!t->name || !*t->name || strnlen(t->name, WB_MAX_TEXT + 1) > WB_MAX_TEXT ||
                !t->table || !*t->table || strnlen(t->table, WB_MAX_TEXT + 1) > WB_MAX_TEXT ||
                t->kind > WB_STR || find_dissector_table(t->table)) {
                return false;
            }
            for (uint32_t k = 0; k < count; k++) {
                if (!strcmp(t->table, names[k])) {
                    return false;
                }
            }
            names[count++] = t->table;
        }
    }
    return true;
}

bool wb_resolve_calls(const wb_result *result, wb_target *targets)
{
    for (uint32_t i = 0; i < result->call_count; i++) {
        const wb_call *call = &result->calls[i];
        if (call->handle) {
            targets[i].handle = find_dissector(call->handle);
            if (!targets[i].handle) {
                return false;
            }
        } else {
            if (!wb_valid_binding(&call->binding)) {
                return false;
            }
            targets[i].table = find_dissector_table(call->binding.table);
        }
    }
    return true;
}

// Nested callbacks run synchronously on the host thread. Bound both cycles
// and fan-out across the whole call chain, including re-entry via EPAN.
void wb_call_children(const wb_result *result, const wb_target *targets, tvbuff_t *tvb,
                      packet_info *pi, proto_tree *tree)
{
    static thread_local unsigned depth, remaining;
    if (!depth) {
        remaining = 64;
    }
    if (depth == 8) {
        wb_diagnostic("child", "nesting limit reached");
        return;
    }
    depth++;
    const char *proto = pi->current_proto, *key = pi->match_string;
    uint32_t number = pi->match_uint;
    uint8_t layer = pi->curr_proto_layer_num;
    uint16_t can_desegment = pi->can_desegment, saved = pi->saved_can_desegment;
    int offset = pi->desegment_offset;
    uint32_t length = pi->desegment_len;
    TRY {
        for (uint32_t i = 0; i < result->call_count; i++) {
            if (!remaining) {
                wb_diagnostic("child", "call limit reached");
                break;
            }
            remaining--;
            const wb_call *call = &result->calls[i];
            const wb_binding *b = &call->binding;
            tvbuff_t *part = tvb_new_subset_length(tvb, call->offset, call->length);
            if (call->handle) {
                call_dissector_only(targets[i].handle, part, pi, tree, NULL);
            } else if (b->kind == WB_UINT) {
                dissector_try_uint(targets[i].table, b->number, part, pi, tree);
            } else {
                dissector_try_string_with_data(targets[i].table, b->key, part, pi, tree, true, NULL);
            }
        }
    }
    CATCH_ALL {
        // longjmp skips EPAN's normal restoration, including match_string
        // which may point into the batch that wb_run is about to free.
        pi->current_proto = proto;
        pi->curr_proto_layer_num = layer;
        pi->match_string = key;
        pi->match_uint = number;
        pi->can_desegment = can_desegment;
        pi->saved_can_desegment = saved;
        pi->desegment_offset = offset;
        pi->desegment_len = length;
        wb_diagnostic("child", "EPAN exception");
    }
    ENDTRY;
    depth--;
}
