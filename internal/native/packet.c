#include "native.h"
#include <epan/conversation.h>
#include <epan/exceptions.h>
#include <epan/to_str.h>
#include <stdatomic.h>
#include <stdio.h>

void wb_diagnostic(const char *context, const char *message)
{
    static atomic_uint warnings;
    if (atomic_load(&warnings) < 8 && atomic_fetch_add(&warnings, 1) < 8) {
        fprintf(stderr, "wirebridge: %.128s: %s\n", context, message);
    }
}

static bool bounded(const char *str)
{
    return !str || strnlen(str, WB_MAX_TEXT + 1) <= WB_MAX_TEXT;
}

static bool snapshot(wb_packet *p, tvbuff_t *tvb, packet_info *pi)
{
    p->captured = tvb_captured_length(tvb);
    if (p->captured > WB_MAX_PAYLOAD) {
        return false;
    }
    p->reported = tvb_reported_length(tvb);
    p->can_desegment = pi->ptype == PT_TCP && pi->can_desegment && p->captured == p->reported;
    p->data = p->captured ? tvb_get_ptr(tvb, 0, p->captured) : NULL;
    unsigned offset = tvb_raw_offset(tvb);
    p->buffer_offset = offset <= INT32_MAX ? (int32_t)offset : -1;
    p->number = pi->num;
    p->visited = pi->fd && PINFO_FD_VISITED(pi);
    p->src = pi->src.type == AT_NONE ? NULL : address_to_str(pi->pool, &pi->src);
    p->dst = pi->dst.type == AT_NONE ? NULL : address_to_str(pi->pool, &pi->dst);
    p->has_ports = pi->ptype != PT_NONE;
    if (p->has_ports) {
        p->src_port = pi->srcport;
        p->dst_port = pi->destport;
    }
    p->selector = pi->match_uint;
    p->string_selector = pi->match_string;
    if (!bounded(p->src) || !bounded(p->dst) || !bounded(p->string_selector)) {
        return false;
    }
    for (wmem_list_frame_t *node = pi->layers ? wmem_list_head(pi->layers) : NULL;
         node; node = wmem_list_frame_next(node)) {
        int id = GPOINTER_TO_INT(wmem_list_frame_data(node));
        const char *name = proto_get_protocol_filter_name(id);
        if (p->layer_count == WB_MAX_LAYERS || !bounded(name)) {
            return false;
        }
        if (name) {
            p->layers[p->layer_count++] = name;
        }
    }
    return true;
}

// Keep the batch in the caller's frame: longjmp invalidates modified automatic locals.
static int guarded(wb_context *ctx, int32_t heuristic, tvbuff_t *tvb, packet_info *pi,
                   proto_tree *tree, wb_result *result)
{
    volatile int consumed = 0;
    TRY {
        wb_packet packet = {0};
        if (snapshot(&packet, tvb, pi)) {
            if (ctx->spec->stateful) {
                packet.conversation_id = find_or_create_conversation(pi)->conv_index;
                packet.protocol_layer = pi->curr_proto_layer_num;
            }
            int status = wb_dispatch(ctx->id, heuristic, &packet, result);
            if (status == WB_OK && wb_validate(ctx->spec, &packet, result) &&
                ((result->desegment_length && !result->desegment_offset) || wb_apply(ctx, result, tvb, pi, tree))) {
                if (result->desegment_length) {
                    pi->desegment_offset = (int)result->desegment_offset;
                    pi->desegment_len = result->desegment_length == WB_ONE_MORE_SEGMENT
                        ? DESEGMENT_ONE_MORE_SEGMENT : (uint32_t)result->desegment_length;
                }
                consumed = (int)result->consumed;
            } else if (status != WB_REJECT) {
                wb_diagnostic(ctx->spec->filter, status == WB_CALLBACK ? "callback failed" : "invalid packet or result");
            }
        }
    }
    CATCH_ALL {
        wb_diagnostic(ctx->spec->filter, "EPAN exception");
    }
    ENDTRY;
    return consumed;
}

int wb_run(wb_context *ctx, int32_t heuristic, tvbuff_t *tvb, packet_info *pi, proto_tree *tree)
{
    wb_result result = {0};
    int consumed = guarded(ctx, heuristic, tvb, pi, tree, &result);
    wb_release(&result);
    return consumed;
}

int wb_dissect(tvbuff_t *tvb, packet_info *pi, proto_tree *tree, void *data _U_, void *context)
{
    return wb_run(context, -1, tvb, pi, tree);
}
