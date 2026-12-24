#include "native.h"
#include <epan/column-utils.h>

void wb_apply(const wb_context *ctx, const wb_result *result, tvbuff_t *tvb,
              packet_info *pi, proto_tree *tree)
{
    if (tree) {
        uint32_t length = result->desegment_length ? result->desegment_offset : result->consumed;
        proto_item *root = proto_tree_add_item(tree, ctx->proto, tvb, 0, length, ENC_NA);
        proto_tree *parents[WB_MAX_DEPTH + 1];
        parents[1] = proto_item_add_subtree(root, ctx->ett);
        for (uint32_t i = 0; i < result->count; i++) {
            const wb_item *item = &result->fields[i];
            const wb_handle *field = &ctx->fields[item->slot];
            proto_item *node = proto_tree_add_item(parents[item->depth], field->hf, tvb,
                                                   item->offset, item->length, field->encoding);
            if (i + 1 < result->count && result->fields[i + 1].depth > item->depth) {
                parents[item->depth + 1] = proto_item_add_subtree(node, field->ett);
            }
        }
    }
    if (pi->cinfo) {
        // col_set_str would retain a pointer into the batch after wb_release.
        col_add_str(pi->cinfo, COL_PROTOCOL, result->protocol && *result->protocol ? result->protocol : ctx->spec->short_name);
        if (result->info && *result->info) {
            col_add_str(pi->cinfo, COL_INFO, result->info);
        }
    }
}
