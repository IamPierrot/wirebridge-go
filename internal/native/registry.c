#include "native.h"
#include <epan/exceptions.h>

static wb_registry registry;
static wb_context contexts[WB_MAX_PROTOCOLS];
static bool started, bound;

static bool map_field(const wb_field *f, wb_handle *h, hf_register_info *entry)
{
    static const enum ftenum types[] = {
        [WB_NONE] = FT_NONE, [WB_BOOL] = FT_BOOLEAN,
        [WB_U8] = FT_UINT8, [WB_U16] = FT_UINT16, [WB_U32] = FT_UINT32, [WB_U64] = FT_UINT64,
        [WB_I8] = FT_INT8, [WB_I16] = FT_INT16, [WB_I32] = FT_INT32, [WB_I64] = FT_INT64,
        [WB_STRING] = FT_STRING, [WB_CSTRING] = FT_STRINGZ, [WB_BYTES] = FT_BYTES,
    };
    if (f->kind >= G_N_ELEMENTS(types) || f->display > WB_HEX ||
        proto_registrar_get_byname(f->filter)) {
        return false;
    }
    int display = BASE_NONE;
    unsigned encoding = ENC_NA;
    if (f->kind >= WB_BOOL && f->kind <= WB_I64) {
        if (f->encoding > WB_LITTLE || (f->kind >= WB_I8 && f->display == WB_HEX) ||
            (f->kind == WB_BOOL && f->display != WB_BASE_NONE)) {
            return false;
        }
        encoding = f->encoding == WB_LITTLE ? ENC_LITTLE_ENDIAN : ENC_BIG_ENDIAN;
        if (f->kind != WB_BOOL) {
            display = f->display == WB_HEX ? BASE_HEX : BASE_DEC;
        }
    } else if (f->display != WB_BASE_NONE) {
        return false;
    } else if (f->kind == WB_STRING || f->kind == WB_CSTRING) {
        if (f->encoding != WB_DEFAULT && f->encoding != WB_UTF8 && f->encoding != WB_ASCII) {
            return false;
        }
        encoding = f->encoding == WB_ASCII ? ENC_ASCII : ENC_UTF_8;
    } else if (f->encoding != WB_DEFAULT) {
        return false;
    }
    *h = (wb_handle){ .hf = -1, .ett = -1, .encoding = encoding };
    *entry = (hf_register_info){ &h->hf, {
        f->name, f->filter, types[f->kind], display, NULL, 0, *f->blurb ? f->blurb : NULL, HFILL
    }};
    return true;
}

static bool register_spec(wb_context *ctx, const wb_protocol *spec, uint32_t id)
{
    if (proto_get_id_by_filter_name(spec->filter) != -1 || proto_get_id_by_short_name(spec->short_name) != -1 ||
        proto_registrar_get_byname(spec->filter) || find_dissector(spec->filter) ||
        spec->field_count > WB_MAX_FIELDS || spec->binding_count > WB_MAX_FIELDS ||
        spec->heuristic_count > WB_MAX_HEURISTICS) {
        return false;
    }
    // EPAN treats duplicate long names as fatal and has no lookup by long name.
    void *cookie;
    for (int n = proto_get_first_protocol(&cookie); n != -1; n = proto_get_next_protocol(&cookie)) {
        if (g_strcmp0(proto_get_protocol_name(n), spec->name) == 0) {
            return false;
        }
    }
    *ctx = (wb_context){ .id = id, .ett = -1 };
    ctx->fields = g_new(wb_handle, spec->field_count);
    ctx->registration = g_new(hf_register_info, spec->field_count);
    int **subtrees = g_new(int *, spec->field_count + 1);
    subtrees[0] = &ctx->ett;
    for (uint32_t i = 0; i < spec->field_count; i++) {
        if (!map_field(&spec->fields[i], &ctx->fields[i], &ctx->registration[i])) {
            g_free(ctx->fields);
            g_free(ctx->registration);
            g_free(subtrees);
            return false;
        }
        subtrees[i + 1] = &ctx->fields[i].ett;
    }
    ctx->proto = proto_register_protocol(spec->name, spec->short_name, spec->filter);
    if (spec->field_count) {
        proto_register_field_array(ctx->proto, ctx->registration, (int)spec->field_count);
    }
    proto_register_subtree_array(subtrees, (int)spec->field_count + 1);
    g_free(subtrees);
    ctx->spec = spec;
    return true;
}

static void reset_capture(void)
{
    if (wb_reset() != WB_OK) {
        wb_diagnostic("capture", "reset failed");
    }
}

void wb_register(void)
{
    if (started) {
        return;
    }
    started = true;
    if (wb_freeze(&registry) != WB_OK || registry.version != WB_ABI_VERSION || registry.count > WB_MAX_PROTOCOLS) {
        wb_diagnostic("registration", "invalid registry or setup failed");
        registry.count = 0;
        return;
    }
    for (uint32_t i = 0; i < registry.count; i++) {
        const wb_protocol *spec = &registry.protocols[i];
        if (!register_spec(&contexts[i], spec, i)) {
            wb_diagnostic(spec->filter, "invalid or duplicate registration");
        }
    }
    register_init_routine(reset_capture);
    register_cleanup_routine(reset_capture);
}

static bool valid_binding(const wb_binding *b, const char *description)
{
    dissector_table_t table = find_dissector_table(b->table);
    if (!table || (dissector_table_supports_decode_as(table) &&
                   dissector_table_get_dissector_handle(table, description))) {
        return false;
    }
    if (b->kind == WB_DECODE_AS) {
        return dissector_table_supports_decode_as(table) && !b->number && (!b->key || !*b->key);
    }
    switch (get_dissector_table_selector_type(b->table)) {
    case FT_UINT8:  return b->kind == WB_UINT && b->number <= UINT8_MAX;
    case FT_UINT16: return b->kind == WB_UINT && b->number <= UINT16_MAX;
    case FT_UINT24: return b->kind == WB_UINT && b->number <= 0xffffff;
    case FT_UINT32: return b->kind == WB_UINT;
    case FT_STRING: case FT_STRINGZ: case FT_STRINGZPAD: case FT_STRINGZTRUNC:
        return b->kind == WB_STR;
    default: return false;
    }
}

// Unlike dissector_cb_t, heuristic callbacks have no registration context.
static struct { wb_context *ctx; int32_t index; } routes[WB_MAX_HEURISTICS];
static unsigned route_count;
#define WB_ROUTE(n) static bool route_##n(tvbuff_t *tvb, packet_info *pi, proto_tree *tree, void *data _U_) \
    { return wb_run(routes[n].ctx, routes[n].index, tvb, pi, tree) > 0; }
WB_ROUTE(0) WB_ROUTE(1) WB_ROUTE(2) WB_ROUTE(3)
WB_ROUTE(4) WB_ROUTE(5) WB_ROUTE(6) WB_ROUTE(7)
WB_ROUTE(8) WB_ROUTE(9) WB_ROUTE(10) WB_ROUTE(11)
WB_ROUTE(12) WB_ROUTE(13) WB_ROUTE(14) WB_ROUTE(15)
#undef WB_ROUTE
static const heur_dissector_t callbacks[] = {
    route_0, route_1, route_2, route_3, route_4, route_5, route_6, route_7,
    route_8, route_9, route_10, route_11, route_12, route_13, route_14, route_15,
};
static_assert(G_N_ELEMENTS(callbacks) == WB_MAX_HEURISTICS);

static void bind_protocol(wb_context *ctx)
{
    const wb_protocol *spec = ctx->spec;
    if (!spec || spec->heuristic_count > WB_MAX_HEURISTICS - route_count) {
        return;
    }
    for (uint32_t j = 0; j < spec->binding_count; j++) {
        if (!valid_binding(&spec->bindings[j], spec->short_name)) {
            wb_diagnostic(spec->bindings[j].table, "invalid table, selector or Decode As registration");
            return;
        }
    }
    for (uint32_t j = 0; j < spec->heuristic_count; j++) {
        const wb_heuristic *h = &spec->heuristics[j];
        if (!find_heur_dissector_list(h->parent) || find_heur_dissector_by_unique_short_name(h->name)) {
            wb_diagnostic(h->parent, "unknown heuristic parent or duplicate name");
            return;
        }
    }
    ctx->handle = register_dissector_with_data(spec->filter, wb_dissect, ctx->proto, ctx);
    for (uint32_t j = 0; j < spec->binding_count; j++) {
        const wb_binding *b = &spec->bindings[j];
        if (b->kind == WB_DECODE_AS) {
            dissector_add_for_decode_as(b->table, ctx->handle);
        } else if (b->kind == WB_UINT) {
            dissector_add_uint(b->table, b->number, ctx->handle);
        } else {
            dissector_add_string(b->table, b->key, ctx->handle);
        }
    }
    for (uint32_t j = 0; j < spec->heuristic_count; j++) {
        const wb_heuristic *h = &spec->heuristics[j];
        unsigned slot = route_count++;
        routes[slot].ctx = ctx;
        routes[slot].index = (int32_t)j;
        heur_dissector_add(h->parent, callbacks[slot], spec->name, h->name, ctx->proto,
                           h->enabled ? HEURISTIC_ENABLE : HEURISTIC_DISABLE);
    }
}

void wb_handoff(void)
{
    if (bound) {
        return;
    }
    bound = true;
    for (uint32_t i = 0; i < registry.count; i++) {
        bind_protocol(&contexts[i]);
    }
}
