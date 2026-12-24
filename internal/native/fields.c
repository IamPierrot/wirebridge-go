#include "native.h"

static const int groups[] = {
    0, PI_CHECKSUM, PI_SEQUENCE, PI_RESPONSE_CODE, PI_REQUEST_CODE, PI_UNDECODED,
    PI_REASSEMBLE, PI_MALFORMED, PI_DEBUG, PI_PROTOCOL, PI_SECURITY, PI_COMMENTS_GROUP,
    PI_DECRYPTION, PI_ASSUMPTION, PI_DEPRECATED, PI_RECEIVE, PI_INTERFACE, PI_DISSECTOR_BUG,
};
static const int severities[] = {0, PI_COMMENT, PI_CHAT, PI_NOTE, PI_WARN, PI_ERROR};

static bool valid_text(const char *s)
{
    return s && strnlen(s, WB_MAX_TEXT + 1) <= WB_MAX_TEXT && g_utf8_validate(s, -1, NULL);
}

static bool valid_labels(const wb_field *f)
{
    if (!f->bitmask && !f->value_count) {
        return true;
    }
    if (f->value_count && !f->values) {
        return false;
    }
    uint64_t limit;
    switch (f->kind) {
    case WB_BOOL: return !f->value_count && f->bitmask <= UINT8_MAX;
    case WB_U8: limit = UINT8_MAX; break;
    case WB_U16: limit = UINT16_MAX; break;
    case WB_U32: limit = UINT32_MAX; break;
    case WB_U64: limit = UINT64_MAX; break;
    case WB_BITS:
        if (f->bitmask) return false;
        limit = UINT64_MAX;
        break;
    default: return false;
    }
    if (f->bitmask) {
        if (f->bitmask > limit) return false;
        limit = f->bitmask;
        while (!(limit & 1)) limit >>= 1;
    }
    for (uint32_t i = 0; i < f->value_count; i++) {
        const wb_label *v = &f->values[i];
        if ((v->number & ~limit) || (i && v->number <= f->values[i - 1].number) ||
            !valid_text(v->label) || !*v->label) {
            return false;
        }
    }
    return true;
}

static bool valid_field(const wb_field *f)
{
    if (!valid_text(f->filter) || !*f->filter || proto_check_field_name(f->filter) ||
        !valid_text(f->name) || !*f->name || !valid_text(f->blurb) ||
        proto_registrar_get_byname(f->filter) || !valid_labels(f) || f->display > WB_HEX) {
        return false;
    }
    if (f->kind == WB_EXPERT) {
        return f->group && f->group < G_N_ELEMENTS(groups) && f->severity &&
               f->severity < G_N_ELEMENTS(severities) && !*f->blurb &&
               f->display == WB_BASE_NONE && f->encoding == WB_DEFAULT;
    }
    if (f->group || f->severity) return false;
    switch (f->kind) {
    case WB_U8: case WB_U16: case WB_U32: case WB_U64:
        return f->encoding <= WB_LITTLE;
    case WB_I8: case WB_I16: case WB_I32: case WB_I64:
        return f->display != WB_HEX && f->encoding <= WB_LITTLE;
    case WB_BITS:
        return f->encoding == WB_DEFAULT;
    case WB_BOOL: case WB_FLOAT: case WB_DOUBLE: case WB_TIME:
        return f->display == WB_BASE_NONE && f->encoding <= WB_LITTLE;
    case WB_STRING: case WB_CSTRING:
        return f->display == WB_BASE_NONE &&
               (f->encoding == WB_DEFAULT || f->encoding == WB_ASCII || f->encoding == WB_UTF8);
    case WB_NONE: case WB_BYTES: case WB_IPV4: case WB_IPV6: case WB_MAC:
        return f->display == WB_BASE_NONE && f->encoding == WB_DEFAULT;
    default: return false;
    }
}

// EPAN retains these tables and their strings for the plugin lifetime.
static const void *labels(const wb_field *f, int *display)
{
    if (!f->value_count) return NULL;
    if (f->kind == WB_U64 || f->kind == WB_BITS) {
        val64_string *v = g_new0(val64_string, f->value_count + 1);
        for (uint32_t i = 0; i < f->value_count; i++) {
            v[i] = (val64_string){f->values[i].number, f->values[i].label};
        }
        *display |= BASE_VAL64_STRING;
        return v;
    }
    value_string *v = g_new0(value_string, f->value_count + 1);
    for (uint32_t i = 0; i < f->value_count; i++) {
        v[i] = (value_string){(uint32_t)f->values[i].number, f->values[i].label};
    }
    return v;
}

static hf_register_info map_field(const wb_field *f, wb_handle *h)
{
    static const enum ftenum types[] = {
        [WB_NONE] = FT_NONE, [WB_BOOL] = FT_BOOLEAN,
        [WB_U8] = FT_UINT8, [WB_U16] = FT_UINT16, [WB_U32] = FT_UINT32, [WB_U64] = FT_UINT64,
        [WB_I8] = FT_INT8, [WB_I16] = FT_INT16, [WB_I32] = FT_INT32, [WB_I64] = FT_INT64,
        [WB_STRING] = FT_STRING, [WB_CSTRING] = FT_STRINGZ, [WB_BYTES] = FT_BYTES,
        [WB_IPV4] = FT_IPv4, [WB_IPV6] = FT_IPv6, [WB_MAC] = FT_ETHER,
        [WB_FLOAT] = FT_FLOAT, [WB_DOUBLE] = FT_DOUBLE, [WB_TIME] = FT_ABSOLUTE_TIME,
        [WB_BITS] = FT_UINT64,
    };
    int display = BASE_NONE;
    unsigned encoding = f->encoding == WB_LITTLE ? ENC_LITTLE_ENDIAN : ENC_BIG_ENDIAN;
    if ((f->kind >= WB_U8 && f->kind <= WB_I64) || f->kind == WB_BITS) {
        display = f->display == WB_HEX ? BASE_HEX : BASE_DEC;
    } else if (f->kind == WB_BOOL && f->bitmask) {
        display = 8;
    } else if (f->kind == WB_STRING || f->kind == WB_CSTRING) {
        encoding = f->encoding == WB_ASCII ? ENC_ASCII : ENC_UTF_8;
    } else if (f->kind == WB_TIME) {
        display = ABSOLUTE_TIME_UTC;
        encoding |= ENC_TIME_SECS;
    }
    const void *strings = labels(f, &display);
    *h = (wb_handle){.hf = -1, .ett = -1, .encoding = encoding};
    return (hf_register_info){&h->hf, {
        f->name, f->filter, types[f->kind], display, strings, f->bitmask, *f->blurb ? f->blurb : NULL, HFILL
    }};
}

bool wb_register_fields(wb_context *ctx, const wb_protocol *spec)
{
    if (spec->field_count && !spec->fields) return false;
    uint32_t remaining = WB_MAX_FIELDS;
    int experts = 0;
    for (uint32_t i = 0; i < spec->field_count; i++) {
        const wb_field *f = &spec->fields[i];
        if (f->value_count > remaining || !valid_field(f)) return false;
        remaining -= f->value_count;
        experts += f->kind == WB_EXPERT;
    }
    int regular = (int)spec->field_count - experts;
    ctx->fields = g_new(wb_handle, spec->field_count);
    ctx->registration = g_new(hf_register_info, regular);
    ei_register_info *ei = g_new(ei_register_info, experts);
    int **subtrees = g_new(int *, regular + 1);
    subtrees[0] = &ctx->ett;
    int e = 0, n = 0;
    for (uint32_t i = 0; i < spec->field_count; i++) {
        const wb_field *f = &spec->fields[i];
        wb_handle *h = &ctx->fields[i];
        if (f->kind == WB_EXPERT) {
            h->expert = (expert_field)EI_INIT;
            ei[e++] = (ei_register_info){&h->expert, {
                f->filter, groups[f->group], severities[f->severity], f->name, EXPFILL
            }};
        } else {
            ctx->registration[n++] = map_field(f, h);
            subtrees[n] = &h->ett;
        }
    }
    ctx->proto = proto_register_protocol(spec->name, spec->short_name, spec->filter);
    if (regular) proto_register_field_array(ctx->proto, ctx->registration, regular);
    if (experts) expert_register_field_array(expert_register_protocol(ctx->proto), ei, experts);
    proto_register_subtree_array(subtrees, regular + 1);
    g_free(subtrees);
    return true;
}
