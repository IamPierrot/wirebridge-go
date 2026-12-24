#include "native.h"
#include <epan/exceptions.h>
#include <epan/prefs.h>
#include <stdlib.h>
#include <string.h>

static bool register_preferences(wb_context *ctx, const wb_protocol *spec)
{
    if (prefs_find_module(spec->filter)) {
        return false;
    }
    module_t *module = prefs_register_protocol(ctx->proto, wb_handoff);
    for (uint32_t i = 0; i < spec->preference_count; i++) {
        wb_preference *p = &spec->preferences[i];
        switch (p->kind) {
        case WB_PREF_BOOL:
            prefs_register_bool_preference(module, p->name, p->title, p->description, &p->enabled);
            break;
        case WB_PREF_UINT:
        case WB_PREF_PORT:
            prefs_register_uint_preference(module, p->name, p->title, p->description, 10, &p->number);
            break;
        case WB_PREF_STRING: {
            // EPAN replaces the initial C.CString with its own managed copy.
            const char *initial = p->text;
            prefs_register_string_preference(module, p->name, p->title, p->description, &p->text);
            free((void *)initial);
            break;
        }
        default:
            return false;
        }
    }
    return true;
}

bool wb_register_preferences(wb_context *ctx, const wb_protocol *spec)
{
    volatile bool ok = false;
    TRY {
        ok = register_preferences(ctx, spec);
    }
    CATCH_ALL {
        wb_diagnostic(spec->filter, "EPAN preference registration exception");
    }
    ENDTRY;
    return ok;
}

static bool valid_preferences(const wb_protocol *spec)
{
    for (uint32_t i = 0; i < spec->preference_count; i++) {
        const wb_preference *p = &spec->preferences[i];
        if (p->kind == WB_PREF_STRING && (!p->text || strnlen(p->text, WB_MAX_TEXT + 1) > WB_MAX_TEXT)) {
            return false;
        }
        if (p->kind != WB_PREF_PORT || p->number == p->bound_port || !p->number) {
            continue;
        }
        dissector_table_t table = find_dissector_table(p->table);
        if (!table || get_dissector_table_selector_type(p->table) != FT_UINT16 || p->number > UINT16_MAX ||
            dissector_get_default_uint_handle(p->table, p->number) || dissector_get_uint_handle(table, p->number)) {
            return false;
        }
        for (uint32_t j = 0; j < i; j++) {
            const wb_preference *other = &spec->preferences[j];
            if (other->kind == WB_PREF_PORT && other->number == p->number && !strcmp(other->table, p->table)) {
                return false;
            }
        }
    }
    return true;
}

static void rebind(wb_context *ctx, wb_preference *p)
{
    if (p->kind != WB_PREF_PORT || p->number == p->bound_port) {
        return;
    }
    // dissector_delete_uint ignores its handle argument. Never delete a
    // replacement owner, and preserve an explicit Decode As override.
    if (p->bound_port && dissector_get_default_uint_handle(p->table, p->bound_port) == ctx->handle) {
        dissector_handle_t current = dissector_get_uint_handle(find_dissector_table(p->table), p->bound_port);
        dissector_delete_uint(p->table, p->bound_port, ctx->handle);
        if (current && current != ctx->handle) {
            dissector_change_uint(p->table, p->bound_port, current);
        }
    }
    if (p->number) {
        dissector_add_uint(p->table, p->number, ctx->handle);
    }
    p->bound_port = p->number;
}

void wb_apply_preferences(wb_context *ctx)
{
    const wb_protocol *spec = ctx->spec;
    TRY {
        if (!valid_preferences(spec) || wb_preferences(ctx->id, spec->preference_count, spec->preferences) != WB_OK) {
            wb_diagnostic(spec->filter, "invalid preferences or port already in use");
        } else {
            for (uint32_t i = 0; i < spec->preference_count; i++) {
                rebind(ctx, &spec->preferences[i]);
            }
        }
    }
    CATCH_ALL {
        wb_diagnostic(spec->filter, "EPAN preference handoff exception");
    }
    ENDTRY;
}
