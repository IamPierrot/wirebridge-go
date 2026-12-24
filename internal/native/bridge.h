#ifndef WB_BRIDGE_H
#define WB_BRIDGE_H

#include <stdbool.h>
#include <stdint.h>

#define WB_ABI_VERSION 1
#define WB_MAX_PAYLOAD (16u << 20)
#define WB_MAX_FIELDS 4096u
#define WB_MAX_DEPTH 32u
#define WB_MAX_TEXT 4096u
#define WB_MAX_LAYERS 256u
#define WB_MAX_PROTOCOLS 64u
#define WB_MAX_HEURISTICS 16u
#define WB_MAX_TABLES 32u
#define WB_MAX_CALLS 32u
#define WB_MAX_PREFERENCES 64u

enum { WB_OK, WB_REJECT, WB_INVALID, WB_CALLBACK, WB_FAILURE };
enum { WB_NONE, WB_BOOL, WB_U8, WB_U16, WB_U32, WB_U64, WB_I8, WB_I16,
       WB_I32, WB_I64, WB_STRING, WB_CSTRING, WB_BYTES, WB_IPV4, WB_IPV6,
       WB_MAC, WB_FLOAT, WB_DOUBLE, WB_TIME, WB_BITS, WB_EXPERT };
enum { WB_DEFAULT, WB_BIG, WB_LITTLE, WB_UTF8, WB_ASCII };
enum { WB_BASE_NONE, WB_DEC, WB_HEX };
enum { WB_UINT, WB_STR, WB_DECODE_AS };
enum { WB_ONE_MORE_SEGMENT = -1 };

typedef struct {
    uint64_t number;
    char *label;
} wb_label;

typedef struct {
    uint32_t id;
    char *name, *filter, *blurb;
    uint16_t kind;
    uint8_t display, encoding;
    uint64_t bitmask;
    uint32_t value_count;
    wb_label *values;
    uint8_t group, severity;
} wb_field;

typedef struct {
    char *table, *key;
    uint32_t number;
    uint8_t kind;
} wb_binding;

typedef struct {
    char *parent, *name;
    bool enabled;
} wb_heuristic;

enum { WB_PREF_BOOL, WB_PREF_UINT, WB_PREF_STRING, WB_PREF_PORT };

typedef struct {
    const char *name, *title, *description, *table;
    uint8_t kind;
    bool enabled;
    uint32_t number;
    const char *text;
    uint32_t bound_port;
} wb_preference;

typedef struct {
    char *table, *name;
    uint8_t kind;
} wb_table;

typedef struct {
    char *handle;
    wb_binding binding;
    uint32_t offset, length;
} wb_call;

typedef struct {
    char *name, *short_name, *filter;
    uint32_t field_count, binding_count, heuristic_count;
    wb_field *fields;
    wb_binding *bindings;
    wb_heuristic *heuristics;
    uint32_t table_count;
    wb_table *tables;
    bool stateful;
    uint32_t preference_count;
    wb_preference *preferences;
} wb_protocol;

typedef struct {
    uint32_t version, count;
    wb_protocol *protocols;
} wb_registry;

typedef struct {
    const uint8_t *data;
    const char *src, *dst, *string_selector;
    uint32_t number, captured, reported, src_port, dst_port, selector;
    int32_t buffer_offset;
    bool has_ports, visited;
    uint32_t layer_count;
    const char *layers[WB_MAX_LAYERS];
    bool can_desegment;
    uint32_t conversation_id;
    uint8_t protocol_layer;
} wb_packet;

// Preorder: depth 1 is a direct child of the protocol. slot indexes fields.
typedef struct {
    uint32_t slot, offset, length, depth;
} wb_item;

// Optional parallel array. All data (including a trailing NUL) follows it
// in the same allocation; size excludes the NUL. kind 0 reads from the tvb.
typedef struct {
    uint64_t number;
    const char *data;
    uint32_t size, nanos;
    uint16_t kind;
    uint8_t bit_offset, bit_length;
    bool generated;
} wb_value;

typedef struct {
    uint32_t consumed, count;
    char *protocol, *info;
    wb_item *fields;
    uint32_t desegment_offset;
    int32_t desegment_length;
    wb_value *values;
    uint32_t call_count;
    wb_call *calls;
    char *call_text;
} wb_result;

bool wb_validate(const wb_protocol *, const wb_packet *, const wb_result *);
int wb_freeze(wb_registry *);
int wb_dispatch(uint32_t, int32_t, wb_packet *, wb_result *);
int wb_reset(void);
int wb_preferences(uint32_t, uint32_t, wb_preference *);
void wb_release(wb_result *);

#endif
