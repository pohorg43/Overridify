#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <stdint.h>
#include <ctype.h>
#include <elf.h>
#include <pthread.h>
#include <regex.h>
#include <zlib.h>
#include <stddef.h>
#include <stdatomic.h>
#include <time.h>

#define SCANNER_VERSION "v11.1-NativeDEX-TSV"
#define DEFAULT_THREADS 8
#define MAX_THREADS 32

enum OutputFormat { FMT_LEGACY = 0, FMT_TSV = 1, FMT_TSV_EXT = 2, FMT_JSONL = 3 };
enum DedupMode { DEDUP_NONE = 0, DEDUP_SOURCE = 1, DEDUP_GLOBAL = 2 };
enum RecordKind { REC_KIND_ELF = 0, REC_KIND_DEX = 1 };
enum VerdictId { VERDICT_OTHER = 0, VERDICT_DYNAMIC, VERDICT_SETTER, VERDICT_STR, VERDICT_INT, VERDICT_FLOAT, VERDICT_BOOL };
enum ValueType { VTYPE_UNKNOWN = 0, VTYPE_BOOL = 1, VTYPE_INT = 2, VTYPE_FLOAT = 3, VTYPE_STR = 4 };

static int g_output_fmt = FMT_LEGACY;
static int g_dedup_mode = DEDUP_NONE;
static int g_stats_mode = 0;
static int g_no_xso = 0;
static int g_no_device_config = 0;
static int g_num_threads = DEFAULT_THREADS;
static int g_progress_mode = 0;
static int g_use_regex = 0;
static regex_t g_regex;
static pthread_mutex_t g_prog_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_last_prog_ns = 0;

typedef struct {
    _Atomic uint64_t elf_targets, elf_scanned, elf_skipped;
    _Atomic uint64_t dex_targets, dex_scanned, dex_skipped;
    _Atomic uint64_t records_raw, records_emitted;
    _Atomic uint64_t out_bool, out_int, out_float, out_str, out_dyn, out_setter, out_other;
    uint64_t t_xso_ms, t_elf_ms, t_dex_ms, t_dedup_ms, t_total_ms;
} ScanStats;

static ScanStats g_stats;

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static uint32_t fnv1a(const char *s) {
    uint32_t h = 2166136261u;
    while (*s) { h ^= (unsigned char)*s++; h *= 16777619u; }
    return h;
}

static inline uint32_t fnv1a_len(const char *s, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) { h ^= (unsigned char)s[i]; h *= 16777619u; }
    return h;
}

static char **g_keys_arr = NULL;
static int g_keys_cnt = 0, g_keys_hsize = 0;
static int *g_keys_ht = NULL;
static int g_keys_active = 0, g_keys_empty = 0;

static void free_keys_filter(void) {
    if (g_keys_arr) {
        for (int i = 0; i < g_keys_cnt; i++) free(g_keys_arr[i]);
        free(g_keys_arr);
        g_keys_arr = NULL;
    }
    free(g_keys_ht); g_keys_ht = NULL;
    g_keys_cnt = 0; g_keys_hsize = 0;
    g_keys_active = 0; g_keys_empty = 0;
}

static int load_keys_file(const char *path) {
    int is_stdin = !strcmp(path, "-");
    FILE *fp = is_stdin ? stdin : fopen(path, "r");
    if (!fp) return -1;
    free_keys_filter();
    g_keys_active = 1;
    size_t cap = 256;
    char **arr = malloc(cap * sizeof(char *));
    if (!arr) { if (!is_stdin) fclose(fp); return -1; }
    int cnt = 0;
    char line[2048];
    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\r\n")] = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        size_t len = strlen(p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) p[--len] = '\0';
        if (len == 0 || *p == '#') continue;
        if ((size_t)cnt >= cap) {
            cap *= 2;
            char **tmp = realloc(arr, cap * sizeof(char *));
            if (!tmp) break;
            arr = tmp;
        }
        arr[cnt++] = strdup(p);
    }
    if (!is_stdin) fclose(fp);
    if (cnt == 0) {
        free(arr);
        g_keys_empty = 1;
        return 0;
    }
    int hsize = 1;
    while (hsize < cnt * 4) hsize <<= 1;
    int *ht = malloc((size_t)hsize * sizeof(int));
    if (!ht) {
        for (int i = 0; i < cnt; i++) free(arr[i]);
        free(arr);
        return -1;
    }
    memset(ht, -1, (size_t)hsize * sizeof(int));
    g_keys_arr = arr;
    g_keys_ht = ht;
    g_keys_hsize = hsize;
    g_keys_cnt = 0;
    for (int i = 0; i < cnt; i++) {
        uint32_t h = fnv1a(arr[i]) & (uint32_t)(hsize - 1);
        int dup = 0;
        while (ht[h] != -1) {
            if (!strcmp(arr[ht[h]], arr[i])) { dup = 1; break; }
            h = (h + 1) & (uint32_t)(hsize - 1);
        }
        if (dup) { free(arr[i]); continue; }
        arr[g_keys_cnt] = arr[i];
        ht[h] = g_keys_cnt++;
    }
    return 0;
}

static inline int prop_passes_filters(const char *prop) {
    if (!prop) return 0;
    if (g_keys_active) {
        if (g_keys_empty || !g_keys_ht) return 0;
        uint32_t h = fnv1a(prop) & (uint32_t)(g_keys_hsize - 1);
        int found = 0;
        while (g_keys_ht[h] != -1) {
            if (!strcmp(g_keys_arr[g_keys_ht[h]], prop)) { found = 1; break; }
            h = (h + 1) & (uint32_t)(g_keys_hsize - 1);
        }
        if (!found) return 0;
    }
    if (g_use_regex && regexec(&g_regex, prop, 0, NULL, 0) != 0) return 0;
    return 1;
}

static void emit_progress(const char *phase, int done, int total, int force) {
    if (!g_progress_mode || total <= 0) return;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    pthread_mutex_lock(&g_prog_mu);
    if (force || done >= total || (now_ns - g_last_prog_ns) >= 50000000ULL) {
        g_last_prog_ns = now_ns;
        fprintf(stderr, "PROG\t%s\t%d\t%d\n", phase, done, total);
        fflush(stderr);
    }
    pthread_mutex_unlock(&g_prog_mu);
}

static void sanitize_tsv_field(const char *src, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[j++] = (c == '\t' || c == '\n' || c == '\r') ? ' ' : (char)c;
    }
    dst[j] = '\0';
}

static const char *value_type_name(uint8_t vt) {
    switch (vt) {
        case VTYPE_BOOL: return "bool";
        case VTYPE_INT: return "int";
        case VTYPE_FLOAT: return "float";
        case VTYPE_STR: return "string";
        default: return "unknown";
    }
}

static void emit_json_string(FILE *out, const char *s) {
    fputc('"', out);
    if (s) {
        const unsigned char *p = (const unsigned char *)s;
        while (*p) {
            unsigned char c = *p;
            if (c == '"') { fputs("\\\"", out); p++; }
            else if (c == '\\') { fputs("\\\\", out); p++; }
            else if (c == '\b') { fputs("\\b", out); p++; }
            else if (c == '\f') { fputs("\\f", out); p++; }
            else if (c == '\n') { fputs("\\n", out); p++; }
            else if (c == '\r') { fputs("\\r", out); p++; }
            else if (c == '\t') { fputs("\\t", out); p++; }
            else if (c < 0x20 || c == 0x7F) { fprintf(out, "\\u%04x", c); p++; }
            else if (c < 0x80) { fputc((int)c, out); p++; }
            else if ((c & 0xE0) == 0xC0 && c >= 0xC2 && (p[1] & 0xC0) == 0x80) {
                fputc((int)c, out); fputc((int)p[1], out); p += 2;
            } else if ((c & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80 &&
                       !(c == 0xE0 && p[1] < 0xA0) && !(c == 0xED && p[1] >= 0xA0)) {
                fputc((int)c, out); fputc((int)p[1], out); fputc((int)p[2], out); p += 3;
            } else if ((c & 0xF8) == 0xF0 && c <= 0xF4 && (p[1] & 0xC0) == 0x80 &&
                       (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80 &&
                       !(c == 0xF0 && p[1] < 0x90) && !(c == 0xF4 && p[1] >= 0x90)) {
                fputc((int)c, out); fputc((int)p[1], out); fputc((int)p[2], out); fputc((int)p[3], out); p += 4;
            } else {
                fprintf(out, "\\u%04x", c); p++;
            }
        }
    }
    fputc('"', out);
}

typedef struct {
    uint8_t kind;
    uint8_t verdict_id;
    uint8_t val_type;
    const char *prop;
    const char *verdict_str;
    const char *def_val;
    const char *source;
    const char *symbol;
    const char *detail;
    uint64_t addr;
} ScanRecordView;

typedef struct {
    uint8_t kind;
    uint8_t verdict_id;
    uint8_t val_type;
    char *prop;
    char *verdict_alloc;
    const char *verdict_str;
    char *def_val;
    char *source;
    char *symbol;
    const char *detail;
    uint64_t addr;
} ScanRecord;

typedef struct {
    FILE *fp;
    char *buf;
    size_t bsz;
    ScanRecord *recs;
    size_t cnt;
    size_t cap;
} OutSink;

static void parse_raw_verdict(const char *raw_verdict, uint8_t *out_vid, const char **out_vstr, char *def_buf, size_t def_sz) {
    if (def_buf && def_sz > 0) def_buf[0] = '\0';
    if (!raw_verdict || !strcmp(raw_verdict, "DYNAMIC_DEFAULT")) {
        *out_vid = VERDICT_DYNAMIC; *out_vstr = "DYNAMIC_DEFAULT"; return;
    }
    if (!strcmp(raw_verdict, "DEFAULT_TRUE")) {
        *out_vid = VERDICT_BOOL; *out_vstr = "DEFAULT_BOOL";
        if (def_buf && def_sz > 0) { strncpy(def_buf, "true", def_sz - 1); def_buf[def_sz - 1] = '\0'; }
        return;
    }
    if (!strcmp(raw_verdict, "DEFAULT_FALSE")) {
        *out_vid = VERDICT_BOOL; *out_vstr = "DEFAULT_BOOL";
        if (def_buf && def_sz > 0) { strncpy(def_buf, "false", def_sz - 1); def_buf[def_sz - 1] = '\0'; }
        return;
    }
    if (!strncmp(raw_verdict, "DEFAULT_INT: ", 13)) {
        *out_vid = VERDICT_INT; *out_vstr = "DEFAULT_INT";
        if (def_buf && def_sz > 0) { strncpy(def_buf, raw_verdict + 13, def_sz - 1); def_buf[def_sz - 1] = '\0'; }
        return;
    }
    if (!strncmp(raw_verdict, "DEFAULT_FLOAT: ", 15)) {
        *out_vid = VERDICT_FLOAT; *out_vstr = "DEFAULT_FLOAT";
        if (def_buf && def_sz > 0) { strncpy(def_buf, raw_verdict + 15, def_sz - 1); def_buf[def_sz - 1] = '\0'; }
        return;
    }
    if (!strncmp(raw_verdict, "DEFAULT_STR: \"", 14)) {
        *out_vid = VERDICT_STR; *out_vstr = "DEFAULT_STR";
        if (def_buf && def_sz > 0) {
            size_t len = strlen(raw_verdict + 14);
            if (len > 0 && raw_verdict[14 + len - 1] == '"') len--;
            if (len >= def_sz) len = def_sz - 1;
            memcpy(def_buf, raw_verdict + 14, len);
            def_buf[len] = '\0';
        }
        return;
    }
    if (!strcmp(raw_verdict, "DYNAMIC_SETTER")) {
        *out_vid = VERDICT_SETTER; *out_vstr = "DYNAMIC_SETTER"; return;
    }
    *out_vid = VERDICT_OTHER; *out_vstr = raw_verdict;
}

static void free_scan_record(ScanRecord *rec) {
    free(rec->prop); rec->prop = NULL;
    free(rec->verdict_alloc); rec->verdict_alloc = NULL;
    free(rec->def_val); rec->def_val = NULL;
    free(rec->source); rec->source = NULL;
    free(rec->symbol); rec->symbol = NULL;
}

static void format_scan_record(FILE *out, const ScanRecordView *r) {
    if (!out || !r) return;
    if (g_stats_mode) {
        atomic_fetch_add_explicit(&g_stats.records_emitted, 1, memory_order_relaxed);
        switch (r->verdict_id) {
            case VERDICT_BOOL: atomic_fetch_add_explicit(&g_stats.out_bool, 1, memory_order_relaxed); break;
            case VERDICT_INT: atomic_fetch_add_explicit(&g_stats.out_int, 1, memory_order_relaxed); break;
            case VERDICT_FLOAT: atomic_fetch_add_explicit(&g_stats.out_float, 1, memory_order_relaxed); break;
            case VERDICT_STR: atomic_fetch_add_explicit(&g_stats.out_str, 1, memory_order_relaxed); break;
            case VERDICT_DYNAMIC: atomic_fetch_add_explicit(&g_stats.out_dyn, 1, memory_order_relaxed); break;
            case VERDICT_SETTER: atomic_fetch_add_explicit(&g_stats.out_setter, 1, memory_order_relaxed); break;
            default: atomic_fetch_add_explicit(&g_stats.out_other, 1, memory_order_relaxed); break;
        }
    }
    const char *kind_s = (r->kind == REC_KIND_DEX) ? "DEX" : "ELF";
    const char *def_s = r->def_val ? r->def_val : "";
    const char *src_s = r->source ? r->source : "";
    const char *ver_s = r->verdict_str ? r->verdict_str : "DYNAMIC_DEFAULT";

    if (g_output_fmt == FMT_LEGACY) {
        char raw_buf[320];
        const char *raw = ver_s;
        if (r->verdict_id == VERDICT_BOOL) raw = (def_s[0] == 't') ? "DEFAULT_TRUE" : "DEFAULT_FALSE";
        else if (r->verdict_id == VERDICT_INT) { snprintf(raw_buf, sizeof(raw_buf), "DEFAULT_INT: %s", def_s); raw = raw_buf; }
        else if (r->verdict_id == VERDICT_FLOAT) { snprintf(raw_buf, sizeof(raw_buf), "DEFAULT_FLOAT: %s", def_s); raw = raw_buf; }
        else if (r->verdict_id == VERDICT_STR) { snprintf(raw_buf, sizeof(raw_buf), "DEFAULT_STR: \"%s\"", def_s); raw = raw_buf; }
        else if (r->verdict_id == VERDICT_DYNAMIC) raw = "DYNAMIC_DEFAULT";
        else if (r->verdict_id == VERDICT_SETTER) raw = "DYNAMIC_SETTER";
        if (r->kind == REC_KIND_ELF) {
            const char *bn = strrchr(src_s, '/'); bn = bn ? bn + 1 : src_s;
            fprintf(out, "%s|%s|%s\n", r->prop, raw, bn);
        } else {
            fprintf(out, "%s=%s|%s\n", r->prop, raw, src_s);
        }
        return;
    }

    if (g_output_fmt == FMT_TSV) {
        char p_clean[256], d_clean[256], s_clean[1024];
        sanitize_tsv_field(r->prop, p_clean, sizeof(p_clean));
        sanitize_tsv_field(def_s, d_clean, sizeof(d_clean));
        sanitize_tsv_field(src_s, s_clean, sizeof(s_clean));
        fprintf(out, "%s\t%s\t%s\t%s\t%s\n", kind_s, p_clean, ver_s, d_clean, s_clean);
        return;
    }

    char addr_buf[32];
    if (r->addr) snprintf(addr_buf, sizeof(addr_buf), "0x%llx", (unsigned long long)r->addr);
    else addr_buf[0] = '\0';
    const char *sym_s = r->symbol ? r->symbol : "";
    const char *det_s = r->detail ? r->detail : "";
    const char *vt_s = value_type_name(r->val_type);

    if (g_output_fmt == FMT_TSV_EXT) {
        char p_clean[256], d_clean[256], s_clean[1024], sym_clean[256], det_clean[64];
        sanitize_tsv_field(r->prop, p_clean, sizeof(p_clean));
        sanitize_tsv_field(def_s, d_clean, sizeof(d_clean));
        sanitize_tsv_field(src_s, s_clean, sizeof(s_clean));
        sanitize_tsv_field(sym_s, sym_clean, sizeof(sym_clean));
        sanitize_tsv_field(det_s, det_clean, sizeof(det_clean));
        fprintf(out, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
                kind_s, p_clean, ver_s, d_clean, s_clean, vt_s, sym_clean, addr_buf, det_clean);
        return;
    }

    // FMT_JSONL
    fputs("{\"kind\":\"", out); fputs(kind_s, out);
    fputs("\",\"prop\":", out); emit_json_string(out, r->prop);
    fputs(",\"verdict\":", out); emit_json_string(out, ver_s);
    fputs(",\"default\":", out); emit_json_string(out, def_s);
    fputs(",\"source\":", out); emit_json_string(out, src_s);
    fputs(",\"value_type\":\"", out); fputs(vt_s, out);
    fputs("\",\"symbol\":", out); emit_json_string(out, sym_s);
    fputs(",\"addr\":\"", out); fputs(addr_buf, out);
    fputs("\",\"detail\":", out); emit_json_string(out, det_s);
    fputs("}\n", out);
}

static void emit_scan_record(OutSink *sink, const ScanRecordView *r) {
    if (!sink || !r) return;
    if (g_stats_mode) atomic_fetch_add_explicit(&g_stats.records_raw, 1, memory_order_relaxed);
    if (g_dedup_mode == DEDUP_NONE) {
        format_scan_record(sink->fp, r);
        return;
    }
    if (sink->cnt >= sink->cap) {
        size_t ncap = sink->cap ? (sink->cap * 2) : 64;
        ScanRecord *tmp = realloc(sink->recs, ncap * sizeof(ScanRecord));
        if (!tmp) return;
        sink->recs = tmp;
        sink->cap = ncap;
    }
    ScanRecord *dst = &sink->recs[sink->cnt++];
    dst->kind = r->kind;
    dst->verdict_id = r->verdict_id;
    dst->val_type = r->val_type;
    dst->prop = strdup(r->prop ? r->prop : "");
    dst->def_val = strdup(r->def_val ? r->def_val : "");
    dst->source = strdup(r->source ? r->source : "");
    dst->symbol = strdup(r->symbol ? r->symbol : "");
    dst->detail = r->detail ? r->detail : "";
    dst->addr = r->addr;
    if (r->verdict_id == VERDICT_OTHER) {
        dst->verdict_alloc = strdup(r->verdict_str ? r->verdict_str : "");
        dst->verdict_str = dst->verdict_alloc;
    } else {
        dst->verdict_alloc = NULL;
        dst->verdict_str = r->verdict_str;
    }
}

static int verdict_priority(uint8_t vid, const char *def_val) {
    switch (vid) {
        case VERDICT_BOOL:
        case VERDICT_INT:
        case VERDICT_FLOAT: return 5;
        case VERDICT_STR: return (def_val && def_val[0] != '\0') ? 4 : 3;
        case VERDICT_SETTER: return 2;
        case VERDICT_DYNAMIC: return 1;
        default: return 0;
    }
}

static uint32_t dedup_record_hash(const ScanRecord *rec) {
    uint32_t h = fnv1a(rec->prop ? rec->prop : "");
    if (g_dedup_mode == DEDUP_SOURCE) {
        h ^= (uint32_t)(rec->kind + 1) * 2654435761u;
        h ^= fnv1a(rec->source ? rec->source : "") * 16777619u;
    }
    return h;
}

static int dedup_record_eq(const ScanRecord *a, const ScanRecord *b) {
    if (strcmp(a->prop ? a->prop : "", b->prop ? b->prop : "") != 0) return 0;
    if (g_dedup_mode == DEDUP_SOURCE) {
        if (a->kind != b->kind) return 0;
        if (strcmp(a->source ? a->source : "", b->source ? b->source : "") != 0) return 0;
    }
    return 1;
}

static void dedup_and_flush(OutSink *elf_sinks, int elf_cnt, OutSink *dex_sinks, int dex_cnt, FILE *out) {
    size_t total = 0;
    for (int i = 0; i < elf_cnt; i++) total += elf_sinks[i].cnt;
    for (int i = 0; i < dex_cnt; i++) total += dex_sinks[i].cnt;
    if (total == 0) return;

    size_t hsz = 64;
    while (hsz < total * 2) hsz <<= 1;
    ScanRecord **ht = calloc(hsz, sizeof(ScanRecord *));
    ScanRecord **order = malloc(total * sizeof(ScanRecord *));
    size_t order_cnt = 0;
    if (!ht || !order) {
        free(ht); free(order);
        for (int i = 0; i < elf_cnt; i++) {
            for (size_t j = 0; j < elf_sinks[i].cnt; j++) free_scan_record(&elf_sinks[i].recs[j]);
            free(elf_sinks[i].recs); elf_sinks[i].recs = NULL; elf_sinks[i].cnt = elf_sinks[i].cap = 0;
        }
        for (int i = 0; i < dex_cnt; i++) {
            for (size_t j = 0; j < dex_sinks[i].cnt; j++) free_scan_record(&dex_sinks[i].recs[j]);
            free(dex_sinks[i].recs); dex_sinks[i].recs = NULL; dex_sinks[i].cnt = dex_sinks[i].cap = 0;
        }
        return;
    }

    size_t mask = hsz - 1;
    for (int phase = 0; phase < 2; phase++) {
        OutSink *sinks = (phase == 0) ? elf_sinks : dex_sinks;
        int scnt = (phase == 0) ? elf_cnt : dex_cnt;
        for (int i = 0; i < scnt; i++) {
            for (size_t j = 0; j < sinks[i].cnt; j++) {
                ScanRecord *cand = &sinks[i].recs[j];
                uint32_t h = dedup_record_hash(cand) & (uint32_t)mask;
                size_t found_slot = hsz;
                while (ht[h] != NULL) {
                    if (dedup_record_eq(ht[h], cand)) { found_slot = h; break; }
                    h = (h + 1) & (uint32_t)mask;
                }
                if (found_slot == hsz) {
                    ht[h] = cand;
                    order[order_cnt++] = cand;
                } else {
                    ScanRecord *cur = ht[found_slot];
                    int old_p = verdict_priority(cur->verdict_id, cur->def_val);
                    int new_p = verdict_priority(cand->verdict_id, cand->def_val);
                    int take_new = 0;
                    if (new_p > old_p) take_new = 1;
                    else if (new_p == old_p) {
                        if (cur->val_type == VTYPE_UNKNOWN && cand->val_type != VTYPE_UNKNOWN) take_new = 1;
                        else if ((!cur->symbol || !cur->symbol[0]) && (cand->symbol && cand->symbol[0])) take_new = 1;
                    }
                    if (take_new) {
                        free_scan_record(cur);
                        *cur = *cand;
                        cand->prop = NULL; cand->verdict_alloc = NULL; cand->def_val = NULL;
                        cand->source = NULL; cand->symbol = NULL;
                    }
                }
            }
        }
    }

    for (size_t k = 0; k < order_cnt; k++) {
        ScanRecord *rec = order[k];
        ScanRecordView rv = {
            .kind = rec->kind, .verdict_id = rec->verdict_id, .val_type = rec->val_type,
            .prop = rec->prop, .verdict_str = rec->verdict_str, .def_val = rec->def_val,
            .source = rec->source, .symbol = rec->symbol, .detail = rec->detail, .addr = rec->addr
        };
        format_scan_record(out, &rv);
    }

    free(order);
    free(ht);
    for (int i = 0; i < elf_cnt; i++) {
        for (size_t j = 0; j < elf_sinks[i].cnt; j++) free_scan_record(&elf_sinks[i].recs[j]);
        free(elf_sinks[i].recs); elf_sinks[i].recs = NULL; elf_sinks[i].cnt = elf_sinks[i].cap = 0;
    }
    for (int i = 0; i < dex_cnt; i++) {
        for (size_t j = 0; j < dex_sinks[i].cnt; j++) free_scan_record(&dex_sinks[i].recs[j]);
        free(dex_sinks[i].recs); dex_sinks[i].recs = NULL; dex_sinks[i].cnt = dex_sinks[i].cap = 0;
    }
}

static int load_targets_file(const char *list_path, char ***out_paths, int *out_count) {
    int is_stdin = !strcmp(list_path, "-");
    FILE *fp = is_stdin ? stdin : fopen(list_path, "r");
    if (!fp) return -1;
    int cnt = *out_count;
    size_t cap = (cnt > 0) ? (size_t)(cnt * 2) : 256;
    char **arr = *out_paths;
    if (!arr) {
        arr = malloc(cap * sizeof(char *));
        if (!arr) { if (!is_stdin) fclose(fp); return -1; }
    } else if ((size_t)cnt >= cap) {
        cap = (size_t)cnt * 2;
        char **tmp = realloc(arr, cap * sizeof(char *));
        if (!tmp) { if (!is_stdin) fclose(fp); return -1; }
        arr = tmp;
    }
    char line[2048];
    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\r\n")] = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        size_t len = strlen(p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) p[--len] = '\0';
        if (len == 0 || *p == '#') continue;
        if ((size_t)cnt >= cap) {
            cap *= 2;
            char **tmp = realloc(arr, cap * sizeof(char *));
            if (!tmp) break;
            arr = tmp;
        }
        arr[cnt++] = strdup(p);
    }
    if (!is_stdin) fclose(fp);
    *out_paths = arr;
    *out_count = cnt;
    return 0;
}

enum PropertyApiType { API_TYPE_NONE = 0, API_TYPE_BOOL, API_TYPE_INT, API_TYPE_STR, API_TYPE_GENERIC, API_TYPE_SET };

typedef struct { uint64_t addr; int api_type; int key_reg; } ApiEntry;

enum SyspropKind {
    SYSPROP_NONE = 0,
    SYSPROP_ARG_BOOL,
    SYSPROP_ARG_INT,
    SYSPROP_OPT_BOOL,
    SYSPROP_OPT_INT32,
    SYSPROP_OPT_INT64,
    SYSPROP_OPT_AUTO
};

typedef struct { uint64_t call_vaddr; uint64_t got_off; const char *prop; uint8_t kind; } ElfSyspropTarget;
typedef struct { uint64_t got_off; uint64_t target_va; const char *sym_name; uint8_t is_got_data; } ElfGotSlot;
typedef struct { uint64_t vaddr; const char *name; } ElfSymAddrSlot;
typedef struct { uint64_t start; uint64_t end; } ElfRange;
typedef struct { uint64_t start; uint64_t end; const char *name; } ElfFuncSym;

typedef struct {
    uint64_t plt_start, plt_end;
    const uint8_t *data;
    size_t size;
    Elf64_Ehdr *ehdr;
    Elf64_Phdr *phdr;
    const Elf64_Rela *relas_plt, *relas_dyn;
    size_t count_plt, count_dyn;
    const uint8_t *android_rela;
    size_t android_rela_sz;
    const Elf64_Sym *syms;
    size_t sym_count;
    const char *dynstr;
    const Elf64_Sym *symtab;
    size_t symtab_count;
    const char *strtab;
    int has_property_api;
    ApiEntry *prop_got;
    size_t prop_got_cnt, prop_got_cap;
    ApiEntry *prop_syms;
    size_t prop_syms_cnt, prop_syms_cap;
    uint64_t *guard_got;
    size_t guard_got_cnt, guard_got_cap;
    ElfSyspropTarget *sysprops;
    size_t sysprops_cnt, sysprops_cap;
    ElfGotSlot *got_ht;
    size_t got_ht_mask;
    ElfSymAddrSlot *vaddr_ht;
    size_t vaddr_ht_mask;
    ElfRange *meta_ranges;
    size_t meta_ranges_cnt;
    ElfFuncSym *cxx_funcs;
    size_t cxx_funcs_cnt;
    ElfFuncSym *cxx_ctors;
    size_t cxx_ctors_cnt;
    int indexes_built;
    int meta_built;
    int cxx_built;
    uint64_t dlsym_got, atexit_got;
    uint64_t memo_addr[16384];
    int16_t memo_val[16384];
} ElfContext;

static void elf_push_api_entry(ApiEntry **arr, size_t *cnt, size_t *cap, ApiEntry e) {
    if (*cnt >= *cap) {
        size_t ncap = *cap ? (*cap * 2) : 64;
        ApiEntry *tmp = realloc(*arr, ncap * sizeof(ApiEntry));
        if (!tmp) return;
        *arr = tmp;
        *cap = ncap;
    }
    (*arr)[(*cnt)++] = e;
}

static void elf_push_u64(uint64_t **arr, size_t *cnt, size_t *cap, uint64_t v) {
    if (*cnt >= *cap) {
        size_t ncap = *cap ? (*cap * 2) : 32;
        uint64_t *tmp = realloc(*arr, ncap * sizeof(uint64_t));
        if (!tmp) return;
        *arr = tmp;
        *cap = ncap;
    }
    (*arr)[(*cnt)++] = v;
}

static void elf_push_sysprop(ElfSyspropTarget **arr, size_t *cnt, size_t *cap, ElfSyspropTarget e) {
    if (*cnt >= *cap) {
        size_t ncap = *cap ? (*cap * 2) : 32;
        ElfSyspropTarget *tmp = realloc(*arr, ncap * sizeof(ElfSyspropTarget));
        if (!tmp) return;
        *arr = tmp;
        *cap = ncap;
    }
    (*arr)[(*cnt)++] = e;
}

static void free_elf_context(ElfContext *ctx) {
    free(ctx->prop_got); ctx->prop_got = NULL; ctx->prop_got_cnt = ctx->prop_got_cap = 0;
    free(ctx->prop_syms); ctx->prop_syms = NULL; ctx->prop_syms_cnt = ctx->prop_syms_cap = 0;
    free(ctx->guard_got); ctx->guard_got = NULL; ctx->guard_got_cnt = ctx->guard_got_cap = 0;
    free(ctx->sysprops); ctx->sysprops = NULL; ctx->sysprops_cnt = ctx->sysprops_cap = 0;
    free(ctx->got_ht); ctx->got_ht = NULL; ctx->got_ht_mask = 0;
    free(ctx->vaddr_ht); ctx->vaddr_ht = NULL; ctx->vaddr_ht_mask = 0;
    free(ctx->meta_ranges); ctx->meta_ranges = NULL; ctx->meta_ranges_cnt = 0;
    free(ctx->cxx_funcs); ctx->cxx_funcs = NULL; ctx->cxx_funcs_cnt = 0;
    free(ctx->cxx_ctors); ctx->cxx_ctors = NULL; ctx->cxx_ctors_cnt = 0;
    ctx->indexes_built = 0;
    ctx->meta_built = 0;
    ctx->cxx_built = 0;
}

#define INO_TABLE_SIZE 32768
#define INO_TABLE_MASK (INO_TABLE_SIZE - 1)

static inline int ino_set_insert(_Atomic uint64_t *table, uint64_t ino_key) {
    if (!ino_key) return 0;
    uint32_t ih = (uint32_t)(ino_key ^ (ino_key >> 17)) & INO_TABLE_MASK;
    for (int probe = 0; probe < INO_TABLE_SIZE; probe++) {
        uint64_t cur = atomic_load_explicit(&table[ih], memory_order_relaxed);
        if (cur == ino_key) return 1;
        if (cur == 0) {
            uint64_t expected = 0;
            if (atomic_compare_exchange_strong_explicit(&table[ih], &expected, ino_key,
                                                        memory_order_acq_rel, memory_order_relaxed)) {
                return 0;
            }
            if (expected == ino_key) return 1;
        }
        ih = (ih + 1) & INO_TABLE_MASK;
    }
    return 0;
}

static inline int64_t read_sleb128_buf(const uint8_t **p, const uint8_t *end) {
    int64_t res = 0; int shift = 0; uint8_t b = 0;
    while (*p < end) {
        b = *(*p)++;
        res |= ((int64_t)(b & 0x7F)) << shift;
        shift += 7;
        if (!(b & 0x80)) break;
        if (shift >= 64) break;
    }
    if (shift < 64 && (b & 0x40)) res |= (~0LL << shift);
    return res;
}

static void elf_foreach_android_rela(const ElfContext *ctx,
                                     void (*cb)(uint64_t off, uint64_t info, int64_t addend, void *ud),
                                     void *ud) {
    if (!ctx->android_rela || ctx->android_rela_sz < 6 || memcmp(ctx->android_rela, "APS2", 4) != 0) return;
    const uint8_t *p = ctx->android_rela + 4;
    const uint8_t *end = ctx->android_rela + ctx->android_rela_sz;
    int64_t num_relocs = read_sleb128_buf(&p, end);
    uint64_t offset = (uint64_t)read_sleb128_buf(&p, end);
    int64_t addend = 0;
    int64_t processed = 0;
    while (processed < num_relocs && p < end) {
        int64_t gsize = read_sleb128_buf(&p, end);
        int64_t gflags = read_sleb128_buf(&p, end);
        if (gsize <= 0) break;
        int by_info = (gflags & 1) != 0;
        int by_off = (gflags & 2) != 0;
        int by_add = (gflags & 4) != 0;
        int has_add = (gflags & 8) != 0;
        int64_t g_off_delta = by_off ? read_sleb128_buf(&p, end) : 0;
        uint64_t g_info = by_info ? (uint64_t)read_sleb128_buf(&p, end) : 0;
        if (has_add && by_add) addend += read_sleb128_buf(&p, end);
        if (!has_add) addend = 0;
        for (int64_t g = 0; g < gsize && p <= end; g++) {
            offset += (uint64_t)(by_off ? g_off_delta : read_sleb128_buf(&p, end));
            uint64_t info = by_info ? g_info : (uint64_t)read_sleb128_buf(&p, end);
            if (has_add && !by_add) addend += read_sleb128_buf(&p, end);
            cb(offset, info, has_add ? addend : 0, ud);
        }
        processed += gsize;
    }
}

static inline int arm64_is_ret(uint32_t i) { return (i & 0xFFFFFC1Fu) == 0xD65F0000u; }
static inline int arm64_is_eret(uint32_t i) { return i == 0xD69F03E0u; }
static inline int arm64_is_pac_prologue(uint32_t i) { return i == 0xD503233Fu || i == 0xD503237Fu; }
static inline int arm64_is_pac_epilogue(uint32_t i) { return i == 0xD50323BFu || i == 0xD50323FFu; }
static inline int arm64_is_bl(uint32_t i) { return (i & 0xFC000000u) == 0x94000000u; }
static inline int arm64_is_b(uint32_t i) { return (i & 0xFC000000u) == 0x14000000u; }
static inline int arm64_is_blr(uint32_t i) { return (i & 0xFFFFFC1Fu) == 0xD63F0000u; }
static inline int arm64_is_br(uint32_t i) { return (i & 0xFFFFFC1Fu) == 0xD61F0000u; }

static inline int32_t arm64_branch26_offset(uint32_t i) {
    int32_t imm26 = (int32_t)(i & 0x03FFFFFFu);
    if (imm26 & 0x02000000) imm26 -= 0x04000000;
    return imm26;
}

static inline uint64_t arm64_branch26_target(uint32_t i, uint64_t pc) {
    return (uint64_t)((int64_t)pc + ((int64_t)arm64_branch26_offset(i) << 2));
}

static inline int32_t arm64_branch19_offset(uint32_t i) {
    int32_t imm19 = (int32_t)((i >> 5) & 0x7FFFFu);
    if (imm19 & 0x40000) imm19 -= 0x80000;
    return imm19;
}

static inline int arm64_decode_adrp(uint32_t i, uint64_t pc, uint32_t *rd, uint64_t *page) {
    if ((i & 0x9F000000u) != 0x90000000u) return 0;
    int64_t imm = (int64_t)((((i >> 5) & 0x7FFFFu) << 2) | ((i >> 29) & 0x3u));
    if (imm & 0x100000) imm -= 0x200000;
    if (rd) *rd = i & 0x1Fu;
    if (page) *page = (uint64_t)((int64_t)(pc & ~0xFFFULL) + (imm << 12));
    return 1;
}

static inline int arm64_decode_adr(uint32_t i, uint64_t pc, uint32_t *rd, uint64_t *va) {
    if ((i & 0x9F000000u) != 0x10000000u) return 0;
    int64_t imm = (int64_t)((((i >> 5) & 0x7FFFFu) << 2) | ((i >> 29) & 0x3u));
    if (imm & 0x100000) imm -= 0x200000;
    if (rd) *rd = i & 0x1Fu;
    if (va) *va = (uint64_t)((int64_t)pc + imm);
    return 1;
}

static inline int arm64_decode_mov_reg(uint32_t i, uint32_t *rd, uint32_t *rm) {
    if ((i & 0x7FE003E0u) != 0x2A0003E0u) return 0;
    if (rd) *rd = i & 0x1Fu;
    if (rm) *rm = (i >> 16) & 0x1Fu;
    return 1;
}

static inline int arm64_decode_simm9(uint32_t i) {
    int imm9 = (int)((i >> 12) & 0x1FFu);
    return (imm9 & 0x100) ? (imm9 - 0x200) : imm9;
}

static inline int arm64_decode_simm7(uint32_t i) {
    int imm7 = (int)((i >> 15) & 0x7Fu);
    return (imm7 & 0x40) ? (imm7 - 0x80) : imm7;
}

static inline int arm64_is_flag_setter(uint32_t i) {
    return ((i & 0x7F800000u) == 0x31000000u || (i & 0x7F800000u) == 0x71000000u ||
            (i & 0x7F800000u) == 0x72000000u || (i & 0x7F200000u) == 0x6A000000u ||
            (i & 0x7F200000u) == 0x2B000000u || (i & 0x7F200000u) == 0x6B000000u);
}

static int decode_arm64_bitmask_imm(uint32_t inst, int is64, uint64_t *out) {
    uint32_t N = (inst >> 22) & 1u;
    uint32_t immr = (inst >> 16) & 0x3Fu;
    uint32_t imms = (inst >> 10) & 0x3Fu;
    if (!is64 && N != 0) return 0;
    uint32_t comb = (N << 6) | (~imms & 0x3Fu);
    int len = -1;
    for (int b = 6; b >= 1; b--) {
        if ((comb >> b) & 1u) { len = b; break; }
    }
    if (len < 1) return 0;
    uint32_t levels = (1u << len) - 1u;
    uint32_t s = imms & levels;
    uint32_t r = immr & levels;
    if (s == levels) return 0;
    uint32_t esize = 1u << len;
    uint64_t emask = (esize == 64) ? ~0ULL : ((1ULL << esize) - 1ULL);
    uint64_t welem = (s + 1 == 64) ? ~0ULL : ((1ULL << (s + 1)) - 1ULL);
    if (r) welem = ((welem >> r) | (welem << (esize - r))) & emask;
    uint64_t res = 0;
    uint32_t width = is64 ? 64u : 32u;
    for (uint32_t shift = 0; shift < width; shift += esize) {
        res |= (welem << shift);
    }
    *out = res;
    return 1;
}

static inline int arm64_decode_imm_load(uint32_t i, int64_t cur_rd, int has_cur_rd, uint32_t *out_rd, int64_t *out_val) {
    uint32_t rd = i & 0x1Fu;
    if (rd >= 31) return 0;
    if ((i & 0xFFFFFFE0u) == 0x2A1F03E0u || (i & 0xFFFFFFE0u) == 0xAA1F03E0u) {
        if (out_rd) *out_rd = rd;
        if (out_val) *out_val = 0;
        return 1;
    }
    if ((i & 0xFF800000u) == 0x52800000u || (i & 0xFF800000u) == 0xD2800000u) {
        uint32_t hw = (i >> 21) & 0x3u;
        uint64_t val = ((uint64_t)((i >> 5) & 0xFFFFu)) << (hw * 16);
        if (out_rd) *out_rd = rd;
        if (out_val) *out_val = ((i & 0x80000000u) == 0) ? (int64_t)(uint64_t)(uint32_t)val : (int64_t)val;
        return 1;
    }
    if ((i & 0xFF800000u) == 0x12800000u || (i & 0xFF800000u) == 0x92800000u) {
        uint32_t hw = (i >> 21) & 0x3u;
        uint64_t imm16 = (i >> 5) & 0xFFFFu;
        if (out_rd) *out_rd = rd;
        if (out_val) *out_val = (i & 0x80000000u) ? (int64_t)(~(imm16 << (hw * 16))) : (int32_t)(~(uint32_t)(((uint32_t)imm16) << (hw * 16)));
        return 1;
    }
    if (((i & 0xFF800000u) == 0x72800000u || (i & 0xFF800000u) == 0xF2800000u) && has_cur_rd) {
        uint32_t hw = (i >> 21) & 0x3u;
        uint64_t imm16 = (i >> 5) & 0xFFFFu;
        uint64_t mask = ~(((uint64_t)0xFFFFu) << (hw * 16));
        uint64_t val = (((uint64_t)cur_rd) & mask) | (imm16 << (hw * 16));
        if (out_rd) *out_rd = rd;
        if (out_val) {
            if ((i & 0x80000000u) == 0) {
                *out_val = (cur_rd < 0) ? (int64_t)(int32_t)(uint32_t)val : (int64_t)(uint64_t)(uint32_t)val;
            } else {
                *out_val = (int64_t)val;
            }
        }
        return 1;
    }
    if ((i & 0x7F8003E0u) == 0x320003E0u) {
        uint64_t bval = 0;
        if (decode_arm64_bitmask_imm(i, (i & 0x80000000u) != 0, &bval)) {
            if (out_rd) *out_rd = rd;
            if (out_val) *out_val = (int64_t)bval;
            return 1;
        }
    }
    return 0;
}

typedef struct {
    const char *name;
    uint64_t vaddr, page;
    uint32_t offset;
    int status; // 1 = NOT_A_PROPERTY, 2 = RESOLVED
    int pat_idx;
    char res[128];
    uint64_t t_vaddr;
    uint64_t g_vaddr;
    int is_got_ptr;
    uint64_t call_addr;
    const char *api_sym;
    const char *detail;
    uint8_t api_type;
} PropQuery;

static inline int is_valid_range(const uint8_t *data, size_t size, const void *ptr, size_t len) {
    const uint8_t *p = (const uint8_t *)ptr;
    return (p >= data && p <= data + size && len <= (size_t)((data + size) - p));
}

static inline int is_valid_prop_str(ElfContext *ctx, const char *s, size_t max_len) {
    if (!s) return 0;
    const uint8_t *p = (const uint8_t *)s;
    if (p < ctx->data || p >= ctx->data + ctx->size) return 0;
    size_t avail = (size_t)((ctx->data + ctx->size) - p);
    if (max_len > avail) max_len = avail;
    if (max_len == 0) return 0;
    if (s[0] == '\0') return 1;
    size_t len = 0;
    while (len < max_len && s[len] != '\0') {
        if (s[len] == '%' || s[len] == '\n' || s[len] == '\r' || !isprint((unsigned char)s[len])) return 0;
        len++;
    }
    return (len < max_len && s[len] == '\0');
}

static const void* resolve_vaddr_bounded(ElfContext *ctx, uint64_t vaddr, size_t min_bytes) {
    for (int p = 0; p < ctx->ehdr->e_phnum; p++) {
        if (ctx->phdr[p].p_type == PT_LOAD && vaddr >= ctx->phdr[p].p_vaddr && vaddr < ctx->phdr[p].p_vaddr + ctx->phdr[p].p_filesz) {
            uint64_t rel = vaddr - ctx->phdr[p].p_vaddr;
            uint64_t offset = ctx->phdr[p].p_offset + rel;
            if (rel + min_bytes <= ctx->phdr[p].p_filesz && offset + min_bytes <= ctx->size) return ctx->data + offset;
            return NULL;
        }
    }
    return NULL;
}

static int read_elf_static_int32(ElfContext *ctx, uint64_t vaddr, int32_t *out_val) {
    for (int p = 0; p < ctx->ehdr->e_phnum; p++) {
        Elf64_Phdr *ph = &ctx->phdr[p];
        if (ph->p_type != PT_LOAD) continue;
        if (!(ph->p_flags & PF_W) || (ph->p_flags & PF_X)) continue;
        if (vaddr < ph->p_vaddr || vaddr + 4 > ph->p_vaddr + ph->p_memsz) continue;
        uint64_t rel = vaddr - ph->p_vaddr;
        if (rel + 4 <= ph->p_filesz) {
            uint64_t off = ph->p_offset + rel;
            if (off + 4 > ctx->size) return 0;
            int32_t v = 0;
            memcpy(&v, ctx->data + off, 4);
            *out_val = v;
            return 1;
        } else if (rel >= ph->p_filesz) {
            *out_val = 0;
            return 1;
        }
        return 0;
    }
    return 0;
}

static int read_elf_init_int32(ElfContext *ctx, uint64_t vaddr, int32_t *out_val) {
    for (int p = 0; p < ctx->ehdr->e_phnum; p++) {
        Elf64_Phdr *ph = &ctx->phdr[p];
        if (ph->p_type != PT_LOAD || (ph->p_flags & PF_X)) continue;
        if (vaddr < ph->p_vaddr || vaddr + 4 > ph->p_vaddr + ph->p_filesz) continue;
        uint64_t off = ph->p_offset + (vaddr - ph->p_vaddr);
        if (off + 4 > ctx->size) return 0;
        int32_t v = 0;
        memcpy(&v, ctx->data + off, 4);
        *out_val = v;
        return 1;
    }
    return 0;
}

static int read_elf_init_u8(ElfContext *ctx, uint64_t vaddr, uint8_t *out_val) {
    for (int p = 0; p < ctx->ehdr->e_phnum; p++) {
        Elf64_Phdr *ph = &ctx->phdr[p];
        if (ph->p_type != PT_LOAD || (ph->p_flags & PF_X)) continue;
        if (vaddr < ph->p_vaddr || vaddr + 1 > ph->p_vaddr + ph->p_filesz) continue;
        uint64_t off = ph->p_offset + (vaddr - ph->p_vaddr);
        if (off + 1 > ctx->size) return 0;
        *out_val = ctx->data[off];
        return 1;
    }
    return 0;
}

static uint64_t resolve_got_target_vaddr(ElfContext *ctx, uint64_t got_va) {
    if (ctx->got_ht) {
        uint32_t h = (uint32_t)((got_va ^ (got_va >> 12) ^ (got_va >> 24)) * 2654435761u) & (uint32_t)ctx->got_ht_mask;
        while (ctx->got_ht[h].got_off != 0) {
            if (ctx->got_ht[h].got_off == got_va) {
                if (ctx->got_ht[h].target_va != 0) return ctx->got_ht[h].target_va;
                break;
            }
            h = (h + 1) & (uint32_t)ctx->got_ht_mask;
        }
    } else if (ctx->relas_dyn) {
        for (size_t r = 0; r < ctx->count_dyn; r++) {
            if (!is_valid_range(ctx->data, ctx->size, &ctx->relas_dyn[r], sizeof(Elf64_Rela))) break;
            if (ctx->relas_dyn[r].r_offset != got_va) continue;
            uint32_t rtype = ELF64_R_TYPE(ctx->relas_dyn[r].r_info);
            if (rtype == 1027) return (uint64_t)ctx->relas_dyn[r].r_addend; // R_AARCH64_RELATIVE
            if (rtype == 1025 || rtype == 257) { // GLOB_DAT / ABS64
                uint32_t sidx = ELF64_R_SYM(ctx->relas_dyn[r].r_info);
                if (sidx && ctx->syms && (ctx->sym_count == 0 || sidx < ctx->sym_count) &&
                    is_valid_range(ctx->data, ctx->size, &ctx->syms[sidx], sizeof(Elf64_Sym)) &&
                    ctx->syms[sidx].st_value != 0) {
                    return ctx->syms[sidx].st_value + (uint64_t)ctx->relas_dyn[r].r_addend;
                }
            }
            return 0;
        }
    }
    const uint64_t *pp = (const uint64_t *)resolve_vaddr_bounded(ctx, got_va, 8);
    if (pp && *pp != 0) {
        uint64_t cand = *pp;
        for (int p = 0; p < ctx->ehdr->e_phnum; p++) {
            Elf64_Phdr *ph = &ctx->phdr[p];
            if (ph->p_type == PT_LOAD && !(ph->p_flags & PF_X) &&
                cand >= ph->p_vaddr && cand < ph->p_vaddr + ph->p_filesz) {
                return cand;
            }
        }
    }
    return 0;
}

static uint64_t file_offset_to_vaddr(Elf64_Ehdr *ehdr, Elf64_Phdr *phdr, uint64_t offset) {
    for (int p = 0; p < ehdr->e_phnum; p++) {
        if (phdr[p].p_type == PT_LOAD && offset >= phdr[p].p_offset && offset < phdr[p].p_offset + phdr[p].p_filesz)
            return phdr[p].p_vaddr + (offset - phdr[p].p_offset);
    }
    return offset;
}

static const char* get_sym_name(ElfContext *ctx, uint32_t sym_idx) {
    if (!ctx->syms || !ctx->dynstr) return NULL;
    if (ctx->sym_count > 0 && sym_idx >= ctx->sym_count) return NULL;
    const Elf64_Sym *sym = &ctx->syms[sym_idx];
    if (!is_valid_range(ctx->data, ctx->size, sym, sizeof(Elf64_Sym))) return NULL;
    const char *str = ctx->dynstr + sym->st_name;
    if (!is_valid_range(ctx->data, ctx->size, str, 1)) return NULL;
    size_t max_rem = (size_t)((ctx->data + ctx->size) - (const uint8_t *)str);
    return memchr(str, '\0', max_rem) ? str : NULL;
}

static inline int get_symbol_property_api_type(const char *name, int *out_key_reg) {
    if (!name) return API_TYPE_NONE;
    if (out_key_reg) *out_key_reg = 0;
    int may_match = 0;
    for (const char *p = name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if ((c | 32u) == 'p' && p[1] == 'r' && p[2] == 'o' && p[3] == 'p') { may_match = 1; break; }
        if (c == 'a' && strncmp(p, "aconfig_storage", 15) == 0) { may_match = 1; break; }
        if (c == 'P' && strncmp(p, "PerfConfig", 10) == 0) { may_match = 1; break; }
        if (c == 'S' && strncmp(p, "ServerConfigurable", 18) == 0) { may_match = 1; break; }
        if (c == 'l' && strncmp(p, "limitProcessMemory", 18) == 0) { may_match = 1; break; }
        if (c == 'G' && strncmp(p, "GetCachedStrings", 16) == 0) { may_match = 1; break; }
    }
    if (!may_match) return API_TYPE_NONE;
    if (strstr(name, "VendorTag") || strstr(name, "Metadata") || strstr(name, "_ZN2C2") ||
        strstr(name, "PropertyMap") || strstr(name, "PropertyBag")) return API_TYPE_NONE;
    if (strstr(name, "CachedProperty") && strstr(name, "Get")) {
        if (out_key_reg) *out_key_reg = 1;
        return API_TYPE_STR;
    }
    if (strstr(name, "Logger") && strstr(name, "PropertyGet")) {
        if (out_key_reg) *out_key_reg = 1;
        return API_TYPE_STR;
    }
    if (strstr(name, "PropertyMonitor")) {
        if (out_key_reg) *out_key_reg = 0;
        return API_TYPE_GENERIC;
    }
    if (strstr(name, "perfGetProp")) {
        if (out_key_reg) *out_key_reg = 1;
        return API_TYPE_STR;
    }
    if (strstr(name, "PerfConfigDataStore") || strstr(name, "ServerConfigurableFlag")) {
        if (out_key_reg) *out_key_reg = 1;
        return API_TYPE_STR;
    }
    if (strstr(name, "limitProcessMemory")) {
        if (out_key_reg) *out_key_reg = 0;
        return API_TYPE_INT;
    }
    if (strstr(name, "GetBoolProperty") || strstr(name, "property_get_bool")) return API_TYPE_BOOL;
    if (strstr(name, "GetIntProperty") || strstr(name, "GetUintProperty") || strstr(name, "property_get_int")) return API_TYPE_INT;
    if (strstr(name, "GetCachedStringsFromEnvironment")) {
        if (out_key_reg) *out_key_reg = 1;
        return API_TYPE_GENERIC;
    }
    if (strstr(name, "GetProp") && (strstr(name, "optional") || strstr(name, "sysprop"))) {
        return API_TYPE_GENERIC;
    }
    if (strstr(name, "GetProperty") || strstr(name, "PropertyGet") || strstr(name, "property_get") ||
        strstr(name, "GetProp") ||
        strstr(name, "__system_property_find") || strstr(name, "__system_property_read")) return API_TYPE_STR;
    if (strstr(name, "SetProperty") || strstr(name, "property_set") || strstr(name, "__system_property_set")) return API_TYPE_SET;
    if (strstr(name, "WaitForProperty")) return API_TYPE_GENERIC;
    if (strstr(name, "sysprop") || strstr(name, "system_properties") || strstr(name, "aconfig_storage")) return API_TYPE_GENERIC;
    return API_TYPE_NONE;
}

static inline int is_symbol_guard_or_cache(const char *name) {
    if (!name) return 0;
    return (strstr(name, "guard_release") || strstr(name, "guard_acquire") ||
            strstr(name, "call_once") || strstr(name, "pthread_once"));
}

static inline int is_string_copy_or_init_symbol(const char *name) {
    if (!name) return 0;
    return (strstr(name, "__init") || strstr(name, "memcpy") || strstr(name, "strcpy") ||
            strstr(name, "strlcpy") || strstr(name, "basic_string") || strstr(name, "assign"));
}

static inline int is_prologue_or_nop(uint32_t inst) {
    return (inst == 0xD503201F || inst == 0xD503245F || inst == 0xD50324DF || inst == 0xD503249F || inst == 0xD503233F || inst == 0xD503237F);
}

typedef struct { char *sym; char *prop; uint8_t kind; } SyspropSym;
static SyspropSym *g_sysprop_syms = NULL;
static int lookup_sysprop_sym(const char *sym);
static int classify_sysprop_stub(ElfContext *ctx, const char *sname, uint64_t st_value, uint64_t st_size,
                                 const char **out_prop, uint8_t *out_kind);

static int cmp_api_entry(const void *a, const void *b) {
    uint64_t x = ((const ApiEntry *)a)->addr, y = ((const ApiEntry *)b)->addr;
    return (x > y) - (x < y);
}

static int cmp_u64_val(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int cmp_elf_range(const void *a, const void *b) {
    uint64_t x = ((const ElfRange *)a)->start, y = ((const ElfRange *)b)->start;
    return (x > y) - (x < y);
}

static int cmp_elf_func_addr(const void *a, const void *b) {
    uint64_t x = ((const ElfFuncSym *)a)->start, y = ((const ElfFuncSym *)b)->start;
    return (x > y) - (x < y);
}

static int cmp_elf_func_name(const void *a, const void *b) {
    return strcmp(((const ElfFuncSym *)a)->name, ((const ElfFuncSym *)b)->name);
}

static inline void got_ht_insert(ElfContext *ctx, uint64_t got_off, uint64_t target_va, const char *sym_name, uint8_t is_got_data) {
    if (!ctx->got_ht || got_off == 0) return;
    uint32_t h = (uint32_t)((got_off ^ (got_off >> 12) ^ (got_off >> 24)) * 2654435761u) & (uint32_t)ctx->got_ht_mask;
    for (size_t probe = 0; probe <= ctx->got_ht_mask; probe++) {
        ElfGotSlot *sl = &ctx->got_ht[h];
        if (sl->got_off == 0) {
            sl->got_off = got_off;
            sl->target_va = target_va;
            sl->sym_name = sym_name;
            sl->is_got_data = is_got_data;
            return;
        }
        if (sl->got_off == got_off) {
            if (!sl->target_va && target_va) sl->target_va = target_va;
            if (!sl->sym_name && sym_name) sl->sym_name = sym_name;
            if (is_got_data) sl->is_got_data = 1;
            return;
        }
        h = (h + 1) & (uint32_t)ctx->got_ht_mask;
    }
}

static inline void vaddr_ht_insert(ElfContext *ctx, uint64_t vaddr, const char *name) {
    if (!ctx->vaddr_ht || vaddr == 0 || !name) return;
    uint32_t h = (uint32_t)((vaddr ^ (vaddr >> 12) ^ (vaddr >> 24)) * 2654435761u) & (uint32_t)ctx->vaddr_ht_mask;
    for (size_t probe = 0; probe <= ctx->vaddr_ht_mask; probe++) {
        ElfSymAddrSlot *sl = &ctx->vaddr_ht[h];
        if (sl->vaddr == 0) {
            sl->vaddr = vaddr;
            sl->name = name;
            return;
        }
        if (sl->vaddr == vaddr) return;
        h = (h + 1) & (uint32_t)ctx->vaddr_ht_mask;
    }
}

static void aps2_got_ht_cb(uint64_t off, uint64_t info, int64_t addend, void *ud) {
    ElfContext *ctx = (ElfContext *)ud;
    uint32_t rtype = (uint32_t)(info & 0xFFFFFFFFULL);
    if (rtype == 1027) { // R_AARCH64_RELATIVE
        got_ht_insert(ctx, off, (uint64_t)addend, NULL, 0);
    } else if (rtype == 1025 || rtype == 257 || rtype == 1024 || rtype == 1026) {
        uint32_t sidx = (uint32_t)(info >> 32);
        const char *sn = sidx ? get_sym_name(ctx, sidx) : NULL;
        uint64_t tva = 0;
        if ((rtype == 1025 || rtype == 257) && sidx && ctx->syms && (ctx->sym_count == 0 || sidx < ctx->sym_count) &&
            is_valid_range(ctx->data, ctx->size, &ctx->syms[sidx], sizeof(Elf64_Sym)) &&
            ctx->syms[sidx].st_value != 0) {
            tva = ctx->syms[sidx].st_value + (uint64_t)addend;
        }
        got_ht_insert(ctx, off, tva, sn, (rtype == 1025 || rtype == 1024) ? 1 : 0);
    }
}

static void init_elf_context(ElfContext *ctx, const uint8_t *data, size_t size, Elf64_Ehdr *ehdr, Elf64_Phdr *phdr, int light_mode) {
    memset(ctx, 0, offsetof(ElfContext, memo_addr));
    ctx->data = data; ctx->size = size; ctx->ehdr = ehdr; ctx->phdr = phdr;

    if (ehdr->e_shoff != 0 && ehdr->e_shnum > 0 && ehdr->e_shstrndx < ehdr->e_shnum &&
        is_valid_range(data, size, data + ehdr->e_shoff, (size_t)ehdr->e_shnum * sizeof(Elf64_Shdr))) {
        Elf64_Shdr *shdr = (Elf64_Shdr *)(data + ehdr->e_shoff);
        if (is_valid_range(data, size, data + shdr[ehdr->e_shstrndx].sh_offset, shdr[ehdr->e_shstrndx].sh_size)) {
            const char *shstrtab = (const char *)(data + shdr[ehdr->e_shstrndx].sh_offset);
            size_t shstr_sz = shdr[ehdr->e_shstrndx].sh_size;
            for (int i = 0; i < ehdr->e_shnum; i++) {
                if (shdr[i].sh_name >= shstr_sz) continue;
                if (shdr[i].sh_type != SHT_NOBITS && !is_valid_range(data, size, data + shdr[i].sh_offset, shdr[i].sh_size)) continue;
                const char *name = shstrtab + shdr[i].sh_name;
                if (!strcmp(name, ".plt") || !strcmp(name, ".plt.sec") || !strcmp(name, ".plt.got")) {
                    if (ctx->plt_start == 0 || shdr[i].sh_addr < ctx->plt_start) ctx->plt_start = shdr[i].sh_addr;
                    if (shdr[i].sh_addr + shdr[i].sh_size > ctx->plt_end) ctx->plt_end = shdr[i].sh_addr + shdr[i].sh_size;
                } else if (!strcmp(name, ".rela.plt") && shdr[i].sh_type == SHT_RELA) {
                    ctx->relas_plt = (const Elf64_Rela *)(data + shdr[i].sh_offset);
                    ctx->count_plt = shdr[i].sh_size / sizeof(Elf64_Rela);
                } else if (!strcmp(name, ".rela.dyn") && shdr[i].sh_type == SHT_RELA) {
                    ctx->relas_dyn = (const Elf64_Rela *)(data + shdr[i].sh_offset);
                    ctx->count_dyn = shdr[i].sh_size / sizeof(Elf64_Rela);
                } else if (!strcmp(name, ".rela.dyn") && shdr[i].sh_type == 0x60000002) {
                    ctx->android_rela = data + shdr[i].sh_offset;
                    ctx->android_rela_sz = shdr[i].sh_size;
                } else if (!strcmp(name, ".dynsym")) {
                    ctx->syms = (const Elf64_Sym *)(data + shdr[i].sh_offset);
                    ctx->sym_count = shdr[i].sh_size / sizeof(Elf64_Sym);
                } else if (!strcmp(name, ".dynstr")) {
                    ctx->dynstr = (const char *)(data + shdr[i].sh_offset);
                } else if (!strcmp(name, ".symtab")) {
                    ctx->symtab = (const Elf64_Sym *)(data + shdr[i].sh_offset);
                    ctx->symtab_count = shdr[i].sh_size / sizeof(Elf64_Sym);
                } else if (!strcmp(name, ".strtab")) {
                    ctx->strtab = (const char *)(data + shdr[i].sh_offset);
                }
            }
        }
    }

    if (!ctx->relas_plt || !ctx->syms || !ctx->dynstr) {
        for (int p = 0; p < ehdr->e_phnum; p++) {
            if (phdr[p].p_type != PT_DYNAMIC || !is_valid_range(data, size, data + phdr[p].p_offset, phdr[p].p_filesz)) continue;
            const Elf64_Dyn *dyn = (const Elf64_Dyn *)(data + phdr[p].p_offset);
            size_t dyn_count = phdr[p].p_filesz / sizeof(Elf64_Dyn);
            uint64_t jmprel_v = 0, rela_v = 0, arela_v = 0, sym_v = 0, str_v = 0, hash_v = 0, ghash_v = 0;
            size_t plt_sz = 0, rela_sz = 0, arela_sz = 0, rela_ent = 0;
            for (size_t d = 0; d < dyn_count; d++) {
                if (dyn[d].d_tag == DT_JMPREL) jmprel_v = dyn[d].d_un.d_ptr;
                else if (dyn[d].d_tag == DT_PLTRELSZ) plt_sz = dyn[d].d_un.d_val;
                else if (dyn[d].d_tag == DT_RELA) rela_v = dyn[d].d_un.d_ptr;
                else if (dyn[d].d_tag == DT_RELASZ) rela_sz = dyn[d].d_un.d_val;
                else if (dyn[d].d_tag == DT_RELAENT) rela_ent = dyn[d].d_un.d_val;
                else if (dyn[d].d_tag == 0x60000011) arela_v = dyn[d].d_un.d_ptr;
                else if (dyn[d].d_tag == 0x60000012) arela_sz = dyn[d].d_un.d_val;
                else if (dyn[d].d_tag == DT_SYMTAB) sym_v = dyn[d].d_un.d_ptr;
                else if (dyn[d].d_tag == DT_STRTAB) str_v = dyn[d].d_un.d_ptr;
                else if (dyn[d].d_tag == DT_HASH) hash_v = dyn[d].d_un.d_ptr;
                else if (dyn[d].d_tag == DT_GNU_HASH) ghash_v = dyn[d].d_un.d_ptr;
            }
            if (!ctx->android_rela && arela_v && arela_sz >= 4) {
                const uint8_t *ptr = (const uint8_t *)resolve_vaddr_bounded(ctx, arela_v, arela_sz);
                if (ptr && !memcmp(ptr, "APS2", 4)) { ctx->android_rela = ptr; ctx->android_rela_sz = arela_sz; }
            }
            if (!ctx->relas_plt && jmprel_v && plt_sz >= sizeof(Elf64_Rela)) {
                const Elf64_Rela *ptr = (const Elf64_Rela *)resolve_vaddr_bounded(ctx, jmprel_v, plt_sz);
                if (ptr) { ctx->relas_plt = ptr; ctx->count_plt = plt_sz / sizeof(Elf64_Rela); }
            }
            if (!ctx->relas_dyn && rela_v && rela_sz >= sizeof(Elf64_Rela) && (!rela_ent || rela_ent == sizeof(Elf64_Rela))) {
                const Elf64_Rela *ptr = (const Elf64_Rela *)resolve_vaddr_bounded(ctx, rela_v, rela_sz);
                if (ptr && memcmp(ptr, "APS2", 4) != 0) { ctx->relas_dyn = ptr; ctx->count_dyn = rela_sz / sizeof(Elf64_Rela); }
            }
            if (!ctx->syms && sym_v) ctx->syms = (const Elf64_Sym *)resolve_vaddr_bounded(ctx, sym_v, sizeof(Elf64_Sym));
            if (!ctx->dynstr && str_v) ctx->dynstr = (const char *)resolve_vaddr_bounded(ctx, str_v, 1);
            if (ctx->sym_count == 0) {
                if (hash_v) {
                    const uint32_t *h = (const uint32_t *)resolve_vaddr_bounded(ctx, hash_v, 8);
                    if (h) ctx->sym_count = h[1];
                } else if (ghash_v) {
                    const uint32_t *gh = (const uint32_t *)resolve_vaddr_bounded(ctx, ghash_v, 16);
                    if (gh) {
                        uint32_t nbuckets = gh[0], symoffset = gh[1], bloom_sz = gh[2];
                        if (bloom_sz < 65536 && nbuckets < 1048576) {
                            const uint32_t *buckets = (const uint32_t *)((const Elf64_Addr *)(gh + 4) + bloom_sz);
                            if (is_valid_range(data, size, buckets, (size_t)nbuckets * 4)) {
                                uint32_t max_sym = 0;
                                for (uint32_t b = 0; b < nbuckets; b++) if (buckets[b] > max_sym) max_sym = buckets[b];
                                if (max_sym >= symoffset) {
                                    const uint32_t *chains = buckets + nbuckets;
                                    uint32_t idx = max_sym;
                                    while (is_valid_range(data, size, &chains[idx - symoffset], 4)) {
                                        uint32_t cval = chains[idx++ - symoffset];
                                        if (cval & 1) break;
                                    }
                                    ctx->sym_count = idx;
                                } else if (symoffset > 0) ctx->sym_count = symoffset;
                            }
                        }
                    }
                }
            }
        }
    }

    if (light_mode) return;

    if (ctx->syms && ctx->dynstr && ctx->sym_count > 0) {
        for (size_t s = 0; s < ctx->sym_count; s++) {
            const char *sname = get_sym_name(ctx, (uint32_t)s);
            int key_reg = 0;
            int type = get_symbol_property_api_type(sname, &key_reg);
            if (type != API_TYPE_NONE) {
                ctx->has_property_api = 1;
                if (ctx->syms[s].st_value)
                    elf_push_api_entry(&ctx->prop_syms, &ctx->prop_syms_cnt, &ctx->prop_syms_cap,
                                       (ApiEntry){ctx->syms[s].st_value, type, key_reg});
            }
            if (ctx->syms[s].st_shndx != SHN_UNDEF && ELF64_ST_TYPE(ctx->syms[s].st_info) == STT_FUNC &&
                ctx->syms[s].st_size >= 12 && ctx->syms[s].st_size <= 4096) {
                const char *sp_prop = NULL; uint8_t sp_kind = SYSPROP_NONE;
                if (classify_sysprop_stub(ctx, sname, ctx->syms[s].st_value, ctx->syms[s].st_size, &sp_prop, &sp_kind)) {
                    ctx->has_property_api = 1;
                    elf_push_sysprop(&ctx->sysprops, &ctx->sysprops_cnt, &ctx->sysprops_cap,
                                     (ElfSyspropTarget){ctx->syms[s].st_value, 0, sp_prop, sp_kind});
                }
            }
        }
    }
    if (ctx->symtab && ctx->strtab && ctx->symtab_count > 0) {
        for (size_t s = 0; s < ctx->symtab_count; s++) {
            const Elf64_Sym *sym = &ctx->symtab[s];
            if (!is_valid_range(data, size, sym, sizeof(Elf64_Sym))) break;
            if (sym->st_shndx == SHN_UNDEF || ELF64_ST_TYPE(sym->st_info) != STT_FUNC || sym->st_value == 0 || !sym->st_name) continue;
            const char *sname = ctx->strtab + sym->st_name;
            if (!is_valid_range(data, size, sname, 1) || sname[0] == '$' || strstr(sname, "__invoke")) continue;
            size_t max_rem = (size_t)((data + size) - (const uint8_t *)sname);
            if (!memchr(sname, '\0', max_rem)) continue;
            int key_reg = 0;
            int type = get_symbol_property_api_type(sname, &key_reg);
            if (type != API_TYPE_NONE) {
                ctx->has_property_api = 1;
                elf_push_api_entry(&ctx->prop_syms, &ctx->prop_syms_cnt, &ctx->prop_syms_cap,
                                   (ApiEntry){sym->st_value, type, key_reg});
            }
        }
    }
    if (ctx->relas_plt && ctx->syms && ctx->dynstr) {
        for (size_t r = 0; r < ctx->count_plt; r++) {
            if (!is_valid_range(data, size, &ctx->relas_plt[r], sizeof(Elf64_Rela))) break;
            const char *sname = get_sym_name(ctx, ELF64_R_SYM(ctx->relas_plt[r].r_info));
            if (!sname) continue;
            uint64_t got_off = ctx->relas_plt[r].r_offset;
            int key_reg = 0;
            int type = get_symbol_property_api_type(sname, &key_reg);
            if (type != API_TYPE_NONE) {
                ctx->has_property_api = 1;
                elf_push_api_entry(&ctx->prop_got, &ctx->prop_got_cnt, &ctx->prop_got_cap,
                                   (ApiEntry){got_off, type, key_reg});
            } else if (is_symbol_guard_or_cache(sname)) {
                elf_push_u64(&ctx->guard_got, &ctx->guard_got_cnt, &ctx->guard_got_cap, got_off);
            } else if (!strcmp(sname, "dlsym")) ctx->dlsym_got = got_off;
            else if (strstr(sname, "atexit")) ctx->atexit_got = got_off;
            int sidx = lookup_sysprop_sym(sname);
            if (sidx >= 0) {
                ctx->has_property_api = 1;
                elf_push_sysprop(&ctx->sysprops, &ctx->sysprops_cnt, &ctx->sysprops_cap,
                                 (ElfSyspropTarget){0, got_off, g_sysprop_syms[sidx].prop, g_sysprop_syms[sidx].kind});
            }
        }
    }
    if (ctx->relas_dyn && ctx->syms && ctx->dynstr) {
        for (size_t r = 0; r < ctx->count_dyn; r++) {
            if (!is_valid_range(data, size, &ctx->relas_dyn[r], sizeof(Elf64_Rela))) break;
            uint32_t sym_idx = ELF64_R_SYM(ctx->relas_dyn[r].r_info);
            if (!sym_idx) continue;
            const char *sname = get_sym_name(ctx, sym_idx);
            int key_reg = 0;
            int type = get_symbol_property_api_type(sname, &key_reg);
            if (type != API_TYPE_NONE) {
                ctx->has_property_api = 1;
                elf_push_api_entry(&ctx->prop_got, &ctx->prop_got_cnt, &ctx->prop_got_cap,
                                   (ApiEntry){ctx->relas_dyn[r].r_offset, type, key_reg});
            }
        }
    }
}

static void elf_build_core_indexes(ElfContext *ctx) {
    if (ctx->indexes_built) return;
    ctx->indexes_built = 1;

    if (ctx->prop_got_cnt > 1) qsort(ctx->prop_got, ctx->prop_got_cnt, sizeof(ApiEntry), cmp_api_entry);
    if (ctx->prop_syms_cnt > 1) qsort(ctx->prop_syms, ctx->prop_syms_cnt, sizeof(ApiEntry), cmp_api_entry);
    if (ctx->guard_got_cnt > 1) qsort(ctx->guard_got, ctx->guard_got_cnt, sizeof(uint64_t), cmp_u64_val);

    // 1. O(1) GOT hash table (.rela.plt + .rela.dyn + APS2 packed .rela.dyn)
    size_t aps2_cnt = 0;
    if (ctx->android_rela && ctx->android_rela_sz >= 6 && !memcmp(ctx->android_rela, "APS2", 4)) {
        const uint8_t *p = ctx->android_rela + 4;
        const uint8_t *end = ctx->android_rela + ctx->android_rela_sz;
        int64_t n = read_sleb128_buf(&p, end);
        if (n > 0) aps2_cnt = (size_t)n;
    }
    size_t est = ctx->count_plt + ctx->count_dyn + aps2_cnt;
    if (est > 0 && est <= 1000000) {
        size_t hsz = 64;
        while (hsz < est * 2 && hsz < (1u << 21)) hsz <<= 1;
        ctx->got_ht = calloc(hsz, sizeof(ElfGotSlot));
        if (ctx->got_ht) {
            ctx->got_ht_mask = hsz - 1;
            if (ctx->relas_plt && ctx->syms && ctx->dynstr) {
                for (size_t r = 0; r < ctx->count_plt; r++) {
                    if (!is_valid_range(ctx->data, ctx->size, &ctx->relas_plt[r], sizeof(Elf64_Rela))) break;
                    const char *sn = get_sym_name(ctx, ELF64_R_SYM(ctx->relas_plt[r].r_info));
                    got_ht_insert(ctx, ctx->relas_plt[r].r_offset, 0, sn, 0);
                }
            }
            if (ctx->relas_dyn) {
                for (size_t r = 0; r < ctx->count_dyn; r++) {
                    if (!is_valid_range(ctx->data, ctx->size, &ctx->relas_dyn[r], sizeof(Elf64_Rela))) break;
                    uint32_t rtype = ELF64_R_TYPE(ctx->relas_dyn[r].r_info);
                    if (rtype == 1027) {
                        got_ht_insert(ctx, ctx->relas_dyn[r].r_offset, (uint64_t)ctx->relas_dyn[r].r_addend, NULL, 0);
                    } else if (rtype == 1025 || rtype == 257 || rtype == 1024 || rtype == 1026) {
                        uint32_t sidx = ELF64_R_SYM(ctx->relas_dyn[r].r_info);
                        const char *sn = sidx ? get_sym_name(ctx, sidx) : NULL;
                        uint64_t tva = 0;
                        if ((rtype == 1025 || rtype == 257) && sidx && ctx->syms && (ctx->sym_count == 0 || sidx < ctx->sym_count) &&
                            is_valid_range(ctx->data, ctx->size, &ctx->syms[sidx], sizeof(Elf64_Sym)) &&
                            ctx->syms[sidx].st_value != 0) {
                            tva = ctx->syms[sidx].st_value + (uint64_t)ctx->relas_dyn[r].r_addend;
                        }
                        got_ht_insert(ctx, ctx->relas_dyn[r].r_offset, tva, sn, (rtype == 1025 || rtype == 1024) ? 1 : 0);
                    }
                }
            }
            if (ctx->android_rela && ctx->android_rela_sz >= 6) {
                elf_foreach_android_rela(ctx, aps2_got_ht_cb, ctx);
            }
        }
    }

    // 2. O(1) vaddr -> sym_name hash table
    size_t sym_est = ctx->sym_count + ctx->symtab_count;
    if (sym_est > 0 && sym_est <= 2000000) {
        size_t vsz = 64;
        while (vsz < sym_est * 2 && vsz < (1u << 21)) vsz <<= 1;
        ctx->vaddr_ht = calloc(vsz, sizeof(ElfSymAddrSlot));
        if (ctx->vaddr_ht) ctx->vaddr_ht_mask = vsz - 1;
    }
    if (ctx->vaddr_ht && ctx->syms && ctx->dynstr && ctx->sym_count > 0) {
        for (size_t s = 0; s < ctx->sym_count; s++) {
            if (!is_valid_range(ctx->data, ctx->size, &ctx->syms[s], sizeof(Elf64_Sym))) break;
            uint64_t val = ctx->syms[s].st_value;
            if (!val) continue;
            const char *n = get_sym_name(ctx, (uint32_t)s);
            if (n && n[0]) vaddr_ht_insert(ctx, val, n);
        }
    }
    if (ctx->vaddr_ht && ctx->symtab && ctx->strtab && ctx->symtab_count > 0) {
        for (size_t s = 0; s < ctx->symtab_count; s++) {
            const Elf64_Sym *sym = &ctx->symtab[s];
            if (!is_valid_range(ctx->data, ctx->size, sym, sizeof(Elf64_Sym))) break;
            if (!sym->st_value || !sym->st_name) continue;
            const char *n = ctx->strtab + sym->st_name;
            if (!is_valid_range(ctx->data, ctx->size, n, 1) || !n[0] || n[0] == '$') continue;
            size_t max_rem = (size_t)((ctx->data + ctx->size) - (const uint8_t *)n);
            if (!memchr(n, '\0', max_rem)) continue;
            vaddr_ht_insert(ctx, sym->st_value, n);
        }
    }
}

static void elf_ensure_meta_ranges(ElfContext *ctx) {
    if (ctx->meta_built) return;
    ctx->meta_built = 1;
    if (!ctx->syms || !ctx->dynstr || !ctx->sym_count) return;
    size_t meta_cap = 0;
    for (size_t s = 0; s < ctx->sym_count; s++) {
        if (!is_valid_range(ctx->data, ctx->size, &ctx->syms[s], sizeof(Elf64_Sym))) break;
        const Elf64_Sym *sym = &ctx->syms[s];
        uint64_t val = sym->st_value;
        if (!val) continue;
        const char *n = get_sym_name(ctx, (uint32_t)s);
        if (!n || !n[0]) continue;
        if (strstr(n, "10descriptorE") ||
            (strstr(n, "descriptor") && (strstr(n, "_ZN") || strstr(n, "aidl") || strstr(n, "android"))) ||
            strstr(n, "_ZTI") || strstr(n, "_ZTS") || strstr(n, "_ZTV") || strstr(n, "_ZTC") || strstr(n, "_ZTT")) {
            uint64_t sz = sym->st_size ? sym->st_size : 8;
            if (ctx->meta_ranges_cnt >= meta_cap) {
                size_t nc = meta_cap ? meta_cap * 2 : 64;
                ElfRange *tmp = realloc(ctx->meta_ranges, nc * sizeof(ElfRange));
                if (!tmp) break;
                ctx->meta_ranges = tmp; meta_cap = nc;
            }
            ctx->meta_ranges[ctx->meta_ranges_cnt++] = (ElfRange){val, val + sz};
        }
    }
    if (ctx->meta_ranges_cnt > 1) {
        qsort(ctx->meta_ranges, ctx->meta_ranges_cnt, sizeof(ElfRange), cmp_elf_range);
        size_t w = 0;
        for (size_t i = 1; i < ctx->meta_ranges_cnt; i++) {
            if (ctx->meta_ranges[i].start <= ctx->meta_ranges[w].end) {
                if (ctx->meta_ranges[i].end > ctx->meta_ranges[w].end)
                    ctx->meta_ranges[w].end = ctx->meta_ranges[i].end;
            } else {
                ctx->meta_ranges[++w] = ctx->meta_ranges[i];
            }
        }
        ctx->meta_ranges_cnt = w + 1;
    }
}

static void elf_ensure_cxx_tables(ElfContext *ctx) {
    if (ctx->cxx_built) return;
    ctx->cxx_built = 1;
    size_t func_cap = 0, ctor_cap = 0;
    const Elf64_Sym *tables[2] = { ctx->syms, ctx->symtab };
    size_t counts[2] = { ctx->sym_count, ctx->symtab_count };
    const char *strs[2] = { ctx->dynstr, ctx->strtab };
    for (int t = 0; t < 2; t++) {
        if (!tables[t] || !strs[t] || !counts[t]) continue;
        for (size_t s = 0; s < counts[t]; s++) {
            const Elf64_Sym *sym = &tables[t][s];
            if (!is_valid_range(ctx->data, ctx->size, sym, sizeof(Elf64_Sym))) break;
            if (sym->st_shndx == SHN_UNDEF || ELF64_ST_TYPE(sym->st_info) != STT_FUNC || !sym->st_size || !sym->st_value || !sym->st_name) continue;
            const char *n = strs[t] + sym->st_name;
            if (!is_valid_range(ctx->data, ctx->size, n, 4) || strncmp(n, "_ZN", 3) != 0) continue;
            if (t == 1) {
                size_t max_rem = (size_t)((ctx->data + ctx->size) - (const uint8_t *)n);
                if (!memchr(n, '\0', max_rem)) continue;
            }
            if (ctx->cxx_funcs_cnt >= func_cap) {
                size_t nc = func_cap ? func_cap * 2 : 128;
                ElfFuncSym *tmp = realloc(ctx->cxx_funcs, nc * sizeof(ElfFuncSym));
                if (tmp) { ctx->cxx_funcs = tmp; func_cap = nc; }
            }
            if (ctx->cxx_funcs && ctx->cxx_funcs_cnt < func_cap) {
                ctx->cxx_funcs[ctx->cxx_funcs_cnt++] = (ElfFuncSym){sym->st_value, sym->st_value + sym->st_size, n};
            }
            if (sym->st_size >= 16 && sym->st_size <= 16384 && (strstr(n, "C1E") || strstr(n, "C2E"))) {
                if (ctx->cxx_ctors_cnt >= ctor_cap) {
                    size_t nc = ctor_cap ? ctor_cap * 2 : 64;
                    ElfFuncSym *tmp = realloc(ctx->cxx_ctors, nc * sizeof(ElfFuncSym));
                    if (tmp) { ctx->cxx_ctors = tmp; ctor_cap = nc; }
                }
                if (ctx->cxx_ctors && ctx->cxx_ctors_cnt < ctor_cap) {
                    ctx->cxx_ctors[ctx->cxx_ctors_cnt++] = (ElfFuncSym){sym->st_value, sym->st_value + sym->st_size, n};
                }
            }
        }
    }
    if (ctx->cxx_funcs_cnt > 1) qsort(ctx->cxx_funcs, ctx->cxx_funcs_cnt, sizeof(ElfFuncSym), cmp_elf_func_addr);
    if (ctx->cxx_ctors_cnt > 1) qsort(ctx->cxx_ctors, ctx->cxx_ctors_cnt, sizeof(ElfFuncSym), cmp_elf_func_name);
}

static uint64_t extract_plt_got_target(ElfContext *ctx, uint64_t call_vaddr) {
    const uint32_t *code = (const uint32_t *)resolve_vaddr_bounded(ctx, call_vaddr, 24);
    if (!code) return 0;
    int idx = 0; uint64_t pc = call_vaddr;
    while (idx < 4 && is_prologue_or_nop(code[idx])) { idx++; pc += 4; }
    uint32_t i1 = code[idx], i2 = code[idx + 1];
    uint32_t rd1 = 0; uint64_t pg = 0;
    if (arm64_decode_adrp(i1, pc, &rd1, &pg) && (i2 & 0xFFC00000u) == 0xF9400000u && rd1 == ((i2 >> 5) & 0x1Fu)) {
        return pg + (((i2 >> 10) & 0xFFFu) << 3);
    }
    return 0;
}

static int is_call_to_guard_api(ElfContext *ctx, uint64_t call_vaddr) {
    uint64_t got = extract_plt_got_target(ctx, call_vaddr);
    if (!got || !ctx->guard_got_cnt) return 0;
    if (ctx->indexes_built) {
        return bsearch(&got, ctx->guard_got, ctx->guard_got_cnt, sizeof(uint64_t), cmp_u64_val) != NULL;
    }
    for (size_t i = 0; i < ctx->guard_got_cnt; i++) if (ctx->guard_got[i] == got) return 1;
    return 0;
}

static const char *get_got_symbol_name(ElfContext *ctx, uint64_t got_off) {
    if (ctx->got_ht) {
        uint32_t h = (uint32_t)((got_off ^ (got_off >> 12) ^ (got_off >> 24)) * 2654435761u) & (uint32_t)ctx->got_ht_mask;
        while (ctx->got_ht[h].got_off != 0) {
            if (ctx->got_ht[h].got_off == got_off) return ctx->got_ht[h].sym_name;
            h = (h + 1) & (uint32_t)ctx->got_ht_mask;
        }
        return NULL;
    }
    if (!ctx->dynstr || !ctx->syms) return NULL;
    if (ctx->relas_plt) {
        for (size_t r = 0; r < ctx->count_plt; r++) {
            if (ctx->relas_plt[r].r_offset == got_off) {
                return get_sym_name(ctx, ELF64_R_SYM(ctx->relas_plt[r].r_info));
            }
        }
    }
    if (ctx->relas_dyn) {
        for (size_t r = 0; r < ctx->count_dyn; r++) {
            if (ctx->relas_dyn[r].r_offset == got_off) {
                return get_sym_name(ctx, ELF64_R_SYM(ctx->relas_dyn[r].r_info));
            }
        }
    }
    return NULL;
}

static const char *get_vaddr_symbol_name(ElfContext *ctx, uint64_t vaddr) {
    uint64_t got = extract_plt_got_target(ctx, vaddr);
    if (got) {
        const char *gn = get_got_symbol_name(ctx, got);
        if (gn) return gn;
    }
    if (ctx->vaddr_ht) {
        uint32_t h = (uint32_t)((vaddr ^ (vaddr >> 12) ^ (vaddr >> 24)) * 2654435761u) & (uint32_t)ctx->vaddr_ht_mask;
        while (ctx->vaddr_ht[h].vaddr != 0) {
            if (ctx->vaddr_ht[h].vaddr == vaddr) return ctx->vaddr_ht[h].name;
            h = (h + 1) & (uint32_t)ctx->vaddr_ht_mask;
        }
        return NULL;
    }
    if (ctx->syms && ctx->dynstr && ctx->sym_count > 0) {
        for (size_t s = 0; s < ctx->sym_count; s++) {
            if (ctx->syms[s].st_value == vaddr) {
                return get_sym_name(ctx, (uint32_t)s);
            }
        }
    }
    if (ctx->symtab && ctx->strtab && ctx->symtab_count > 0) {
        for (size_t s = 0; s < ctx->symtab_count; s++) {
            if (ctx->symtab[s].st_value == vaddr && ctx->symtab[s].st_name) {
                const char *sn = ctx->strtab + ctx->symtab[s].st_name;
                if (sn[0] && sn[0] != '$') return sn;
            }
        }
    }
    return NULL;
}

static inline int instruction_writes_reg(uint32_t inst, uint32_t *rd1, uint32_t *rd2) {
    *rd1 = 31; *rd2 = 31;
    // SIMD / Floating-point instructions write vector/FP registers (V0-V31), NOT general purpose X0-X30
    if ((inst & 0x0E000000) == 0x0E000000) return 0; // Advanced SIMD vector & scalar
    if ((inst & 0x5E000000) == 0x1E000000) return 0; // Floating point data processing
    if ((inst & 0x3E000000) == 0x2C000000) return 0; // SIMD LDP / STP
    if ((inst & 0x3B200000) == 0x3C000000) return 0; // SIMD LDR / STR
    if ((inst & 0x04000000) != 0 && ((inst & 0x0A000000) == 0x08000000 || (inst & 0x3A000000) == 0x28000000)) return 0; // Load/Store FP/SIMD (V bit = 1)

    if ((inst & 0xFC000000) == 0x14000000) return 0; // B
    if ((inst & 0xFC000000) == 0x94000000) { *rd1 = 30; return 1; } // BL writes LR (X30)
    if ((inst & 0xFE000000) == 0x54000000) return 0; // B.cond
    if ((inst & 0x7E000000) == 0x34000000) return 0; // CBZ / CBNZ
    if ((inst & 0x7E000000) == 0x36000000) return 0; // TBZ / TBNZ
    if ((inst & 0x3FE00000) == 0x3A400000) return 0; // CCMP / CCMN (conditional compare does not write registers)
    if ((inst & 0x3F200000) == 0x38800000 || (inst & 0xFF000000) == 0xD8000000) return 0; // PRFM / PRFUM
    if ((inst & 0xFFE00000) == 0xD5000000) return 0; // System instructions (MSR, NOP, HINT, BARRIER)
    if ((inst & 0xFE000000) == 0xD6000000) {
        if ((inst & 0xFFFFFC1F) == 0xD63F0000) { *rd1 = 30; return 1; } // BLR
        return 0; // BR, RET
    }
    if ((inst & 0x3A000000) == 0x28000000) {
        if (inst & 0x00400000) { // LDP
            *rd1 = inst & 0x1F;
            *rd2 = (inst >> 10) & 0x1F;
            return 1;
        }
        return 0; // STP
    }
    if ((inst & 0x0A000000) == 0x08000000) {
        if (inst & 0x00400000) { // LDR / LDUR
            *rd1 = inst & 0x1F;
            return 1;
        }
        return 0; // STR / STUR
    }
    uint32_t rd = inst & 0x1F;
    if (rd < 31) {
        *rd1 = rd;
        return 1;
    }
    return 0;
}

static int is_code_string_init(ElfContext *ctx, uint64_t call_vaddr) {
    const uint32_t *code = (const uint32_t *)resolve_vaddr_bounded(ctx, call_vaddr, 256);
    if (!code) return 0;
    for (size_t step = 0; step < 96; step++) {
        if (!is_valid_range(ctx->data, ctx->size, &code[step], 4)) break;
        uint32_t inst = code[step];
        if ((inst & 0xFFFFFC1F) == 0xD65F0000) break; // RET
        if ((inst & 0xFC000000) == 0x94000000) { // BL
            int32_t imm26 = inst & 0x03FFFFFF; if (imm26 & 0x02000000) imm26 -= 0x04000000;
            uint64_t tgt = call_vaddr + (step * 4) + (imm26 << 2);
            const char *tfn = get_vaddr_symbol_name(ctx, tgt);
            if (tfn && (strstr(tfn, "strlen") || strstr(tfn, "memmove") || strstr(tfn, "memcpy"))) return 1;
        }
    }
    return 0;
}

static inline int is_string_copy_or_init(ElfContext *ctx, uint64_t cv, const char *name) {
    if (name && is_string_copy_or_init_symbol(name)) return 1;
    if (cv && is_code_string_init(ctx, cv)) return 1;
    return 0;
}

static int is_call_to_property_api(ElfContext *ctx, uint64_t call_vaddr, int depth, int *out_api_type, uint32_t *out_key_mask) {
    if (depth > 4) return 0;
    uint32_t mh = (uint32_t)((call_vaddr >> 2) ^ (call_vaddr >> 8)) & 16383;
    if (ctx->memo_addr[mh] == call_vaddr && ctx->memo_val[mh] != 0) {
        int16_t mv = ctx->memo_val[mh];
        if (mv < 0) return 0;
        if ((mv & 0x4000) && depth > 0) return 0;
        if (out_api_type) *out_api_type = mv & 0x0F;
        if (out_key_mask) *out_key_mask = ((uint16_t)mv >> 4) & 0xFF;
        return 1;
    }

    const char *vname = get_vaddr_symbol_name(ctx, call_vaddr);
    if (vname && (strstr(vname, "WaitForProperty") || strstr(vname, "PropertyMonitor"))) {
        ctx->memo_addr[mh] = call_vaddr;
        ctx->memo_val[mh] = (int16_t)(0x4000 | (1 << 4) | (API_TYPE_GENERIC & 0x0F));
        if (depth == 0) {
            if (out_api_type) *out_api_type = API_TYPE_GENERIC;
            if (out_key_mask) *out_key_mask = 1;
            return 1;
        }
        return 0;
    }
    if (vname && !strstr(vname, "__invoke")) {
        int v_kreg = 0;
        int v_type = get_symbol_property_api_type(vname, &v_kreg);
        if (v_type != API_TYPE_NONE) {
            uint32_t mask = (1u << v_kreg);
            ctx->memo_addr[mh] = call_vaddr;
            ctx->memo_val[mh] = (int16_t)((mask << 4) | (v_type & 0x0F));
            if (out_api_type) *out_api_type = v_type;
            if (out_key_mask) *out_key_mask = mask;
            return 1;
        }
    }

    int local_type = API_TYPE_GENERIC;
    if (ctx->indexes_built && ctx->prop_syms_cnt > 0) {
        ApiEntry key = { call_vaddr, 0, 0 };
        ApiEntry *hit = bsearch(&key, ctx->prop_syms, ctx->prop_syms_cnt, sizeof(ApiEntry), cmp_api_entry);
        if (hit) {
            local_type = hit->api_type;
            uint32_t mask = (1u << hit->key_reg);
            ctx->memo_addr[mh] = call_vaddr; ctx->memo_val[mh] = (int16_t)((mask << 4) | (local_type & 0x0F));
            if (out_api_type) *out_api_type = local_type;
            if (out_key_mask) *out_key_mask = mask;
            return 1;
        }
    } else {
        for (size_t s = 0; s < ctx->prop_syms_cnt; s++) {
            if (ctx->prop_syms[s].addr == call_vaddr) {
                local_type = ctx->prop_syms[s].api_type;
                uint32_t mask = (1u << ctx->prop_syms[s].key_reg);
                ctx->memo_addr[mh] = call_vaddr; ctx->memo_val[mh] = (int16_t)((mask << 4) | (local_type & 0x0F));
                if (out_api_type) *out_api_type = local_type;
                if (out_key_mask) *out_key_mask = mask;
                return 1;
            }
        }
    }
    uint64_t got = extract_plt_got_target(ctx, call_vaddr);
    if (got) {
        if (ctx->indexes_built && ctx->prop_got_cnt > 0) {
            ApiEntry key = { got, 0, 0 };
            ApiEntry *hit = bsearch(&key, ctx->prop_got, ctx->prop_got_cnt, sizeof(ApiEntry), cmp_api_entry);
            if (hit) {
                local_type = hit->api_type;
                uint32_t mask = (1u << hit->key_reg);
                ctx->memo_addr[mh] = call_vaddr; ctx->memo_val[mh] = (int16_t)((mask << 4) | (local_type & 0x0F));
                if (out_api_type) *out_api_type = local_type;
                if (out_key_mask) *out_key_mask = mask;
                return 1;
            }
        } else {
            for (size_t i = 0; i < ctx->prop_got_cnt; i++) {
                if (ctx->prop_got[i].addr == got) {
                    local_type = ctx->prop_got[i].api_type;
                    uint32_t mask = (1u << ctx->prop_got[i].key_reg);
                    ctx->memo_addr[mh] = call_vaddr; ctx->memo_val[mh] = (int16_t)((mask << 4) | (local_type & 0x0F));
                    if (out_api_type) *out_api_type = local_type;
                    if (out_key_mask) *out_key_mask = mask;
                    return 1;
                }
            }
        }
        ctx->memo_addr[mh] = call_vaddr; ctx->memo_val[mh] = -1;
        return 0;
    }
    const uint32_t *code = (const uint32_t *)resolve_vaddr_bounded(ctx, call_vaddr, 4);
    if (!code) {
        ctx->memo_addr[mh] = call_vaddr; ctx->memo_val[mh] = -1;
        return 0;
    }

    int reg_src[32];
    for (int r = 0; r < 8; r++) reg_src[r] = r;
    for (int r = 8; r < 32; r++) reg_src[r] = -1;
    int stack_arg = -1;
    uint32_t collected_key_mask = 0;
    int final_type = API_TYPE_NONE;
    int has_int_conv = 0, has_bool_conv = 0;

    for (size_t step = 0; step < 96; step++) {
        if (!is_valid_range(ctx->data, ctx->size, &code[step], 4)) break;
        uint32_t sub = code[step];
        if ((sub & 0xFFFFFC1F) == 0xD65F0000 || (sub & 0xFFFFFC1F) == 0xD61F0000) break;

        // MOV Xd, Xm / MOV Wd, Wm
        if ((sub & 0xFFE0FFE0) == 0xAA0003E0 || (sub & 0xFFE0FFE0) == 0x2A0003E0) {
            uint32_t rd = sub & 0x1F;
            uint32_t rm = (sub >> 16) & 0x1F;
            reg_src[rd] = reg_src[rm];
            continue;
        }

        // ADD / SUB Xd, SP/X29, #imm (stack buffer reference)
        if (((sub & 0xFF800000) == 0x91000000) || ((sub & 0xFF800000) == 0xD1000000)) {
            uint32_t rd = sub & 0x1F;
            uint32_t rn = (sub >> 5) & 0x1F;
            if ((rn == 31 || rn == 29) && stack_arg >= 0) {
                reg_src[rd] = stack_arg;
                continue;
            }
        }

        // CSEL / CSINC Xd, Xn, Xm, cond
        if (((sub & 0xFFE00C00) == 0x9A800000) || ((sub & 0xFFE00C00) == 0x1A800000) ||
            ((sub & 0xFFE00C00) == 0x9A800400) || ((sub & 0xFFE00C00) == 0x1A800400)) {
            uint32_t rd = sub & 0x1F;
            uint32_t xn = (sub >> 5) & 0x1F;
            uint32_t xm = (sub >> 16) & 0x1F;
            if (reg_src[xn] >= 0) reg_src[rd] = reg_src[xn];
            else if (reg_src[xm] >= 0) reg_src[rd] = reg_src[xm];
            else reg_src[rd] = -1;
            continue;
        }

        // LDR Xd, [Xn, #imm]
        if ((sub & 0xFFC00000) == 0xF9400000) {
            uint32_t rd = sub & 0x1F;
            uint32_t xn = (sub >> 5) & 0x1F;
            if (reg_src[xn] >= 0) reg_src[rd] = reg_src[xn];
            else reg_src[rd] = -1;
            continue;
        }

        // B.cond / CBZ / CBNZ / TBZ / TBNZ: conditional forward branch over guard/error block
        int is_b_cond = ((sub & 0xFF000010) == 0x54000000);
        int is_cbz = ((sub & 0x7E000000) == 0x34000000);
        int is_tbz = ((sub & 0x7E000000) == 0x36000000);
        if (is_b_cond || is_cbz || is_tbz) {
            int32_t c_simm = 0;
            if (is_b_cond || is_cbz) {
                c_simm = (int32_t)((sub >> 5) & 0x7FFFF);
                if (c_simm & 0x40000) c_simm -= 0x80000;
            } else {
                c_simm = (int32_t)((sub >> 5) & 0x3FFF);
                if (c_simm & 0x2000) c_simm -= 0x4000;
            }
            if (c_simm > 1 && (step + c_simm) < 96) {
                // If the block before the target terminates in an unconditional branch (B) or return (RET)
                uint32_t end_insn = code[step + c_simm - 1];
                if ((end_insn & 0xFC000000) == 0x14000000 || (end_insn & 0xFFFFFC1F) == 0xD65F0000) {
                    step += (c_simm - 1);
                    continue;
                }
            }
        }

        // Call (BL) or Tail Call (B)
        if ((sub & 0xFC000000) == 0x94000000 || (sub & 0xFC000000) == 0x14000000) {
            int is_uncond_b = ((sub & 0xFC000000) == 0x14000000);
            int32_t simm = sub & 0x03FFFFFF;
            if (simm & 0x02000000) simm -= 0x04000000;
            uint64_t nested = call_vaddr + (step * 4) + (simm << 2);
            uint64_t ngot = extract_plt_got_target(ctx, nested);
            if (ngot && ctx->dlsym_got && ngot == ctx->dlsym_got) {
                uint64_t x1_page = 0, x1_vaddr = 0;
                for (size_t prev = (step >= 8 ? step - 8 : 0); prev < step; prev++) {
                    uint32_t pi = code[prev];
                    if ((pi & 0x9F000000) == 0x90000000 && (pi & 0x1F) == 1) {
                        int64_t m = (int64_t)((((pi >> 5) & 0x7FFFF) << 2) | ((pi >> 29) & 0x3));
                        if (m & 0x100000) m -= 0x200000;
                        x1_page = ((call_vaddr + prev * 4) & ~0xFFFULL) + (m << 12);
                    } else if ((pi & 0xFF800000) == 0x91000000 && (pi & 0x1F) == 1 && ((pi >> 5) & 0x1F) == 1 && x1_page) {
                        x1_vaddr = x1_page + ((pi >> 10) & 0xFFF);
                    }
                }
                if (x1_vaddr) {
                    const char *sreq = (const char *)resolve_vaddr_bounded(ctx, x1_vaddr, 1);
                    if (is_valid_prop_str(ctx, sreq, 128)) {
                        int key_reg = 0;
                        int type = get_symbol_property_api_type(sreq, &key_reg);
                        if (type != API_TYPE_NONE) {
                            int caller_key_reg = (reg_src[key_reg] >= 0 && reg_src[key_reg] <= 7) ? reg_src[key_reg] : 0;
                            collected_key_mask |= (1 << caller_key_reg);
                            if (final_type == API_TYPE_NONE) final_type = type;
                        }
                    }
                }
            }
            int nested_type = API_TYPE_NONE;
            uint32_t nested_key_mask = 0;
            if (is_call_to_property_api(ctx, nested, depth + 1, &nested_type, &nested_key_mask)) {
                for (int r = 0; r <= 7; r++) {
                    if (nested_key_mask & (1 << r)) {
                        int caller_key_reg = reg_src[r];
                        if (caller_key_reg >= 0 && caller_key_reg <= 7) {
                            collected_key_mask |= (1 << caller_key_reg);
                        }
                    }
                }
                if (collected_key_mask && final_type == API_TYPE_NONE) {
                    final_type = nested_type;
                }
            }

            if (is_uncond_b) {
                if (simm > 0 && (step + simm) < 96) {
                    step += (simm - 1);
                    continue;
                }
                break;
            }

            const char *fn = get_vaddr_symbol_name(ctx, nested);
            
            if (fn && strstr(fn, "__system_property_wait")) {
                continue;
            }
            if (fn) {
                if (strstr(fn, "strtol") || strstr(fn, "atoi") || strstr(fn, "strtoll") ||
                    strstr(fn, "strtoul") || strstr(fn, "atol") || strstr(fn, "strtoimax") ||
                    strstr(fn, "strtoumax")) {
                    has_int_conv = 1;
                }
            }
            if (nested_type == API_TYPE_INT) has_int_conv = 1;
            else if (nested_type == API_TYPE_BOOL) has_bool_conv = 1;

            if (fn && is_symbol_guard_or_cache(fn)) continue;
            if (is_string_copy_or_init(ctx, nested, fn)) {
                if (reg_src[1] >= 0 && reg_src[1] <= 7) stack_arg = reg_src[1];
                continue;
            }
            if (fn && strstr(fn, "getenv")) {
                if (step + 1 < 96) {
                    uint32_t next_sub = code[step + 1];
                    if ((next_sub & 0x7F00001F) == 0x34000000) { // cbz x0, target
                        int32_t simm_cbz = (next_sub >> 5) & 0x7FFFF;
                        if (simm_cbz & 0x40000) simm_cbz -= 0x80000;
                        if (simm_cbz > 0 && (step + 1 + simm_cbz) < 96) {
                            step = step + simm_cbz;
                            continue;
                        }
                    }
                }
            }
            if (fn && (strstr(fn, "strlen") || strstr(fn, "_Zn") || strstr(fn, "_Zd") || strstr(fn, "alloc") || strstr(fn, "free"))) continue;

            // Промежуточный вызов разрушает caller-saved регистры X0-X18 и LR
            for (int r = 0; r <= 18; r++) reg_src[r] = -1;
            reg_src[30] = -1;
            continue;
        }

        uint32_t w1 = 31, w2 = 31;
        if (instruction_writes_reg(sub, &w1, &w2)) {
            if (w1 < 32) reg_src[w1] = -1;
            if (w2 < 32) reg_src[w2] = -1;
        }
    }
    if (collected_key_mask != 0) {
        if (final_type == API_TYPE_STR || final_type == API_TYPE_GENERIC) {
            if (has_int_conv) final_type = API_TYPE_INT;
            else if (has_bool_conv) final_type = API_TYPE_BOOL;
        }
        ctx->memo_addr[mh] = call_vaddr;
        ctx->memo_val[mh] = (int16_t)((collected_key_mask << 4) | (final_type & 0x0F));
        if (out_api_type) *out_api_type = final_type;
        if (out_key_mask) *out_key_mask = collected_key_mask;
        return 1;
    }
    if (depth <= 2) {
        ctx->memo_addr[mh] = call_vaddr; ctx->memo_val[mh] = -1;
    }
    return 0;
}

static int is_virtual_property_call(ElfContext *ctx, const uint32_t *insts, size_t cnt, uint64_t seg_v, size_t add_idx, size_t k, uint32_t preg, uint32_t blr_rn) {
    size_t blr_idx = add_idx + k;
    // В виртуальном вызове (this->GetProperty(key, &val)) X0 — это this, поэтому имя свойства строго в X1 (preg == 1)
    if (blr_idx >= cnt || preg != 1 || k > 16) return 0;
    int has_stack_out_arg = 0;
    for (size_t s = 1; s < k; s++) {
        uint32_t m = insts[add_idx + s];
        if ((m & 0xFFFFFC1F) == 0xD65F0000 || (m & 0xFC000000) == 0x94000000 || (m & 0xFFFFFC1F) == 0xD63F0000) return 0;
        int br = ((m & 0x7C000000) == 0x14000000 || (m & 0x7E000000) == 0x34000000 || (m & 0x7E000000) == 0x36000000);
        int st = ((m & 0x3B000000) == 0x38000000 || (m & 0x3B000000) == 0x39000000);
        if (!br && !st && (m & 0x1F) == preg) return 0;
        // ADD / SUB / MOV X2, SP/X29/X19-X28/X0 (передача указателя &val в 3-м аргументе X2)
        uint32_t rd = m & 0x1F;
        uint32_t rn = (m >> 5) & 0x1F;
        if (rd == 2 && (rn == 31 || rn == 29 || (rn >= 19 && rn <= 28) || rn == 0)) {
            if ((m & 0xFF800000) == 0x91000000 || (m & 0xFF800000) == 0xD1000000 || (m & 0x7FE003E0) == 0x2A0003E0) {
                has_stack_out_arg = 1;
            }
        }
    }
    // Поиск подготовки указателя X2 назад (до 8 инструкций до ADRP/ADD X1)
    if (!has_stack_out_arg) {
        size_t b_start = add_idx > 8 ? add_idx - 8 : 0;
        for (size_t s = add_idx; s > b_start; s--) {
            uint32_t m = insts[s - 1];
            if ((m & 0xFFFFFC1F) == 0xD65F0000 || (m & 0xFC000000) == 0x94000000 || (m & 0xFFFFFC1F) == 0xD63F0000) break;
            uint32_t rd = m & 0x1F;
            uint32_t rn = (m >> 5) & 0x1F;
            if (rd == 2 && (rn == 31 || rn == 29 || (rn >= 19 && rn <= 28) || rn == 0)) {
                if ((m & 0xFF800000) == 0x91000000 || (m & 0xFF800000) == 0xD1000000 || (m & 0x7FE003E0) == 0x2A0003E0) {
                    has_stack_out_arg = 1;
                    break;
                }
            }
        }
    }
    int vload = 0;
    for (size_t b = 1; b <= 4 && blr_idx >= b; b++) {
        if ((insts[blr_idx - b] & 0xFFC00000) == 0xF9400000 && (insts[blr_idx - b] & 0x1F) == blr_rn) { vload = 1; break; }
    }
    if (!vload) return 0;
    for (size_t a = 1; a <= 10 && (blr_idx + a) < cnt; a++) {
        uint32_t post = insts[blr_idx + a];
        if ((post & 0xFFFFFC1F) == 0xD65F0000) break;
        if ((post & 0xFC000000) == 0x94000000) {
            int32_t s26 = post & 0x03FFFFFF; if (s26 & 0x02000000) s26 -= 0x04000000;
            if (is_call_to_guard_api(ctx, seg_v + ((blr_idx + a) * 4) + (s26 << 2))) return 1;
        }
    }
    return (has_stack_out_arg && ctx->has_property_api);
}

static int is_ptr_in_metadata_symbol(ElfContext *ctx, uint64_t ptr_vaddr) {
    if (ctx->indexes_built) {
        elf_ensure_meta_ranges(ctx);
        if (!ctx->meta_ranges || !ctx->meta_ranges_cnt) return 0;
        size_t lo = 0, hi = ctx->meta_ranges_cnt;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (ptr_vaddr < ctx->meta_ranges[mid].start) hi = mid;
            else if (ptr_vaddr >= ctx->meta_ranges[mid].end) lo = mid + 1;
            else return 1;
        }
        return 0;
    }
    if (!ctx->syms || !ctx->dynstr || !ctx->sym_count) return 0;
    for (size_t s = 0; s < ctx->sym_count; s++) {
        if (!is_valid_range(ctx->data, ctx->size, &ctx->syms[s], sizeof(Elf64_Sym))) break;
        uint64_t val = ctx->syms[s].st_value, sz = ctx->syms[s].st_size ? ctx->syms[s].st_size : 8;
        if (ptr_vaddr >= val && ptr_vaddr < val + sz) {
            const char *n = get_sym_name(ctx, (uint32_t)s);
            if (n && (strstr(n, "10descriptorE") || (strstr(n, "descriptor") && (strstr(n, "_ZN") || strstr(n, "aidl") || strstr(n, "android"))) ||
                strstr(n, "_ZTI") || strstr(n, "_ZTS") || strstr(n, "_ZTV") || strstr(n, "_ZTC") || strstr(n, "_ZTT"))) return 1;
        }
    }
    return 0;
}

static int is_aidl_or_type_descriptor(const char *s) {
    if (!s || (strncmp(s, "vendor.", 7) && strncmp(s, "android.", 8) && strncmp(s, "aidl.", 5))) return 0;
    const char *dot = strrchr(s, '.'); if (!dot) return 0;
    const char *leaf = dot + 1; size_t len = strlen(leaf); if (len < 2) return 0;
    if (leaf[0] == 'I' && isupper((unsigned char)leaf[1])) return 1;
    if (leaf[0] == 'B' && (leaf[1] == 'p' || leaf[1] == 'n') && isupper((unsigned char)leaf[2])) return 1;
    if (isupper((unsigned char)leaf[0])) {
        int low = 0;
        for (size_t i = 1; i < len; i++) {
            if (islower((unsigned char)leaf[i])) low = 1;
            else if (isupper((unsigned char)leaf[i]) && low) return 1;
        }
    }
    return 0;
}

static int has_non_prop_file_ext(const char *s, size_t len) {
    static const char *const kExts[] = {
        "so", "png", "jpg", "jpeg", "webp", "svg", "gif", "bmp", "ico",
        "xml", "conf", "cfg", "json", "txt", "bin", "dat", "db",
        "apk", "jar", "dex", "vdex", "odex", "oat", "art",
        "ttf", "otf", "wav", "ogg", "mp3", "mp4",
        "rc", "sh", "ko", "img", "pb", "proto", "prop",
        "glsl", "spv", "cl", "c", "h", "cpp", "cc",
        "java", "kt", "py", "rs", "go", "html", "css", "js",
        NULL
    };
    const char *dot = NULL;
    for (size_t i = len; i > 0; i--) {
        if (s[i - 1] == '.') { dot = s + i; break; }
    }
    if (!dot) return 0;
    size_t elen = (size_t)((s + len) - dot);
    if (elen == 0 || elen > 5) return 0;
    for (int i = 0; kExts[i] != NULL; i++) {
        if (strlen(kExts[i]) == elen && strncasecmp(dot, kExts[i], elen) == 0) return 1;
    }
    return 0;
}

static int is_candidate_prop_syntax(const char *s, size_t len) {
    // Чистая грамматика Bionic AOSP: длина 3..91, первый символ латинский, последний - буквенно-цифровой
    if (len < 3 || len > 91 || s[0] < 'a' || s[0] > 'z') return 0;
    if (!isalnum((unsigned char)s[len - 1])) return 0;
    if (has_non_prop_file_ext(s, len)) return 0;


    int dots = 0, seg_len = 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == '.') {
            if (seg_len == 0) return 0; // Запрет пустых сегментов и двойных точек ".."
            dots++;
            seg_len = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || (dots > 0 && c >= 'A' && c <= 'Z')) {
            seg_len++;
        } else {
            return 0; // Недопустимый символ по стандарту Bionic
        }
    }
    return (dots >= 1 && seg_len >= 1);
}

static int scan_ctor_for_field_default(ElfContext *ctx, uint64_t sym_va, uint64_t sym_sz, int target_off,
                                       int *found, int *ambiguous, int32_t *found_val) {
    const uint32_t *cinsts = (const uint32_t *)resolve_vaddr_bounded(ctx, sym_va, sym_sz);
    if (!cinsts) return 0;
    size_t ccnt = sym_sz / 4;
    uint32_t this_mask = (1u << 0);
    int c_has_int[32] = {0};
    int64_t c_int[32] = {0};
    for (size_t k = 0; k < ccnt; k++) {
        uint32_t ins = cinsts[k];
        uint32_t rd = ins & 0x1F;
        if (arm64_is_bl(ins) || arm64_is_blr(ins)) {
            this_mask &= ~0x7FFFFu;
            for (int r = 0; r <= 18; r++) c_has_int[r] = 0;
            continue;
        }
        uint32_t mrd = 0, mrm = 0;
        if (arm64_decode_mov_reg(ins, &mrd, &mrm)) {
            if (mrm == 31) {
                c_has_int[mrd] = 1; c_int[mrd] = 0;
                this_mask &= ~(1u << mrd);
            } else {
                if ((ins & 0x80000000u) && (this_mask & (1u << mrm))) this_mask |= (1u << mrd);
                else this_mask &= ~(1u << mrd);
                c_has_int[mrd] = c_has_int[mrm]; c_int[mrd] = c_int[mrm];
            }
            continue;
        }
        uint32_t ird = 0; int64_t ival = 0;
        if (arm64_decode_imm_load(ins, c_int[rd], c_has_int[rd], &ird, &ival)) {
            c_has_int[ird] = 1; c_int[ird] = ival;
            if ((ins & 0xFF800000u) != 0x72800000u && (ins & 0xFF800000u) != 0xF2800000u) {
                this_mask &= ~(1u << ird);
            }
            continue;
        }
        if ((ins & 0xFFC00000u) == 0xB9000000u || (ins & 0xFFE00C00u) == 0xB8000000u) {
            uint32_t rn = (ins >> 5) & 0x1F;
            int foff = ((ins & 0xFFC00000u) == 0xB9000000u)
                ? (int)(((ins >> 10) & 0xFFFu) << 2)
                : arm64_decode_simm9(ins);
            if (rn < 31 && (this_mask & (1u << rn)) && foff == target_off) {
                if (rd == 31 || c_has_int[rd]) {
                    int32_t v = (rd == 31) ? 0 : (int32_t)c_int[rd];
                    if (*found && v != *found_val) { *ambiguous = 1; return 1; }
                    *found_val = v; *found = 1;
                } else {
                    *ambiguous = 1; return 1;
                }
            }
            continue;
        }
        uint32_t w1 = 31, w2 = 31;
        if (instruction_writes_reg(ins, &w1, &w2)) {
            if (w1 < 31) { c_has_int[w1] = 0; this_mask &= ~(1u << w1); }
            if (w2 < 31) { c_has_int[w2] = 0; this_mask &= ~(1u << w2); }
        }
    }
    return 0;
}

static size_t elf_lower_bound_ctor_name(const ElfFuncSym *arr, size_t cnt, const char *prefix, size_t plen) {
    size_t lo = 0, hi = cnt;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (strncmp(arr[mid].name, prefix, plen) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static int resolve_ctor_field_default(ElfContext *ctx, uint64_t call_va, int target_off, int32_t *out_val) {
    if (target_off <= 0) return 0;
    elf_ensure_cxx_tables(ctx);
    if (!ctx->cxx_funcs_cnt || !ctx->cxx_ctors_cnt) return 0;
    const char *method_name = NULL;
    size_t lo = 0, hi = ctx->cxx_funcs_cnt;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (call_va < ctx->cxx_funcs[mid].start) hi = mid;
        else if (call_va >= ctx->cxx_funcs[mid].end) lo = mid + 1;
        else { method_name = ctx->cxx_funcs[mid].name; break; }
    }
    if (!method_name) return 0;
    // Parse Itanium C++ nested name _ZN<len><id><len><id>... to strip final method name
    const char *p = method_name + 3;
    if (*p == 'K') p++; // const-qualified method _ZNK...
    const char *last_comp = NULL;
    int comps = 0;
    while (*p >= '0' && *p <= '9') {
        const char *comp_start = p;
        size_t len = 0;
        while (*p >= '0' && *p <= '9') { len = len * 10 + (size_t)(*p - '0'); p++; }
        if (len == 0 || strlen(p) < len) return 0;
        last_comp = comp_start;
        p += len;
        comps++;
    }
    if (comps < 2 || !last_comp) return 0;
    size_t prefix_len = (size_t)(last_comp - (method_name + 3));
    if (method_name[3] == 'K') prefix_len--;
    if (prefix_len == 0 || prefix_len > 200) return 0;
    char ctor_c2[220], ctor_c1[220];
    const char *ns_start = (method_name[3] == 'K') ? (method_name + 4) : (method_name + 3);
    snprintf(ctor_c2, sizeof(ctor_c2), "_ZN%.*sC2E", (int)prefix_len, ns_start);
    snprintf(ctor_c1, sizeof(ctor_c1), "_ZN%.*sC1E", (int)prefix_len, ns_start);
    size_t c2_len = strlen(ctor_c2);

    int found = 0, ambiguous = 0;
    int32_t found_val = 0;
    const char *prefixes[2] = { ctor_c2, ctor_c1 };
    for (int pi = 0; pi < 2 && !ambiguous; pi++) {
        size_t idx = elf_lower_bound_ctor_name(ctx->cxx_ctors, ctx->cxx_ctors_cnt, prefixes[pi], c2_len);
        for (; idx < ctx->cxx_ctors_cnt && !ambiguous; idx++) {
            if (strncmp(ctx->cxx_ctors[idx].name, prefixes[pi], c2_len) != 0) break;
            scan_ctor_for_field_default(ctx, ctx->cxx_ctors[idx].start,
                                        ctx->cxx_ctors[idx].end - ctx->cxx_ctors[idx].start,
                                        target_off, &found, &ambiguous, &found_val);
        }
    }
    if (found && !ambiguous) {
        *out_val = found_val;
        return 1;
    }
    return 0;
}

typedef struct {
    int64_t r_int[32];
    int has_int[32], has_v[32];
    uint64_t r_page[32], r_v[32], r_v_alt[32];
    uint64_t all_page[32], r_ptr_va[32];
    int reg_stk_base[32], reg_stk_off[32];
    struct { int base; int off; uint64_t v; } slot_stk[4];
    int slot_stk_cnt;
    int had_mid_bl;
    uint8_t q_bytes[32][16];
    int q_valid[32];
    struct { int base; int off; int32_t val; int valid; } obj_f[64];
    int obj_fcnt;
    int reg_ldr_base[32], reg_ldr_off[32];
} CallSiteState;

static void callsite_clear_reg(CallSiteState *st, uint32_t r) {
    if (r >= 31) return;
    st->has_int[r] = 0; st->has_v[r] = 0; st->r_v_alt[r] = 0;
    st->r_page[r] = 0; st->all_page[r] = 0; st->r_ptr_va[r] = 0;
    st->reg_stk_base[r] = 0; st->reg_stk_off[r] = 0; st->reg_ldr_base[r] = -1;
    for (int f = 0; f < st->obj_fcnt; f++) { if (st->obj_f[f].base == (int)r) st->obj_f[f].valid = 0; }
}

static size_t find_property_call_site(ElfContext *ctx, const uint32_t *insts, size_t cnt, uint64_t seg_v,
                                      size_t add_idx, uint32_t preg, PropQuery *q,
                                      int *out_is_vcall, int *out_api_type, int *out_is_prop_get_3arg,
                                      uint32_t *out_call_key_mask, const char **out_api_sym) {
    size_t bl_idx = 0;
    int is_vcall = 0, api_type = API_TYPE_NONE, mid_call_cnt = 0, sso_copied = 0;
    int is_prop_get_3arg = 0;
    uint32_t cur_reg = preg;
    uint64_t reg_adr[32] = {0};
    uint32_t call_key_mask = 0;
    const char *api_sym = NULL;

    for (size_t k = 1; k <= 256 && (add_idx + k) < cnt; k++) {
        uint32_t cand = insts[add_idx + k];
        if (arm64_is_ret(cand) || arm64_is_eret(cand) || arm64_is_pac_epilogue(cand) || arm64_is_pac_prologue(cand)) break;

        // GOT pointer dereference for cross-SO exported const char* (LDR Xd, [cur_reg, #0])
        if (q->is_got_ptr && (cand & 0xFFC00000u) == 0xF9400000u && ((cand >> 5) & 0x1Fu) == cur_reg && ((cand >> 10) & 0xFFFu) == 0) {
            cur_reg = cand & 0x1Fu;
            continue;
        }

        // Vectorized Clang SSO std::string copy tracking
        uint32_t rn = (cand >> 5) & 0x1Fu;
        if (rn == cur_reg) {
            uint32_t opc = cand & 0xFFC00000u;
            if (opc == 0x3DC00000u || opc == 0x3CC00000u || opc == 0x3C400000u ||
                opc == 0xF9400000u || opc == 0xB9400000u || opc == 0xF8400000u || opc == 0xB8400000u ||
                opc == 0xAD400000u || opc == 0x6D400000u || opc == 0xA9400000u || opc == 0x29400000u) {
                sso_copied = 1;
            }
        }

        uint32_t ard = 0; uint64_t ava = 0;
        if (arm64_decode_adr(cand, seg_v + (add_idx + k) * 4, &ard, &ava)) {
            reg_adr[ard] = ava;
        } else if (arm64_decode_adrp(cand, seg_v + (add_idx + k) * 4, &ard, &ava)) {
            reg_adr[ard] = ava;
        } else if ((cand & 0xFF800000u) == 0x91000000u) {
            if (reg_adr[rn] != 0) reg_adr[cand & 0x1Fu] = reg_adr[rn] + ((cand >> 10) & 0xFFFu);
        }

        uint32_t opc_st = cand & 0xFFC00000u;
        if (sso_copied && !q->g_vaddr && rn != 31 && reg_adr[rn] != 0) {
            if (opc_st == 0xF9000000u || opc_st == 0xB9000000u || opc_st == 0xF8000000u ||
                opc_st == 0x3D800000u || opc_st == 0xA9000000u || opc_st == 0x29000000u) {
                q->g_vaddr = reg_adr[rn];
            }
        }

        if ((cand & 0xFFE00C00u) == 0x9A800000u || (cand & 0xFFE00C00u) == 0x1A800000u) {
            uint32_t rd = cand & 0x1Fu, xn = (cand >> 5) & 0x1Fu, xm = (cand >> 16) & 0x1Fu;
            if (cur_reg == xn || cur_reg == xm) { cur_reg = rd; continue; }
        }

        if ((cand & 0xFFE0FFE0u) == 0xAA0003E0u || (cand & 0xFFE0FFE0u) == 0x2A0003E0u) {
            uint32_t rm = (cand >> 16) & 0x1Fu, rd = cand & 0x1Fu;
            if (rm == cur_reg) { cur_reg = rd; continue; }
        }

        if (arm64_is_bl(cand) || arm64_is_b(cand)) {
            int is_uncond_b = arm64_is_b(cand);
            int32_t imm26 = arm64_branch26_offset(cand);
            uint64_t cv = arm64_branch26_target(cand, seg_v + (add_idx + k) * 4);
            call_key_mask = 0;
            if (is_call_to_property_api(ctx, cv, 0, &api_type, &call_key_mask)) {
                int k_reg = 0;
                while (k_reg < 8 && ((call_key_mask & (1u << k_reg)) == 0)) k_reg++;
                if (k_reg < 8) {
                    uint64_t key_vaddr = 0;
                    for (size_t b = 1; b <= 48 && (add_idx + k) >= b; b++) {
                        size_t b_idx = add_idx + k - b;
                        uint32_t bi = insts[b_idx];
                        uint32_t brd = 0; uint64_t bva = 0;
                        if (arm64_decode_adr(bi, seg_v + b_idx * 4, &brd, &bva) && brd == (uint32_t)k_reg) {
                            key_vaddr = bva; break;
                        }
                        if ((bi & 0xFF800000u) == 0x91000000u && (bi & 0x1Fu) == (uint32_t)k_reg) {
                            uint32_t brn = (bi >> 5) & 0x1Fu;
                            uint32_t imm12 = (bi >> 10) & 0xFFFu;
                            if (brn == 31 || brn == 29) break;
                            for (size_t bb = 1; bb <= 8 && b_idx >= bb; bb++) {
                                uint32_t pbi = insts[b_idx - bb];
                                uint32_t prd = 0; uint64_t ppage = 0;
                                if (arm64_decode_adrp(pbi, seg_v + (b_idx - bb) * 4, &prd, &ppage) && prd == brn) {
                                    key_vaddr = ppage + imm12; break;
                                }
                                uint32_t w1 = 31, w2 = 31;
                                if (instruction_writes_reg(pbi, &w1, &w2) && (w1 == brn || w2 == brn)) break;
                            }
                            break;
                        }
                        if (arm64_is_bl(bi) || arm64_is_ret(bi)) break;
                    }
                    if (key_vaddr != 0 && key_vaddr != q->vaddr &&
                        (q->g_vaddr == 0 || key_vaddr != q->g_vaddr) &&
                        (q->t_vaddr == 0 || key_vaddr != q->t_vaddr)) {
                        if (++mid_call_cnt > 6) break;
                        continue;
                    }
                }
                if (((call_key_mask & (1u << cur_reg)) != 0) || sso_copied || cur_reg >= 19) {
                    bl_idx = add_idx + k;
                    const char *sfn = get_vaddr_symbol_name(ctx, cv);
                    api_sym = sfn;
                    if (sfn && strstr(sfn, "property_get") && !strstr(sfn, "__system_property_get") &&
                        !strstr(sfn, "property_get_bool") && !strstr(sfn, "property_get_int")) {
                        is_prop_get_3arg = 1;
                    }
                    break;
                }
                if (cur_reg <= 18 && !sso_copied) break;
                if (++mid_call_cnt > 6) break;
                continue;
            }
            if (is_uncond_b) {
                if (ctx->plt_start && cv >= ctx->plt_start && cv < ctx->plt_end) break;
                if (imm26 <= 0) break;
                if (imm26 <= 256 && (add_idx + k + (size_t)imm26) < cnt) { k += (size_t)(imm26 - 1); continue; }
                break;
            }
            const char *fn = get_vaddr_symbol_name(ctx, cv);
            if (fn && is_symbol_guard_or_cache(fn)) continue;
            if (is_string_copy_or_init(ctx, cv, fn)) { sso_copied = 1; continue; }
            if (fn && (strstr(fn, "strlen") || strstr(fn, "_Zn") || strstr(fn, "_Zd") || strstr(fn, "alloc") || strstr(fn, "free"))) continue;
            if (cur_reg <= 18 && !sso_copied) break;
            if (++mid_call_cnt > 6) break;
            continue;
        } else if (arm64_is_blr(cand)) {
            if (is_virtual_property_call(ctx, insts, cnt, seg_v, add_idx, k, cur_reg, (cand >> 5) & 0x1Fu)) {
                bl_idx = add_idx + k; is_vcall = 1; break;
            }
            if (cur_reg <= 18 && !sso_copied) break;
            if (++mid_call_cnt > 6) break;
            continue;
        }

        uint32_t w1 = 31, w2 = 31;
        if (instruction_writes_reg(cand, &w1, &w2) && !sso_copied && (w1 == cur_reg || w2 == cur_reg)) break;
    }

    *out_is_vcall = is_vcall;
    *out_api_type = api_type;
    *out_is_prop_get_3arg = is_prop_get_3arg;
    *out_call_key_mask = call_key_mask;
    if (out_api_sym) *out_api_sym = api_sym;
    return bl_idx;
}

static void analyze_vcall_default(const uint32_t *insts, size_t cnt, size_t bl_idx, int api_type, PropQuery *q) {
    int slot_base = -1, slot_off = 0, found_x2 = 0;
    for (size_t s = 1; s <= 16 && bl_idx >= s; s++) {
        uint32_t m = insts[bl_idx - s];
        if ((m & 0xFF8003FFu) == 0x910003E2u || (m & 0xFF8003FFu) == 0x910003A2u) {
            slot_base = (int)((m >> 5) & 0x1Fu); slot_off = (int)((m >> 10) & 0xFFFu); found_x2 = 1; break;
        } else if ((m & 0xFF8003FFu) == 0xD10003A2u) {
            slot_base = 29; slot_off = -((int)((m >> 10) & 0xFFFu)); found_x2 = 1; break;
        } else if ((m & 0x7FE003FFu) == 0x2A0003E2u) {
            uint32_t rn = (m >> 5) & 0x1Fu;
            if (rn == 31) { slot_base = 31; slot_off = 0; found_x2 = 1; break; }
            for (size_t t = s + 1; t <= 24 && bl_idx >= t; t++) {
                uint32_t tm = insts[bl_idx - t];
                if ((tm & 0x1Fu) == rn) {
                    if ((tm & 0xFF800000u) == 0x91000000u) {
                        slot_base = (int)((tm >> 5) & 0x1Fu); slot_off = (int)((tm >> 10) & 0xFFFu); found_x2 = 1;
                    } else if ((tm & 0xFF800000u) == 0xD1000000u) {
                        slot_base = (int)((tm >> 5) & 0x1Fu); slot_off = -((int)((tm >> 10) & 0xFFFu)); found_x2 = 1;
                    }
                    break;
                }
            }
            if (found_x2) break;
        }
    }

    if (found_x2 && (slot_base == 31 || slot_base == 29)) {
        for (size_t s = 1; s <= 32 && bl_idx >= s; s++) {
            size_t st_idx = bl_idx - s;
            uint32_t m = insts[st_idx];
            int match_store = 0; uint32_t rt = 31;
            if (slot_base == 31 && (m & 0xFFC00000u) == 0xB9000000u && ((m >> 5) & 0x1Fu) == 31) {
                if ((int)(((m >> 10) & 0xFFFu) << 2) == slot_off) { match_store = 1; rt = m & 0x1Fu; }
            } else if (slot_base == 29) {
                if ((m & 0xFFC00C00u) == 0xB8000000u && ((m >> 5) & 0x1Fu) == 29) {
                    if (arm64_decode_simm9(m) == slot_off) { match_store = 1; rt = m & 0x1Fu; }
                } else if ((m & 0xFFC00000u) == 0xB9000000u && ((m >> 5) & 0x1Fu) == 29) {
                    if ((int)(((m >> 10) & 0xFFFu) << 2) == slot_off) { match_store = 1; rt = m & 0x1Fu; }
                }
            }
            if (match_store) {
                int is_bool_slot = (api_type == API_TYPE_BOOL);
                if (!is_bool_slot) {
                    for (size_t p = 1; p <= 6 && (bl_idx + p) < cnt; p++) {
                        uint32_t pi = insts[bl_idx + p];
                        if (arm64_is_ret(pi)) break;
                        if (((pi & 0xFFE00000u) == 0x71000000u && ((pi >> 10) & 0xFFFu) == 1) ||
                            ((pi & 0x7E000000u) == 0x36000000u && ((pi >> 19) & 0x1Fu) == 0)) {
                            is_bool_slot = 1; break;
                        }
                    }
                }
                if (rt == 31) { strcpy(q->res, is_bool_slot ? "DEFAULT_FALSE" : "DEFAULT_INT: 0"); return; }
                for (size_t rk = 1; rk <= 16 && st_idx >= rk; rk++) {
                    uint32_t ri = insts[st_idx - rk];
                    if ((ri & 0xFF80001Fu) == (0x52800000u | rt) || (ri & 0xFF80001Fu) == (0xD2800000u | rt)) {
                        uint64_t val = ((uint64_t)((ri >> 5) & 0xFFFFu)) << (((ri >> 21) & 0x3u) * 16);
                        if (val == 0) strcpy(q->res, is_bool_slot ? "DEFAULT_FALSE" : "DEFAULT_INT: 0");
                        else if (val == 1) strcpy(q->res, is_bool_slot ? "DEFAULT_TRUE" : "DEFAULT_INT: 1");
                        else snprintf(q->res, sizeof(q->res), "DEFAULT_INT: %llu", (unsigned long long)val);
                        return;
                    } else if (((ri & 0xFFFFFFE0u) == 0x2A1F03E0u || (ri & 0xFFFFFFE0u) == 0xAA1F03E0u) && (ri & 0x1Fu) == rt) {
                        strcpy(q->res, is_bool_slot ? "DEFAULT_FALSE" : "DEFAULT_INT: 0"); return;
                    }
                }
                break;
            }
        }
    }
    if (!q->res[0] || !strcmp(q->res, "NOT_A_PROPERTY")) strcpy(q->res, "DYNAMIC_DEFAULT");
}

static void simulate_call_window(ElfContext *ctx, const uint32_t *insts, uint64_t seg_v,
                                 size_t scan_start, size_t i, size_t add_idx, size_t bl_idx, CallSiteState *st) {
    memset(st, 0, sizeof(*st));
    for (int r = 0; r < 32; r++) st->reg_ldr_base[r] = -1;
    for (size_t k = scan_start; k < bl_idx; k++) {
        uint32_t cur = insts[k], rd = cur & 0x1Fu;
        if (arm64_is_ret(cur) || arm64_is_pac_prologue(cur)) {
            for (int r = 0; r < 32; r++) { callsite_clear_reg(st, (uint32_t)r); st->q_valid[r] = 0; }
            st->obj_fcnt = 0; st->slot_stk_cnt = 0;
            continue;
        }
        if (k > add_idx && (arm64_is_bl(cur) || arm64_is_blr(cur))) {
            if (st->reg_stk_base[0] != 0 && (st->has_v[1] || st->has_v[2])) {
                uint64_t sv = st->has_v[1] ? st->r_v[1] : st->r_v[2];
                int sb = st->reg_stk_base[0], so = st->reg_stk_off[0], sidx = -1;
                for (int si = 0; si < st->slot_stk_cnt; si++) {
                    if (st->slot_stk[si].base == sb && st->slot_stk[si].off == so) { sidx = si; break; }
                }
                if (sidx < 0 && st->slot_stk_cnt < 4) sidx = st->slot_stk_cnt++;
                if (sidx >= 0) { st->slot_stk[sidx].base = sb; st->slot_stk[sidx].off = so; st->slot_stk[sidx].v = sv; }
            }
            for (int r = 0; r <= 18; r++) callsite_clear_reg(st, (uint32_t)r);
            for (int r = 0; r < 8; r++) st->q_valid[r] = 0;
            st->had_mid_bl = 1;
            continue;
        }
        if (k < add_idx && (arm64_is_bl(cur) || arm64_is_blr(cur))) {
            int is_chained_prop = 0, saved_has_int = 0, saved_has_v = 0;
            int64_t saved_r_int = 0; uint64_t saved_r_v = 0, saved_r_page = 0;
            if (arm64_is_bl(cur)) {
                uint64_t cv = arm64_branch26_target(cur, seg_v + k * 4);
                int p_type = 0; uint32_t p_mask = 0;
                if (is_call_to_property_api(ctx, cv, 0, &p_type, &p_mask)) {
                    is_chained_prop = 1;
                    int def_r = (st->has_int[1] || st->has_v[1]) ? 1 : ((st->has_int[2] || st->has_v[2]) ? 2 : 0);
                    if (def_r) {
                        saved_has_int = st->has_int[def_r]; saved_r_int = st->r_int[def_r];
                        saved_has_v = st->has_v[def_r]; saved_r_v = st->r_v[def_r]; saved_r_page = st->r_page[def_r];
                    }
                }
            }
            for (int r = 0; r <= 18; r++) callsite_clear_reg(st, (uint32_t)r);
            for (int r = 0; r < 8; r++) st->q_valid[r] = 0;
            if (is_chained_prop) {
                st->has_int[0] = saved_has_int; st->r_int[0] = saved_r_int;
                st->has_v[0] = saved_has_v; st->r_v[0] = saved_r_v; st->r_page[0] = saved_r_page;
            }
            continue;
        }
        uint32_t mrd = 0, mrm = 0;
        if (arm64_decode_mov_reg(cur, &mrd, &mrm)) {
            if (mrm == 31) {
                st->has_int[mrd] = 1; st->r_int[mrd] = 0; st->has_v[mrd] = 0; st->r_v_alt[mrd] = 0;
                st->r_page[mrd] = 0; st->reg_stk_base[mrd] = 0; st->reg_stk_off[mrd] = 0;
            } else {
                st->has_v[mrd] = st->has_v[mrm]; st->r_v[mrd] = st->r_v[mrm]; st->r_v_alt[mrd] = st->r_v_alt[mrm];
                st->r_page[mrd] = st->r_page[mrm]; st->has_int[mrd] = st->has_int[mrm]; st->r_int[mrd] = st->r_int[mrm];
                st->reg_stk_base[mrd] = st->reg_stk_base[mrm]; st->reg_stk_off[mrd] = st->reg_stk_off[mrm];
            }
            continue;
        }
        if ((cur & 0x7FE00C00u) == 0x1A800000u) {
            uint32_t rn = (cur >> 5) & 0x1Fu, rm = (cur >> 16) & 0x1Fu;
            int rn_is_int = (rn == 31) || st->has_int[rn]; int64_t rn_val = (rn == 31) ? 0 : st->r_int[rn];
            int rm_is_int = (rm == 31) || st->has_int[rm]; int64_t rm_val = (rm == 31) ? 0 : st->r_int[rm];
            callsite_clear_reg(st, rd);
            if (st->has_v[rn] && st->has_v[rm]) {
                uint64_t v_rn = st->r_v[rn], v_rm = st->r_v[rm];
                st->has_v[rd] = 1; st->r_v[rd] = v_rn; st->r_v_alt[rd] = (v_rm != v_rn) ? v_rm : 0;
            } else if (rn_is_int && rm_is_int && rn_val == rm_val) {
                st->has_int[rd] = 1; st->r_int[rd] = rn_val;
            }
            continue;
        }
        if ((cur & 0xFF8003E0u) == 0x910003E0u || (cur & 0xFF8003E0u) == 0x910003A0u || (cur & 0xFF8003E0u) == 0xD10003A0u) {
            uint32_t shift = (cur >> 22) & 1u;
            int base = ((cur & 0xFF8003E0u) == 0x910003E0u) ? 31 : 29;
            int off = (int)(((cur >> 10) & 0xFFFu) << (shift ? 12 : 0));
            if ((cur & 0xFF8003E0u) == 0xD10003A0u) off = -off;
            callsite_clear_reg(st, rd);
            st->reg_stk_base[rd] = base; st->reg_stk_off[rd] = off;
            for (int si = 0; si < st->slot_stk_cnt; si++) {
                if (st->slot_stk[si].base == base && st->slot_stk[si].off == off) {
                    st->has_v[rd] = 1; st->r_v[rd] = st->slot_stk[si].v; break;
                }
            }
            continue;
        } else if ((cur & 0xFF800000u) == 0x91000000u) {
            uint32_t rn = (cur >> 5) & 0x1Fu;
            if (rn != 31 && rn != 29 && st->reg_stk_base[rn] != 0) {
                uint32_t shift = (cur >> 22) & 1u;
                int base = st->reg_stk_base[rn];
                int off = st->reg_stk_off[rn] + (int)(((cur >> 10) & 0xFFFu) << (shift ? 12 : 0));
                callsite_clear_reg(st, rd);
                st->reg_stk_base[rd] = base; st->reg_stk_off[rd] = off;
                for (int si = 0; si < st->slot_stk_cnt; si++) {
                    if (st->slot_stk[si].base == base && st->slot_stk[si].off == off) {
                        st->has_v[rd] = 1; st->r_v[rd] = st->slot_stk[si].v; break;
                    }
                }
                continue;
            }
        }
        if ((cur & 0xBFFFFFE0u) == 0x2F00E400u || (cur & 0xBFFFFFE0u) == 0x0F000400u || (cur & 0xBFFFFFE0u) == 0x0F00E400u) {
            memset(st->q_bytes[rd], 0, 16); st->q_valid[rd] = 1; continue;
        }
        if ((cur & 0xBFE0FC00u) == 0x2E201C00u) {
            if (((cur >> 5) & 0x1Fu) == ((cur >> 16) & 0x1Fu)) { memset(st->q_bytes[rd], 0, 16); st->q_valid[rd] = 1; }
            else st->q_valid[rd] = 0;
            continue;
        }
        if ((cur & 0xFFC00000u) == 0x3DC00000u) {
            uint32_t rn = (cur >> 5) & 0x1Fu;
            st->q_valid[rd] = 0;
            if (st->all_page[rn] != 0) {
                const uint8_t *p = (const uint8_t *)resolve_vaddr_bounded(ctx, st->all_page[rn] + (((uint64_t)((cur >> 10) & 0xFFFu)) << 4), 16);
                if (p) { memcpy(st->q_bytes[rd], p, 16); st->q_valid[rd] = 1; }
            }
            continue;
        }
        if ((cur & 0xFFC00000u) == 0x3D800000u || (cur & 0xFFE00C00u) == 0x3C800000u || (cur & 0xFFC00000u) == 0xAD000000u) {
            int is_stp = ((cur & 0xFFC00000u) == 0xAD000000u);
            uint32_t rn = (cur >> 5) & 0x1Fu;
            int base_off = ((cur & 0xFFC00000u) == 0x3D800000u) ? (int)(((cur >> 10) & 0xFFFu) << 4)
                         : ((cur & 0xFFE00C00u) == 0x3C800000u) ? arm64_decode_simm9(cur)
                         : (arm64_decode_simm7(cur) << 4);
            uint32_t qregs[2] = { rd, (cur >> 10) & 0x1Fu };
            for (int qi = 0; qi < (is_stp ? 2 : 1); qi++) {
                uint32_t qr = qregs[qi];
                for (int lane = 0; lane < 4; lane++) {
                    int foff = base_off + qi * 16 + lane * 4;
                    int32_t fval = 0;
                    if (st->q_valid[qr]) memcpy(&fval, st->q_bytes[qr] + lane * 4, 4);
                    int found = -1;
                    for (int f = 0; f < st->obj_fcnt; f++) {
                        if (st->obj_f[f].base == (int)rn && st->obj_f[f].off == foff) { found = f; break; }
                    }
                    if (found < 0 && st->obj_fcnt < 64 && st->q_valid[qr]) found = st->obj_fcnt++;
                    if (found >= 0) {
                        st->obj_f[found].base = (int)rn; st->obj_f[found].off = foff;
                        st->obj_f[found].val = fval; st->obj_f[found].valid = st->q_valid[qr] ? 1 : 0;
                    }
                }
            }
            continue;
        }
        if ((cur & 0xFFC00000u) == 0xB9000000u || (cur & 0xFFE00C00u) == 0xB8000000u) {
            uint32_t rn = (cur >> 5) & 0x1Fu;
            int foff = ((cur & 0xFFC00000u) == 0xB9000000u) ? (int)(((cur >> 10) & 0xFFFu) << 2) : arm64_decode_simm9(cur);
            int is_known = (rd == 31 || st->has_int[rd]);
            int32_t fval = (rd == 31) ? 0 : (int32_t)st->r_int[rd];
            int found = -1;
            for (int f = 0; f < st->obj_fcnt; f++) {
                if (st->obj_f[f].base == (int)rn && st->obj_f[f].off == foff) { found = f; break; }
            }
            if (found < 0 && st->obj_fcnt < 64 && is_known) found = st->obj_fcnt++;
            if (found >= 0) {
                st->obj_f[found].base = (int)rn; st->obj_f[found].off = foff;
                st->obj_f[found].val = fval; st->obj_f[found].valid = is_known ? 1 : 0;
            }
            continue;
        }
        if ((cur & 0xFFC00000u) == 0xF9400000u) {
            uint32_t rn = (cur >> 5) & 0x1Fu;
            if (st->all_page[rn] != 0) {
                uint64_t got_va = st->all_page[rn] + (((uint64_t)((cur >> 10) & 0xFFFu)) << 3);
                uint64_t tv = resolve_got_target_vaddr(ctx, got_va);
                if (rd < 31) { callsite_clear_reg(st, rd); st->r_ptr_va[rd] = tv; }
                continue;
            }
        }
        if ((cur & 0xFFC00000u) == 0x39400000u) {
            uint32_t rn = (cur >> 5) & 0x1Fu;
            uint64_t base = st->all_page[rn] ? st->all_page[rn] : st->r_ptr_va[rn];
            if (base != 0 && rd < 31) {
                uint8_t bv = 0;
                callsite_clear_reg(st, rd);
                if (read_elf_init_u8(ctx, base + (uint64_t)((cur >> 10) & 0xFFFu), &bv)) {
                    st->has_int[rd] = 1; st->r_int[rd] = (int64_t)bv;
                }
                continue;
            }
        }
        if ((cur & 0xFFC00000u) == 0xB9400000u || (cur & 0xFFE00C00u) == 0xB8400000u) {
            uint32_t rn = (cur >> 5) & 0x1Fu;
            int foff = ((cur & 0xFFC00000u) == 0xB9400000u) ? (int)(((cur >> 10) & 0xFFFu) << 2) : arm64_decode_simm9(cur);
            uint64_t gbase = st->all_page[rn] ? st->all_page[rn] : st->r_ptr_va[rn];
            callsite_clear_reg(st, rd);
            st->reg_ldr_base[rd] = (int)rn; st->reg_ldr_off[rd] = foff;
            int hit = 0;
            for (int f = 0; f < st->obj_fcnt; f++) {
                if (st->obj_f[f].valid && st->obj_f[f].base == (int)rn && st->obj_f[f].off == foff) {
                    st->has_int[rd] = 1; st->r_int[rd] = (int64_t)st->obj_f[f].val; hit = 1; break;
                }
            }
            if (!hit && gbase != 0 && foff >= 0) {
                int32_t gval = 0;
                if (read_elf_init_int32(ctx, gbase + (uint64_t)foff, &gval)) {
                    st->has_int[rd] = 1; st->r_int[rd] = (int64_t)gval;
                }
            }
            continue;
        }
        uint32_t ird = 0; int64_t ival = 0;
        if (arm64_decode_imm_load(cur, st->r_int[rd], st->has_int[rd], &ird, &ival)) {
            callsite_clear_reg(st, ird);
            st->has_int[ird] = 1; st->r_int[ird] = ival;
            continue;
        }
        uint32_t ard = 0; uint64_t ava = 0;
        if (arm64_decode_adr(cur, seg_v + k * 4, &ard, &ava)) {
            callsite_clear_reg(st, ard); st->r_v[ard] = ava; st->has_v[ard] = 1; continue;
        }
        if (arm64_decode_adrp(cur, seg_v + k * 4, &ard, &ava)) {
            callsite_clear_reg(st, ard); st->all_page[ard] = ava;
            if (k >= i || ard >= 19) st->r_page[ard] = ava;
            continue;
        }
        if ((cur & 0xFF800000u) == 0x91000000u && st->r_page[(cur >> 5) & 0x1Fu]) {
            uint64_t pg = st->r_page[(cur >> 5) & 0x1Fu];
            callsite_clear_reg(st, rd); st->r_v[rd] = pg + ((cur >> 10) & 0xFFFu); st->has_v[rd] = 1; continue;
        }
        uint32_t wr1 = 31, wr2 = 31;
        if (instruction_writes_reg(cur, &wr1, &wr2)) {
            callsite_clear_reg(st, wr1);
            callsite_clear_reg(st, wr2);
        }
    }
}

static int analyze_int_bool_args(ElfContext *ctx, const uint32_t *insts, uint64_t seg_v,
                                 size_t add_idx, size_t bl_idx, int api_type, int first_r,
                                 const CallSiteState *st, PropQuery *q) {
    int r = first_r;
    if (st->has_int[r]) {
        if (st->r_int[r] != -2147483648LL && st->r_int[r] != 2147483648LL &&
            st->r_int[r] != 2147483647LL  && st->r_int[r] != 9223372036854775807LL &&
            st->r_int[r] != (-9223372036854775807LL - 1LL)) {
            if (api_type != API_TYPE_INT && st->r_int[r] == 0) strcpy(q->res, "DEFAULT_FALSE");
            else if (api_type != API_TYPE_INT && st->r_int[r] == 1) strcpy(q->res, "DEFAULT_TRUE");
            else snprintf(q->res, sizeof(q->res), "DEFAULT_INT: %lld", (long long)st->r_int[r]);
            return 1;
        }
    }
    int def_r = first_r, cset_cond = -1; size_t cset_idx = 0;
    for (size_t b = 1; b <= 6 && bl_idx >= b; b++) {
        uint32_t bi = insts[bl_idx - b];
        if ((bi & 0x7FE00C00u) == 0x1A800400u && (bi & 0x1Fu) == (uint32_t)def_r &&
            ((bi >> 5) & 0x1Fu) == 31 && ((bi >> 16) & 0x1Fu) == 31) {
            cset_cond = (int)(((bi >> 12) & 0xFu) ^ 1u); cset_idx = bl_idx - b; break;
        }
        uint32_t w1 = 31, w2 = 31;
        if (instruction_writes_reg(bi, &w1, &w2) && (w1 == (uint32_t)def_r || w2 == (uint32_t)def_r)) break;
    }
    if (cset_cond >= 0 && cset_idx > 0) {
        int cmp_reg = -1; int64_t cmp_imm = 0;
        for (size_t b = 1; b <= 6 && cset_idx >= b; b++) {
            uint32_t bi = insts[cset_idx - b];
            if ((bi & 0x7F80001Fu) == 0x7100001Fu) {
                cmp_reg = (int)((bi >> 5) & 0x1Fu);
                cmp_imm = (int64_t)(((bi >> 10) & 0xFFFu) << (((bi >> 22) & 1u) ? 12 : 0));
                break;
            }
            if (arm64_is_flag_setter(bi)) break;
        }
        if (cmp_reg >= 0 && cmp_reg < 31) {
            int has_disc = 0; int64_t disc_val = 0;
            size_t lb = (add_idx > 64) ? (add_idx - 64) : 0;
            for (size_t p = add_idx; p > lb; p--) {
                size_t bi_idx = p - 1; uint32_t bi = insts[bi_idx];
                if (arm64_is_ret(bi) || arm64_is_pac_prologue(bi)) break;
                if ((bi & 0xFF000010u) == 0x54000000u) {
                    uint32_t bcond = bi & 0xFu;
                    int64_t tgt = (int64_t)bi_idx + arm64_branch19_offset(bi);
                    int matched_branch = ((bcond == 0x1u && tgt > (int64_t)add_idx && (add_idx - bi_idx) <= 12) ||
                                          (bcond == 0x0u && tgt <= (int64_t)add_idx && ((int64_t)add_idx - tgt) <= 12));
                    if (matched_branch) {
                        size_t c_lb = (bi_idx > 32) ? (bi_idx - 32) : 0;
                        for (size_t cp = bi_idx; cp > c_lb; cp--) {
                            uint32_t ci = insts[cp - 1];
                            if (arm64_is_ret(ci) || arm64_is_pac_prologue(ci)) break;
                            if ((ci & 0x7F80001Fu) == 0x7100001Fu) {
                                if ((int)((ci >> 5) & 0x1Fu) == cmp_reg) {
                                    disc_val = (int64_t)(((ci >> 10) & 0xFFFu) << (((ci >> 22) & 1u) ? 12 : 0));
                                    has_disc = 1;
                                }
                                break;
                            }
                            if (arm64_is_flag_setter(ci)) break;
                        }
                        if (has_disc) break;
                    }
                }
            }
            if (has_disc) {
                int eval = -1;
                if (cset_cond == 0x0) eval = (disc_val == cmp_imm);
                else if (cset_cond == 0x1) eval = (disc_val != cmp_imm);
                else if (cset_cond == 0xB || cset_cond == 0x3) eval = (disc_val < cmp_imm);
                else if (cset_cond == 0xD || cset_cond == 0x9) eval = (disc_val <= cmp_imm);
                else if (cset_cond == 0xC || cset_cond == 0x8) eval = (disc_val > cmp_imm);
                else if (cset_cond == 0xA || cset_cond == 0x2) eval = (disc_val >= cmp_imm);
                if (eval >= 0) {
                    if (api_type == API_TYPE_BOOL) strcpy(q->res, eval ? "DEFAULT_TRUE" : "DEFAULT_FALSE");
                    else snprintf(q->res, sizeof(q->res), "DEFAULT_INT: %d", eval);
                    return 1;
                }
            }
        }
    }
    if (st->reg_ldr_base[def_r] >= 19 && st->reg_ldr_base[def_r] <= 28 && st->reg_ldr_off[def_r] > 0) {
        int32_t ctor_val = 0;
        if (resolve_ctor_field_default(ctx, seg_v + bl_idx * 4, st->reg_ldr_off[def_r], &ctor_val)) {
            if (api_type == API_TYPE_BOOL) strcpy(q->res, ctor_val ? "DEFAULT_TRUE" : "DEFAULT_FALSE");
            else snprintf(q->res, sizeof(q->res), "DEFAULT_INT: %d", ctor_val);
            return 1;
        }
    }
    return 0;
}

static int analyze_str_and_sso_args(ElfContext *ctx, const uint32_t *insts, size_t cnt, uint64_t seg_v,
                                    size_t scan_start, size_t i, size_t bl_idx, int api_type, int key_r, int first_r,
                                    int is_prop_get_3arg, uint32_t call_key_mask, const CallSiteState *st, PropQuery *q) {
    int regs[2] = { first_r, (first_r == 1) ? 2 : 1 };
    int str_n = is_prop_get_3arg ? 1 : 2;
    int str_regs[2] = { is_prop_get_3arg ? 2 : regs[0], regs[1] };
    if (key_r == 1 && !is_prop_get_3arg && api_type == API_TYPE_STR) {
        if (st->reg_stk_base[2] != 0) { str_regs[0] = 3; str_regs[1] = 2; str_n = 2; }
        else if (!st->has_v[2] && st->has_v[3]) { str_regs[0] = 3; str_n = 1; }
    }
    for (int idx = 0; idx < str_n && api_type != API_TYPE_GENERIC; idx++) {
        int r = str_regs[idx];
        if (call_key_mask & (1u << r)) continue;
        if (st->has_v[r] && st->r_v[r] != q->vaddr) {
            const char *s = (const char *)resolve_vaddr_bounded(ctx, st->r_v[r], 1);
            const char *salt = (st->r_v_alt[r] && st->r_v_alt[r] != q->vaddr) ? (const char *)resolve_vaddr_bounded(ctx, st->r_v_alt[r], 1) : NULL;
            if (is_valid_prop_str(ctx, s, 64)) {
                if (api_type == API_TYPE_STR && salt && is_valid_prop_str(ctx, salt, 64) && strcmp(s, salt) != 0) {
                    snprintf(q->res, sizeof(q->res), "DEFAULT_STR: \"%s|%s\"", s, salt); return 1;
                }
                if (api_type == API_TYPE_STR) {
                    const char *qdot = strchr(q->name, '.');
                    size_t slen = strlen(s);
                    if (qdot && (size_t)(qdot - q->name) >= 2 && slen > (size_t)(qdot - q->name) + 2 &&
                        strncmp(s, q->name, (size_t)(qdot - q->name) + 1) == 0 &&
                        is_candidate_prop_syntax(s, slen)) continue;
                    snprintf(q->res, sizeof(q->res), "DEFAULT_STR: \"%s\"", s); return 1;
                } else if (api_type == API_TYPE_BOOL) {
                    if (!strcmp(s, "1") || !strcasecmp(s, "true")) { strcpy(q->res, "DEFAULT_TRUE"); return 1; }
                    if (!strcmp(s, "0") || !strcasecmp(s, "false")) { strcpy(q->res, "DEFAULT_FALSE"); return 1; }
                    snprintf(q->res, sizeof(q->res), "DEFAULT_STR: \"%s\"", s); return 1;
                } else if (api_type == API_TYPE_INT) {
                    char *endp = NULL;
                    long long iv = strtoll(s, &endp, 0);
                    if (endp && *endp == '\0') { snprintf(q->res, sizeof(q->res), "DEFAULT_INT: %lld", iv); return 1; }
                    snprintf(q->res, sizeof(q->res), "DEFAULT_STR: \"%s\"", s); return 1;
                }
            }
        }
    }

    // Stack-allocated SSO std::string
    if ((!q->res[0] || !strcmp(q->res, "NOT_A_PROPERTY") || !strcmp(q->res, "DYNAMIC_SETTER")) &&
        (api_type == API_TYPE_STR || api_type == API_TYPE_GENERIC) && st->reg_stk_base[first_r] != 0) {
        int tb = st->reg_stk_base[first_r], to = st->reg_stk_off[first_r];
        int last_store_type = 0; char last_store_char = '\0';
        for (size_t s = scan_start; s < bl_idx; s++) {
            uint32_t m = insts[s];
            if ((tb == 31 && (m & 0xFFC003FFu) == 0x790003FFu && (int)(((m >> 10) & 0xFFFu) << 1) == to) ||
                (tb == 29 && (m & 0xFFE003FFu) == 0x780003BFu && arm64_decode_simm9(m) == to) ||
                (tb == 31 && (m & 0xFFC003FFu) == 0xB90003FFu && (int)(((m >> 10) & 0xFFFu) << 2) == to) ||
                (tb == 29 && (m & 0xFFE003FFu) == 0xB80003BFu && arm64_decode_simm9(m) == to) ||
                (tb == 31 && (m & 0xFFC003FFu) == 0xF90003FFu && (int)(((m >> 10) & 0xFFFu) << 3) == to) ||
                (tb == 29 && (m & 0xFFE003FFu) == 0xF80003BFu && arm64_decode_simm9(m) == to)) {
                last_store_type = 1;
            } else if ((tb == 31 && (m & 0xFFC003FFu) == 0xA90003FFu) || (tb == 29 && (m & 0xFFC003FFu) == 0xA90003BFu)) {
                int off = arm64_decode_simm7(m) << 3;
                if (to >= off && to < off + 16) last_store_type = 1;
            } else if ((m & 0xFFC003FFu) == (0x7900003Fu | ((uint32_t)first_r << 5)) ||
                       (m & 0xFFC003FFu) == (0xB900003Fu | ((uint32_t)first_r << 5)) ||
                       (m & 0xFFC003FFu) == (0xF900003Fu | ((uint32_t)first_r << 5))) {
                last_store_type = 1;
            } else if ((tb == 31 && (m & 0xFFC00000u) == 0x79000000u && ((m >> 5) & 0x1Fu) == 31) ||
                       (tb == 29 && (m & 0xFFE00000u) == 0x78000000u && ((m >> 5) & 0x1Fu) == 29)) {
                int off = (tb == 31) ? (int)(((m >> 10) & 0xFFFu) << 1) : arm64_decode_simm9(m);
                if (off == to) {
                    uint32_t rt = m & 0x1Fu; uint64_t v = 0; int got_v = 0;
                    if (st->has_int[rt]) { v = (uint64_t)st->r_int[rt]; got_v = 1; }
                    else {
                        for (size_t b = 1; b <= 6 && s >= b; b++) {
                            uint32_t prev = insts[s - b];
                            if ((prev & 0xFF80001Fu) == (0x52800000u | rt) || (prev & 0xFF80001Fu) == (0xD2800000u | rt)) {
                                v = ((uint64_t)((prev >> 5) & 0xFFFFu)) << (((prev >> 21) & 0x3u) * 16); got_v = 1; break;
                            }
                        }
                    }
                    if (got_v) {
                        uint8_t b0 = v & 0xFFu, b1 = (v >> 8) & 0xFFu;
                        if ((b0 & 1u) == 0) {
                            if ((b0 >> 1) == 1 && isprint(b1)) { last_store_type = 2; last_store_char = (char)b1; }
                            else if ((b0 >> 1) == 0) last_store_type = 1;
                        }
                    }
                }
            } else if ((tb == 31 && (m & 0xFFC00000u) == 0x39000000u && ((m >> 5) & 0x1Fu) == 31) ||
                       (tb == 29 && (m & 0xFFE00000u) == 0x38000000u && ((m >> 5) & 0x1Fu) == 29)) {
                int off = (tb == 31) ? (int)((m >> 10) & 0xFFFu) : arm64_decode_simm9(m);
                if (off == to) {
                    uint32_t rt = m & 0x1Fu;
                    if (rt == 31) last_store_type = 1;
                    else {
                        uint64_t v = 0; int got_v = 0;
                        if (st->has_int[rt]) { v = (uint64_t)st->r_int[rt]; got_v = 1; }
                        else {
                            for (size_t b = 1; b <= 6 && s >= b; b++) {
                                uint32_t prev = insts[s - b];
                                if ((prev & 0xFF80001Fu) == (0x52800000u | rt) || (prev & 0xFF80001Fu) == (0xD2800000u | rt)) {
                                    v = ((uint64_t)((prev >> 5) & 0xFFFFu)) << (((prev >> 21) & 0x3u) * 16); got_v = 1; break;
                                }
                            }
                        }
                        if (got_v) {
                            if (v == 0) last_store_type = 1;
                            else if (v == '0' || v == '1') { last_store_type = 2; last_store_char = (char)v; }
                        }
                    }
                }
            }
        }
        int has_post_int = (api_type == API_TYPE_INT || api_type == API_TYPE_BOOL);
        int atoi_is_bool = (api_type == API_TYPE_BOOL);
        if (!has_post_int) {
            for (size_t f = 1; f <= 4 && (bl_idx + f) < cnt; f++) {
                uint32_t post = insts[bl_idx + f];
                if (arm64_is_bl(post)) {
                    const char *cfn = get_vaddr_symbol_name(ctx, arm64_branch26_target(post, seg_v + (bl_idx + f) * 4));
                    if (cfn && (strstr(cfn, "atoi") || strstr(cfn, "strtol") || strstr(cfn, "strtoll"))) {
                        has_post_int = 1;
                        for (size_t b = 1; b <= 4 && (bl_idx + f + b) < cnt; b++) {
                            uint32_t bi = insts[bl_idx + f + b];
                            if (arm64_is_ret(bi) || arm64_is_bl(bi)) break;
                            if ((bi & 0xFFFFFC1Fu) == 0x7100001Fu || (bi & 0xFFFFFC1Fu) == 0x7100041Fu ||
                                ((bi & 0x7E000000u) == 0x36000000u && (bi & 0x1Fu) == 0 && ((bi >> 19) & 0x1Fu) == 0)) {
                                atoi_is_bool = 1; break;
                            }
                        }
                        break;
                    }
                }
            }
        }
        if (last_store_type == 1) {
            strcpy(q->res, has_post_int ? (atoi_is_bool ? "DEFAULT_FALSE" : "DEFAULT_INT: 0") : "DEFAULT_STR: \"\"");
            return 1;
        } else if (last_store_type == 2) {
            if (has_post_int) {
                if (last_store_char == '0') strcpy(q->res, atoi_is_bool ? "DEFAULT_FALSE" : "DEFAULT_INT: 0");
                else if (last_store_char == '1') strcpy(q->res, atoi_is_bool ? "DEFAULT_TRUE" : "DEFAULT_INT: 1");
                else if (isdigit((unsigned char)last_store_char)) snprintf(q->res, sizeof(q->res), "DEFAULT_INT: %d", last_store_char - '0');
                else snprintf(q->res, sizeof(q->res), "DEFAULT_STR: \"%c\"", last_store_char);
            } else {
                snprintf(q->res, sizeof(q->res), "DEFAULT_STR: \"%c\"", last_store_char);
            }
            return 1;
        }
    }

    // Frontier 3: 3-arg property_get(X0, X1, X2) callee-saved default tracking
    if ((!q->res[0] || !strcmp(q->res, "NOT_A_PROPERTY") || !strcmp(q->res, "DYNAMIC_DEFAULT") || !strcmp(q->res, "DYNAMIC_SETTER")) && is_prop_get_3arg) {
        int x2_src_reg = -1;
        for (size_t b = 1; b <= 16 && bl_idx >= b; b++) {
            uint32_t bi = insts[bl_idx - b];
            if ((bi & 0x7FE003FFu) == 0x2A0003E2u) {
                uint32_t rn = (bi >> 16) & 0x1Fu;
                if (rn >= 19 && rn <= 28) { x2_src_reg = (int)rn; break; }
            }
        }
        if (x2_src_reg >= 19 && x2_src_reg <= 28) {
            uint64_t xn_vaddr = 0; size_t max_b = (i > 4096) ? 4096 : i;
            for (size_t b = 1; b <= max_b; b++) {
                uint32_t bi = insts[i - b];
                if (arm64_is_ret(bi) || arm64_is_eret(bi) || arm64_is_pac_epilogue(bi)) break;
                uint32_t brd = 0; uint64_t bva = 0;
                if (arm64_decode_adrp(bi, seg_v + (i - b) * 4, &brd, &bva) && brd == (uint32_t)x2_src_reg) {
                    for (size_t fwd = 1; fwd <= 8 && (i - b + fwd) < cnt; fwd++) {
                        uint32_t fi = insts[i - b + fwd];
                        if ((fi & 0xFF800000u) == 0x91000000u && (fi & 0x1Fu) == (uint32_t)x2_src_reg && ((fi >> 5) & 0x1Fu) == (uint32_t)x2_src_reg) {
                            xn_vaddr = bva + ((fi >> 10) & 0xFFFu); break;
                        }
                        uint32_t w1 = 31, w2 = 31;
                        if (instruction_writes_reg(fi, &w1, &w2) && (w1 == (uint32_t)x2_src_reg || w2 == (uint32_t)x2_src_reg)) break;
                    }
                    if (xn_vaddr) break;
                } else if (arm64_decode_adr(bi, seg_v + (i - b) * 4, &brd, &bva) && brd == (uint32_t)x2_src_reg) {
                    xn_vaddr = bva; break;
                }
            }
            if (xn_vaddr && xn_vaddr != q->vaddr) {
                const char *s = (const char *)resolve_vaddr_bounded(ctx, xn_vaddr, 1);
                if (is_valid_prop_str(ctx, s, 64)) {
                    snprintf(q->res, sizeof(q->res), "DEFAULT_STR: \"%s\"", s); q->status = 2; return 1;
                }
            }
        }
    }

    // Pattern D: property_get(key, zeroed_buf, NULL) where w0 is discarded
    if ((!q->res[0] || !strcmp(q->res, "NOT_A_PROPERTY") || !strcmp(q->res, "DYNAMIC_DEFAULT") || !strcmp(q->res, "DYNAMIC_SETTER")) &&
        is_prop_get_3arg && st->has_int[2] && st->r_int[2] == 0 && (st->reg_stk_base[1] == 31 || st->reg_stk_base[1] == 29)) {
        int buf_base = st->reg_stk_base[1], buf_off = st->reg_stk_off[1], buf_zeroed = 0;
        int v_zero[32] = {0};
        for (size_t s = scan_start; s < bl_idx; s++) {
            uint32_t m = insts[s];
            if ((m & 0xBFFFFFE0u) == 0x2F00E400u || (m & 0xBFFFFFE0u) == 0x0F000400u || (m & 0xBFFFFFE0u) == 0x0F00E400u) v_zero[m & 0x1Fu] = 1;
            else if ((m & 0xBFE0FC00u) == 0x2E201C00u) v_zero[m & 0x1Fu] = (((m >> 5) & 0x1Fu) == ((m >> 16) & 0x1Fu));
            else if ((m & 0xFFC00000u) == 0x3D800000u) {
                int off = (int)(((m >> 10) & 0xFFFu) << 4);
                if ((int)((m >> 5) & 0x1Fu) == buf_base && v_zero[m & 0x1Fu] && buf_off >= off && buf_off < off + 16) buf_zeroed = 1;
            } else if ((m & 0xFFE00C00u) == 0x3C800000u) {
                int off = arm64_decode_simm9(m);
                if ((int)((m >> 5) & 0x1Fu) == buf_base && v_zero[m & 0x1Fu] && buf_off >= off && buf_off < off + 16) buf_zeroed = 1;
            } else if ((m & 0xFFC00000u) == 0xAD000000u) {
                int off = arm64_decode_simm7(m) << 4;
                if ((int)((m >> 5) & 0x1Fu) == buf_base && ((v_zero[m & 0x1Fu] && buf_off >= off && buf_off < off + 16) ||
                    (v_zero[(m >> 10) & 0x1Fu] && buf_off >= off + 16 && buf_off < off + 32))) buf_zeroed = 1;
            } else if ((m & 0xFFC003FFu) == 0x390003FFu || (m & 0xFFC003FFu) == 0xB90003FFu || (m & 0xFFC003FFu) == 0xF90003FFu) {
                if ((int)((m >> 5) & 0x1Fu) == buf_base && (int)(((m >> 10) & 0xFFFu) << ((m >> 30) & 3u)) == buf_off) buf_zeroed = 1;
            } else if ((m & 0xFFE00C1Fu) == 0x3800001Fu || (m & 0xFFE00C1Fu) == 0xB800001Fu || (m & 0xFFE00C1Fu) == 0xF800001Fu) {
                if ((int)((m >> 5) & 0x1Fu) == buf_base && arm64_decode_simm9(m) == buf_off) buf_zeroed = 1;
            }
        }
        if (buf_zeroed) {
            int w0_discarded = 0;
            for (size_t f = 1; f <= 8 && (bl_idx + f) < cnt; f++) {
                uint32_t post = insts[bl_idx + f];
                if (arm64_is_ret(post) || arm64_is_bl(post) || arm64_is_b(post) || arm64_is_blr(post)) break;
                if ((post & 0x7E00001Fu) == 0x34000000u || (post & 0x7E00001Fu) == 0x36000000u) break;
                if ((post & 0x9F00001Fu) == 0x90000000u || (post & 0x9F00001Fu) == 0x10000000u ||
                    (post & 0x7F80001Fu) == 0x52800000u || (post & 0x7F80001Fu) == 0x12800000u ||
                    ((post & 0x7FE003FFu) == 0x2A0003E0u && ((post >> 16) & 0x1Fu) != 0) ||
                    (((post & 0x7F80001Fu) == 0x11000000u || (post & 0x7F80001Fu) == 0x51000000u) && ((post >> 5) & 0x1Fu) != 0) ||
                    ((post & 0xBFC0001Fu) == 0xB9400000u && ((post >> 5) & 0x1Fu) != 0)) {
                    w0_discarded = 1; break;
                }
                uint32_t rn = (post >> 5) & 0x1Fu, rm = (post >> 16) & 0x1Fu, rt = post & 0x1Fu;
                if (rn == 0 || ((post & 0x0A000000u) == 0x0A000000u && rm == 0) ||
                    (((post & 0x3B000000u) == 0x39000000u || (post & 0x3B200C00u) == 0x38000000u) && !(post & 0x00400000u) && rt == 0)) break;
            }
            if (w0_discarded) { strcpy(q->res, "DEFAULT_STR: \"\""); return 1; }
        }
    }
    return 0;
}

static void analyze_post_call_fallback(ElfContext *ctx, const uint32_t *insts, size_t cnt, uint64_t seg_v,
                                       size_t bl_idx, int api_type, int is_prop_get_3arg, const CallSiteState *st, PropQuery *q) {
    // 1. Branchless CSEL fallback check
    int post_has_v[32] = {0}, post_has_page[32] = {0};
    uint64_t post_r_page[32] = {0}, post_r_v[32] = {0}, post_r_v_alt[32] = {0};
    for (size_t f = 1; f <= 16 && (bl_idx + f) < cnt; f++) {
        uint32_t post = insts[bl_idx + f], prd = post & 0x1Fu;
        if (arm64_is_ret(post)) break;
        uint32_t ard = 0; uint64_t ava = 0;
        if (arm64_decode_adr(post, seg_v + (bl_idx + f) * 4, &ard, &ava)) {
            post_r_v[ard] = ava; post_has_v[ard] = 1; post_r_v_alt[ard] = 0; post_has_page[ard] = 0;
        } else if (arm64_decode_adrp(post, seg_v + (bl_idx + f) * 4, &ard, &ava)) {
            post_r_page[ard] = ava; post_has_page[ard] = 1; post_has_v[ard] = 0;
        } else if ((post & 0xFF800000u) == 0x91000000u && post_has_page[(post >> 5) & 0x1Fu]) {
            post_r_v[prd] = post_r_page[(post >> 5) & 0x1Fu] + ((post >> 10) & 0xFFFu);
            post_has_v[prd] = 1; post_r_v_alt[prd] = 0; post_has_page[prd] = 0;
        } else if ((post & 0x7FE003E0u) == 0x2A0003E0u) {
            uint32_t prm = (post >> 16) & 0x1Fu;
            if (prm == 31) { post_has_v[prd] = 0; post_has_page[prd] = 0; }
            else {
                post_has_v[prd] = post_has_v[prm]; post_r_v[prd] = post_r_v[prm];
                post_r_v_alt[prd] = post_r_v_alt[prm]; post_r_page[prd] = post_r_page[prm];
                post_has_page[prd] = post_has_page[prm];
            }
        } else if ((post & 0x7FE00C00u) == 0x1A800000u) {
            uint32_t prn = (post >> 5) & 0x1Fu, prm = (post >> 16) & 0x1Fu, pcond = (post >> 12) & 0xFu;
            if (post_has_v[prn] && post_has_v[prm]) {
                post_has_v[prd] = 1; post_r_v[prd] = post_r_v[prn]; post_r_v_alt[prd] = post_r_v[prm];
                continue;
            }
            if (api_type == API_TYPE_STR && (pcond == 0xC || pcond == 0xD || pcond == 0x1 || pcond == 0x0)) {
                uint32_t f_reg = (pcond == 0xC || pcond == 0x1) ? prm : prn;
                if (post_has_v[f_reg] && post_r_v[f_reg] != q->vaddr) {
                    const char *s = (const char *)resolve_vaddr_bounded(ctx, post_r_v[f_reg], 1);
                    const char *salt = (post_r_v_alt[f_reg] && post_r_v_alt[f_reg] != q->vaddr) ?
                                       (const char *)resolve_vaddr_bounded(ctx, post_r_v_alt[f_reg], 1) : NULL;
                    if (is_valid_prop_str(ctx, s, 64)) {
                        if (salt && is_valid_prop_str(ctx, salt, 64) && strcmp(s, salt) != 0) {
                            snprintf(q->res, sizeof(q->res), "DEFAULT_STR: \"%s|%s\"", s, salt); return;
                        }
                        snprintf(q->res, sizeof(q->res), "DEFAULT_STR: \"%s\"", s); return;
                    }
                }
            }
            if (post_has_v[prn]) { post_has_v[prd] = 1; post_r_v[prd] = post_r_v[prn]; post_r_v_alt[prd] = 0; }
            else if (post_has_v[prm]) { post_has_v[prd] = 1; post_r_v[prd] = post_r_v[prm]; post_r_v_alt[prd] = 0; }
        }
    }

    // Pattern B: static .data/.bss global initialized before conditional property_get(..., NULL) -> strtoul/atoi -> STR to global
    if (api_type == API_TYPE_STR && (!is_prop_get_3arg || (st->has_int[2] && st->r_int[2] == 0))) {
        for (size_t f = 1; f <= 4 && (bl_idx + f) < cnt; f++) {
            uint32_t post = insts[bl_idx + f];
            if (arm64_is_ret(post)) break;
            int is_skip = 0;
            if ((post & 0xFF00001Fu) == 0x34000000u) is_skip = 1;
            else if ((post & 0xFF000000u) == 0x54000000u) {
                uint32_t cond = post & 0x0Fu;
                if (cond == 0xB || cond == 0xD || cond == 0x3 || cond == 0x9 || cond == 0x0) is_skip = 1;
            }
            if (!is_skip) continue;
            int32_t simm19 = arm64_branch19_offset(post);
            size_t tgt_idx = bl_idx + f + (size_t)simm19;
            if (simm19 <= 0 || simm19 > 48 || tgt_idx >= cnt) break;
            size_t conv_idx = 0;
            for (size_t c = bl_idx + f + 1; c < tgt_idx; c++) {
                if (arm64_is_bl(insts[c])) {
                    const char *cfn = get_vaddr_symbol_name(ctx, arm64_branch26_target(insts[c], seg_v + c * 4));
                    if (cfn && (strstr(cfn, "strtoul") || strstr(cfn, "strtol") || strstr(cfn, "strtoll") ||
                                strstr(cfn, "strtoull") || strstr(cfn, "atoi") || strstr(cfn, "atol"))) {
                        conv_idx = c; break;
                    }
                }
            }
            if (conv_idx) {
                uint32_t val_mask = (1u << 0); uint64_t g_page[32] = {0};
                for (size_t c = conv_idx + 1; c < tgt_idx; c++) {
                    uint32_t ci = insts[c]; uint32_t crd = 0; uint64_t cpg = 0;
                    if (arm64_decode_adrp(ci, seg_v + c * 4, &crd, &cpg)) { g_page[crd] = cpg; val_mask &= ~(1u << crd); continue; }
                    uint32_t crm = 0;
                    if (arm64_decode_mov_reg(ci, &crd, &crm)) {
                        if (crm != 31 && (val_mask & (1u << crm))) val_mask |= (1u << crd);
                        else val_mask &= ~(1u << crd);
                        g_page[crd] = (crm != 31) ? g_page[crm] : 0; continue;
                    }
                    if ((ci & 0xFFC00000u) == 0xB9000000u || (ci & 0xFFC00000u) == 0xF9000000u) {
                        uint32_t rt = ci & 0x1Fu, rn = (ci >> 5) & 0x1Fu;
                        uint32_t scale = ((ci & 0xFFC00000u) == 0xF9000000u) ? 3u : 2u;
                        if ((val_mask & (1u << rt)) && g_page[rn] != 0) {
                            int32_t init_val = 0;
                            if (read_elf_static_int32(ctx, g_page[rn] + (((uint64_t)((ci >> 10) & 0xFFFu)) << scale), &init_val)) {
                                snprintf(q->res, sizeof(q->res), "DEFAULT_INT: %d", init_val); return;
                            }
                        }
                        continue;
                    }
                    uint32_t w1 = 31, w2 = 31;
                    if (instruction_writes_reg(ci, &w1, &w2)) {
                        if (w1 < 31) { val_mask &= ~(1u << w1); g_page[w1] = 0; }
                        if (w2 < 31) { val_mask &= ~(1u << w2); g_page[w2] = 0; }
                    }
                }
            }
            break;
        }
    }

    // 2. Def-use branch target fallback + prologue tracking
    for (size_t f = 1; f <= 8 && (bl_idx + f) < cnt; f++) {
        uint32_t post = insts[bl_idx + f];
        if (arm64_is_ret(post)) break;
        int is_fallback_branch = 0;
        if ((post & 0xFF00001Fu) == 0x34000000u) is_fallback_branch = 1;
        else if ((post & 0xFF00001Fu) == 0x35000000u) is_fallback_branch = 2;
        else if ((post & 0xFF000000u) == 0x54000000u) {
            uint32_t cond = post & 0x0Fu;
            if (cond == 0xB || cond == 0xD || cond == 0x3 || cond == 0x9 || cond == 0x0) is_fallback_branch = 1;
        }
        if (!is_fallback_branch) continue;
        int32_t simm19 = arm64_branch19_offset(post);
        if (simm19 <= 0 || simm19 > 80 || bl_idx + f + (size_t)simm19 >= cnt) break;
        size_t tgt_idx = bl_idx + f + (size_t)simm19;
        size_t pos_start = bl_idx + f + 1, pos_end = tgt_idx, fb_start = tgt_idx, fb_end = tgt_idx;

        if (is_fallback_branch == 2) {
            if (simm19 < 2 || simm19 > 24) break;
            uint32_t end_fb = insts[tgt_idx - 1]; int valid_cbnz = 0;
            if (arm64_is_b(end_fb)) {
                int64_t merge_idx = (int64_t)(tgt_idx - 1) + arm64_branch26_offset(end_fb);
                if (merge_idx > (int64_t)tgt_idx && merge_idx <= (int64_t)(tgt_idx + 80)) {
                    pos_start = tgt_idx; pos_end = (size_t)merge_idx; if (pos_end > cnt) pos_end = cnt;
                    fb_start = bl_idx + f + 1; fb_end = tgt_idx - 1; valid_cbnz = 1;
                }
            } else if (arm64_is_ret(end_fb)) {
                pos_start = tgt_idx; pos_end = tgt_idx + 40; if (pos_end > cnt) pos_end = cnt;
                fb_start = bl_idx + f + 1; fb_end = tgt_idx - 1; valid_cbnz = 1;
            }
            if (!valid_cbnz) break;
        } else if (tgt_idx > bl_idx + f + 1) {
            uint32_t end_pos = insts[tgt_idx - 1];
            if (arm64_is_b(end_pos)) {
                int64_t merge_idx = (int64_t)(tgt_idx - 1) + arm64_branch26_offset(end_pos);
                if (merge_idx > (int64_t)tgt_idx) {
                    fb_end = tgt_idx + 6;
                    if ((size_t)merge_idx < fb_end) fb_end = (size_t)merge_idx;
                    if (fb_end > cnt) fb_end = cnt;
                }
            } else if (arm64_is_ret(end_pos)) {
                fb_end = tgt_idx + 6; if (fb_end > cnt) fb_end = cnt;
            }
        }

        // 2a. Positive branch analysis
        int pos_kind = (api_type == API_TYPE_BOOL) ? 1 : ((api_type == API_TYPE_INT) ? 2 : 0);
        uint32_t dest_reg_mask = 0, dest_mem_base = 31;
        int has_mem_store = 0, dest_mem_off = 0, dest_mem_is_stur = 0, last_cmp_imm = -1;
        for (size_t c = pos_start; c < pos_end; c++) {
            uint32_t ci = insts[c];
            if (is_fallback_branch == 2 && (arm64_is_ret(ci) || arm64_is_b(ci))) break;
            if (arm64_is_bl(ci)) {
                last_cmp_imm = -1;
                uint64_t ctarget = arm64_branch26_target(ci, seg_v + c * 4);
                if (is_call_to_property_api(ctx, ctarget, 0, NULL, NULL)) break;
                const char *cfn = get_vaddr_symbol_name(ctx, ctarget);
                if (cfn && (strstr(cfn, "atoi") || strstr(cfn, "atol") || strstr(cfn, "strtol") ||
                            strstr(cfn, "strtoul") || strstr(cfn, "strtoll") || strstr(cfn, "strtoull"))) {
                    if (pos_kind == 0) pos_kind = 2;
                    dest_reg_mask = (1u << 0);
                } else if (cfn && (strstr(cfn, "strcmp") || strstr(cfn, "strncmp") || strstr(cfn, "strcasecmp"))) {
                    int is_bool_cmp = 0;
                    uint64_t pg_cmp[32] = {0}, va_cmp[32] = {0};
                    size_t sb = (c >= 6) ? c - 6 : 0;
                    for (size_t s = sb; s < c; s++) {
                        uint32_t si = insts[s]; uint32_t srd = 0; uint64_t sva = 0;
                        if (arm64_decode_adr(si, seg_v + s * 4, &srd, &sva)) { va_cmp[srd] = sva; pg_cmp[srd] = 0; }
                        else if (arm64_decode_adrp(si, seg_v + s * 4, &srd, &sva)) { pg_cmp[srd] = sva; va_cmp[srd] = 0; }
                        else if ((si & 0xFF800000u) == 0x91000000u && pg_cmp[(si >> 5) & 0x1Fu]) {
                            srd = si & 0x1Fu; va_cmp[srd] = pg_cmp[(si >> 5) & 0x1Fu] + ((si >> 10) & 0xFFFu); pg_cmp[srd] = 0;
                        }
                    }
                    uint64_t cva = va_cmp[1] ? va_cmp[1] : va_cmp[0];
                    if (cva) {
                        const char *cs = (const char *)resolve_vaddr_bounded(ctx, cva, 1);
                        if (is_valid_prop_str(ctx, cs, 16) &&
                            (!strcmp(cs, "1") || !strcmp(cs, "0") || !strcasecmp(cs, "true") || !strcasecmp(cs, "false") ||
                             !strcasecmp(cs, "yes") || !strcasecmp(cs, "no") || !strcasecmp(cs, "on") || !strcasecmp(cs, "off") ||
                             !strcasecmp(cs, "enable") || !strcasecmp(cs, "enabled"))) {
                            is_bool_cmp = 1;
                        }
                    }
                    if (is_bool_cmp) {
                        pos_kind = 1; dest_reg_mask = (1u << 0);
                    }
                }
                continue;
            }
            if ((ci & 0x7FE0001Fu) == 0x7100001Fu) {
                uint32_t imm = (ci >> 10) & 0xFFFu; last_cmp_imm = (int)imm;
                if (imm == '1' || imm == '0' || imm == 't' || imm == 'T') pos_kind = 1;
                continue;
            }
            if ((ci & 0x7FE00C00u) == 0x1A800400u && ((ci >> 5) & 0x1Fu) == 31 && ((ci >> 16) & 0x1Fu) == 31) {
                uint32_t crd = ci & 0x1Fu;
                if (crd < 31 && pos_kind != 0 && (pos_kind != 2 || last_cmp_imm == 0 || last_cmp_imm == 1)) {
                    dest_reg_mask |= (1u << crd); if (pos_kind == 2) pos_kind = 1;
                }
                continue;
            }
            if (arm64_is_flag_setter(ci)) last_cmp_imm = -1;
            uint32_t crd = 0, crm = 0;
            if (arm64_decode_mov_reg(ci, &crd, &crm)) {
                if (crd < 31) {
                    if (crm < 31 && (dest_reg_mask & (1u << crm))) dest_reg_mask |= (1u << crd);
                    else dest_reg_mask &= ~(1u << crd);
                }
                continue;
            }
            if ((ci & 0xFFC00000u) == 0x39000000u || (ci & 0xFFC00000u) == 0xB9000000u) {
                uint32_t rt = ci & 0x1Fu, rn = (ci >> 5) & 0x1Fu;
                if (rt < 31 && (dest_reg_mask & (1u << rt))) {
                    has_mem_store = 1; dest_mem_base = rn;
                    dest_mem_off = (int)((ci >> 10) & 0xFFFu) << (((ci & 0xFFC00000u) == 0xB9000000u) ? 2 : 0);
                    dest_mem_is_stur = 0;
                }
                continue;
            }
            if ((ci & 0xFFE00C00u) == 0x38000000u || (ci & 0xFFE00C00u) == 0xB8000000u) {
                uint32_t rt = ci & 0x1Fu, rn = (ci >> 5) & 0x1Fu;
                if (rt < 31 && (dest_reg_mask & (1u << rt))) {
                    has_mem_store = 1; dest_mem_base = rn; dest_mem_off = arm64_decode_simm9(ci); dest_mem_is_stur = 1;
                }
                continue;
            }
            uint32_t w1 = 31, w2 = 31;
            if (instruction_writes_reg(ci, &w1, &w2)) {
                if (w1 < 31) dest_reg_mask &= ~(1u << w1);
                if (w2 < 31) dest_reg_mask &= ~(1u << w2);
            }
        }

        // 2b. Fallback branch immediate/store tracking
        int64_t def_val = 0; int found_def = 0;
        int64_t fb_reg_val[32] = {0}; uint32_t fb_reg_known = 0;
        for (size_t ti_idx = fb_start; ti_idx < fb_end; ti_idx++) {
            uint32_t ti = insts[ti_idx];
            if (arm64_is_ret(ti) || arm64_is_bl(ti) || arm64_is_b(ti) ||
                (ti & 0x7E000000u) == 0x34000000u || (ti & 0x7E000000u) == 0x36000000u) break;
            uint32_t rd = ti & 0x1Fu, ird = 0; int64_t iv = 0;
            if (arm64_decode_imm_load(ti, fb_reg_val[rd], (fb_reg_known & (1u << rd)) != 0, &ird, &iv)) {
                fb_reg_val[ird] = iv; fb_reg_known |= (1u << ird);
                if (!has_mem_store && (dest_reg_mask & (1u << ird))) {
                    int feeds_call = 0;
                    if (ird == 0) {
                        for (size_t lk = ti_idx + 1; lk < cnt && lk <= ti_idx + 3; lk++) {
                            if (arm64_is_bl(insts[lk]) || arm64_is_blr(insts[lk])) { feeds_call = 1; break; }
                            if (arm64_is_b(insts[lk]) || arm64_is_ret(insts[lk])) break;
                        }
                    }
                    if (!feeds_call) {
                        if (ti_idx + 1 < fb_end && ((insts[ti_idx + 1] & 0xFF80001Fu) == (0x72800000u | ird) ||
                                                    (insts[ti_idx + 1] & 0xFF80001Fu) == (0xF2800000u | ird))) continue;
                        def_val = iv; found_def = 1; break;
                    }
                }
                continue;
            }
            if (has_mem_store && !dest_mem_is_stur && ((ti & 0xFFC00000u) == 0x39000000u || (ti & 0xFFC00000u) == 0xB9000000u)) {
                uint32_t rt = ti & 0x1Fu, rn = (ti >> 5) & 0x1Fu;
                int off = (int)((ti >> 10) & 0xFFFu) << (((ti & 0xFFC00000u) == 0xB9000000u) ? 2 : 0);
                if (rn == dest_mem_base && off == dest_mem_off) {
                    if (rt == 31) { def_val = 0; found_def = 1; break; }
                    if (fb_reg_known & (1u << rt)) { def_val = fb_reg_val[rt]; found_def = 1; break; }
                }
                continue;
            }
            if (has_mem_store && dest_mem_is_stur && ((ti & 0xFFE00C00u) == 0x38000000u || (ti & 0xFFE00C00u) == 0xB8000000u)) {
                uint32_t rt = ti & 0x1Fu, rn = (ti >> 5) & 0x1Fu;
                if (rn == dest_mem_base && arm64_decode_simm9(ti) == dest_mem_off) {
                    if (rt == 31) { def_val = 0; found_def = 1; break; }
                    if (fb_reg_known & (1u << rt)) { def_val = fb_reg_val[rt]; found_def = 1; break; }
                }
                continue;
            }
        }

        // 2b-bis. Implicit W0==0 reuse after CBZ W0
        if (!found_def && !has_mem_store && is_fallback_branch == 1 &&
            (post & 0xFF00001Fu) == 0x34000000u && fb_end == tgt_idx &&
            (dest_reg_mask & 1u) != 0 && (pos_kind == 1 || pos_kind == 2)) {
            for (size_t u = 0; u < 5 && (tgt_idx + u) < cnt; u++) {
                uint32_t ui = insts[tgt_idx + u];
                if (arm64_is_ret(ui)) { def_val = 0; found_def = 1; break; }
                if (arm64_is_bl(ui) || arm64_is_blr(ui) || arm64_is_b(ui) ||
                    (ui & 0x7E000000u) == 0x34000000u || (ui & 0x7E000000u) == 0x36000000u) break;
                if ((((ui & 0x3FC0001Fu) == 0x39000000u) || ((ui & 0x3FE00C1Fu) == 0x38000000u)) && ((ui >> 5) & 0x1Fu) != 0) {
                    def_val = 0; found_def = 1; break;
                }
                if ((ui & 0x7FE003E0u) == 0x2A0003E0u && ((ui >> 16) & 0x1Fu) == 0 && (ui & 0x1Fu) != 0) {
                    def_val = 0; found_def = 1; break;
                }
                uint32_t w1 = 31, w2 = 31;
                if (instruction_writes_reg(ui, &w1, &w2) && (w1 == 0 || w2 == 0)) break;
            }
        }

        // 2c. Prologue tracking for hoisted default init
        if (!found_def) {
            int target_callee_reg = -1;
            uint32_t cm = dest_reg_mask & 0x1FF80000u;
            if (cm && (cm & (cm - 1)) == 0) {
                for (int r = 19; r <= 28; r++) { if (cm & (1u << r)) { target_callee_reg = r; break; } }
            }
            if (has_mem_store || target_callee_reg >= 19) {
                for (size_t b = 1; b <= 20 && bl_idx >= b; b++) {
                    uint32_t pi = insts[bl_idx - b];
                    if (arm64_is_ret(pi) || arm64_is_bl(pi) || arm64_is_b(pi) ||
                        (pi & 0x7E000000u) == 0x34000000u || (pi & 0x7E000000u) == 0x36000000u) break;
                    if (target_callee_reg >= 19) {
                        uint32_t ird = 0; int64_t iv = 0;
                        if (((pi & 0xFF80001Fu) == (0x52800000u | (uint32_t)target_callee_reg) ||
                             (pi & 0xFF80001Fu) == (0xD2800000u | (uint32_t)target_callee_reg) ||
                             (((pi & 0xFFFFFFE0u) == 0x2A1F03E0u || (pi & 0xFFFFFFE0u) == 0xAA1F03E0u) && (int)(pi & 0x1Fu) == target_callee_reg)) &&
                            arm64_decode_imm_load(pi, 0, 0, &ird, &iv)) {
                            def_val = iv; found_def = 1; break;
                        }
                        uint32_t w1 = 31, w2 = 31;
                        if (instruction_writes_reg(pi, &w1, &w2) && ((int)w1 == target_callee_reg || (int)w2 == target_callee_reg)) break;
                    }
                    if (has_mem_store && !dest_mem_is_stur && ((pi & 0xFFC00000u) == 0x39000000u || (pi & 0xFFC00000u) == 0xB9000000u)) {
                        uint32_t rt = pi & 0x1Fu, rn = (pi >> 5) & 0x1Fu;
                        int off = (int)((pi >> 10) & 0xFFFu) << (((pi & 0xFFC00000u) == 0xB9000000u) ? 2 : 0);
                        if (rn == dest_mem_base && off == dest_mem_off) {
                            if (rt == 31) { def_val = 0; found_def = 1; break; }
                            for (size_t rk = 1; rk <= 6 && (bl_idx - b) >= rk; rk++) {
                                uint32_t ri = insts[(bl_idx - b) - rk];
                                uint32_t rird = 0; int64_t riv = 0;
                                if ((ri & 0x1Fu) == rt && arm64_decode_imm_load(ri, 0, 0, &rird, &riv) &&
                                    ((ri & 0xFF800000u) == 0x52800000u || (ri & 0xFF800000u) == 0xD2800000u ||
                                     (ri & 0xFFFFFFE0u) == 0x2A1F03E0u || (ri & 0xFFFFFFE0u) == 0xAA1F03E0u)) {
                                    def_val = riv; found_def = 1; break;
                                }
                                uint32_t w1 = 31, w2 = 31;
                                if (instruction_writes_reg(ri, &w1, &w2) && (w1 == rt || w2 == rt)) break;
                            }
                            if (found_def) break;
                        }
                    }
                }
            }
        }

        if (found_def) {
            if (def_val == 0) { strcpy(q->res, (pos_kind == 2 && api_type != API_TYPE_BOOL) ? "DEFAULT_INT: 0" : "DEFAULT_FALSE"); return; }
            else if (def_val == 1) {
                if (pos_kind == 1 || api_type == API_TYPE_BOOL) { strcpy(q->res, "DEFAULT_TRUE"); return; }
                if (pos_kind == 2) { strcpy(q->res, "DEFAULT_INT: 1"); return; }
            } else if (def_val >= -1000000LL && def_val <= 1000000LL && pos_kind == 2) {
                snprintf(q->res, sizeof(q->res), "DEFAULT_INT: %lld", (long long)def_val); return;
            }
        }
        break;
    }
}

static void analyze_call_site(ElfContext *ctx, const uint32_t *insts, size_t cnt, uint64_t seg_v,
                              size_t i, size_t add_idx, uint32_t preg, PropQuery *q) {
    int is_vcall = 0, api_type = API_TYPE_NONE, is_prop_get_3arg = 0;
    uint32_t call_key_mask = 0;
    const char *call_sym = NULL;
    size_t bl_idx = find_property_call_site(ctx, insts, cnt, seg_v, add_idx, preg, q,
                                            &is_vcall, &api_type, &is_prop_get_3arg, &call_key_mask, &call_sym);
    if (!bl_idx) return;

    uint64_t call_va = seg_v + bl_idx * 4;
    q->status = 2;
    if (api_type == API_TYPE_SET) {
        if (!q->res[0] || !strcmp(q->res, "NOT_A_PROPERTY")) {
            strcpy(q->res, "DYNAMIC_SETTER");
            q->call_addr = call_va; q->api_sym = call_sym; q->api_type = (uint8_t)api_type; q->detail = "setter";
        }
        return;
    }
    if (is_vcall) {
        analyze_vcall_default(insts, cnt, bl_idx, api_type, q);
        q->call_addr = call_va; q->api_sym = "vcall"; q->api_type = (uint8_t)api_type; q->detail = "vcall";
        return;
    }

    size_t scan_start = (i >= 96) ? i - 96 : 0;
    CallSiteState st;
    simulate_call_window(ctx, insts, seg_v, scan_start, i, add_idx, bl_idx, &st);

    int key_r = (call_key_mask && !(call_key_mask & 1u) && (call_key_mask & 2u)) ? 1 : ((preg == 1 && !st.had_mid_bl) ? 1 : 0);
    int first_r = key_r + 1;

    if ((api_type == API_TYPE_BOOL || api_type == API_TYPE_INT) &&
        analyze_int_bool_args(ctx, insts, seg_v, add_idx, bl_idx, api_type, first_r, &st, q)) {
        q->call_addr = call_va; q->api_sym = call_sym; q->api_type = (uint8_t)api_type;
        q->detail = q->is_got_ptr ? "xso" : "direct";
        return;
    }
    if (analyze_str_and_sso_args(ctx, insts, cnt, seg_v, scan_start, i, bl_idx, api_type, key_r, first_r,
                                 is_prop_get_3arg, call_key_mask, &st, q)) {
        q->call_addr = call_va; q->api_sym = call_sym; q->api_type = (uint8_t)api_type;
        q->detail = (st.slot_stk_cnt > 0) ? "sso" : (q->is_got_ptr ? "xso" : "direct");
        return;
    }
    if (!q->res[0] || !strcmp(q->res, "NOT_A_PROPERTY") || !strcmp(q->res, "DYNAMIC_DEFAULT") || !strcmp(q->res, "DYNAMIC_SETTER")) {
        analyze_post_call_fallback(ctx, insts, cnt, seg_v, bl_idx, api_type, is_prop_get_3arg, &st, q);
        if (!strncmp(q->res, "DEFAULT_", 8)) {
            q->call_addr = call_va; q->api_sym = call_sym; q->api_type = (uint8_t)api_type; q->detail = "fallback";
        }
    }
    if (!q->res[0] || !strcmp(q->res, "NOT_A_PROPERTY") || !strcmp(q->res, "DYNAMIC_SETTER")) {
        strcpy(q->res, "DYNAMIC_DEFAULT");
    }
    if (!q->call_addr) {
        q->call_addr = call_va; q->api_sym = call_sym; q->api_type = (uint8_t)api_type;
        q->detail = q->is_got_ptr ? "xso" : "direct";
    }
}
typedef struct { uint64_t val; uint64_t pv; } Aps2TblCtx;
typedef struct {
    ElfContext *ctx;
    PropQuery *queries;
    int *vht;
    int htsz;
    uint64_t min_v, max_v;
    uint64_t *page_bits;
    uint64_t *tbl_bits;
    int *tbl_candidates;
} TablePreindexCtx;

static void aps2_table_ptr_cb(uint64_t off, uint64_t info, int64_t addend, void *ud) {
    TablePreindexCtx *tc = (TablePreindexCtx *)ud;
    if ((uint32_t)(info & 0xFFFFFFFFULL) != 1027) return;
    uint64_t val = (uint64_t)addend;
    if (val < tc->min_v || val > tc->max_v) return;
    uint64_t vpg = val >> 12;
    if (!(tc->page_bits[vpg & 63] & (1ULL << ((vpg >> 6) & 63)))) return;
    uint32_t h = (uint32_t)((val ^ (val >> 12) ^ (val >> 24)) * 2654435761u) & (uint32_t)(tc->htsz - 1);
    while (tc->vht[h] != -1) {
        int m = tc->vht[h];
        if (tc->queries[m].status == 1 && !tc->queries[m].t_vaddr && tc->queries[m].vaddr == val) {
            if (!is_ptr_in_metadata_symbol(tc->ctx, off)) {
                tc->queries[m].t_vaddr = off;
                uint64_t pg = off >> 12, pgm = pg - 1;
                tc->tbl_bits[pg & 63] |= (1ULL << ((pg >> 6) & 63));
                tc->tbl_bits[pgm & 63] |= (1ULL << ((pgm >> 6) & 63));
                (*tc->tbl_candidates)++;
            }
        }
        h = (h + 1) & (uint32_t)(tc->htsz - 1);
    }
}

static void elf_preindex_table_ptrs(ElfContext *ctx, PropQuery *queries, int num_props, int *vht, int htsz,
                                    uint64_t min_v, uint64_t max_v, uint64_t *page_bits,
                                    uint64_t *tbl_bits, int *tbl_candidates) {
    for (int p = 0; p < ctx->ehdr->e_phnum; p++) {
        if (ctx->phdr[p].p_type == PT_LOAD && !(ctx->phdr[p].p_flags & PF_X) && ctx->phdr[p].p_offset < ctx->size) {
            size_t sz = ctx->phdr[p].p_filesz;
            if (ctx->phdr[p].p_offset + sz > ctx->size) sz = ctx->size - ctx->phdr[p].p_offset;
            if (sz < 8) continue;
            const uint64_t *ptrs = (const uint64_t *)(ctx->data + ctx->phdr[p].p_offset);
            for (size_t k = 0; k < (sz - 8) / 8; k++) {
                uint64_t val = ptrs[k];
                if (val < min_v || val > max_v) continue;
                uint64_t vpg = val >> 12;
                if (!(page_bits[vpg & 63] & (1ULL << ((vpg >> 6) & 63)))) continue;
                uint32_t h = (uint32_t)((val ^ (val >> 12) ^ (val >> 24)) * 2654435761u) & (uint32_t)(htsz - 1);
                while (vht[h] != -1) {
                    int m = vht[h];
                    if (queries[m].status == 1 && !queries[m].t_vaddr && queries[m].vaddr == val) {
                        uint64_t pv = ctx->phdr[p].p_vaddr + k * 8;
                        if (!is_ptr_in_metadata_symbol(ctx, pv)) {
                            queries[m].t_vaddr = pv;
                            uint64_t pg = pv >> 12, pgm = pg - 1;
                            tbl_bits[pg & 63] |= (1ULL << ((pg >> 6) & 63));
                            tbl_bits[pgm & 63] |= (1ULL << ((pgm >> 6) & 63));
                            (*tbl_candidates)++;
                        }
                    }
                    h = (h + 1) & (uint32_t)(htsz - 1);
                }
            }
        }
    }
    if (ctx->relas_dyn) {
        for (size_t r = 0; r < ctx->count_dyn; r++) {
            if (!is_valid_range(ctx->data, ctx->size, &ctx->relas_dyn[r], sizeof(Elf64_Rela))) break;
            uint64_t val = (uint64_t)ctx->relas_dyn[r].r_addend;
            if (val < min_v || val > max_v) continue;
            uint64_t vpg = val >> 12;
            if (!(page_bits[vpg & 63] & (1ULL << ((vpg >> 6) & 63)))) continue;
            uint32_t h = (uint32_t)((val ^ (val >> 12) ^ (val >> 24)) * 2654435761u) & (uint32_t)(htsz - 1);
            while (vht[h] != -1) {
                int m = vht[h];
                if (queries[m].status == 1 && !queries[m].t_vaddr && queries[m].vaddr == val) {
                    uint64_t pv = ctx->relas_dyn[r].r_offset;
                    if (!is_ptr_in_metadata_symbol(ctx, pv)) {
                        queries[m].t_vaddr = pv;
                        uint64_t pg = pv >> 12, pgm = pg - 1;
                        tbl_bits[pg & 63] |= (1ULL << ((pg >> 6) & 63));
                        tbl_bits[pgm & 63] |= (1ULL << ((pgm >> 6) & 63));
                        (*tbl_candidates)++;
                    }
                }
                h = (h + 1) & (uint32_t)(htsz - 1);
            }
        }
    }
    if (ctx->android_rela && ctx->android_rela_sz >= 6) {
        TablePreindexCtx tc = { ctx, queries, vht, htsz, min_v, max_v, page_bits, tbl_bits, tbl_candidates };
        elf_foreach_android_rela(ctx, aps2_table_ptr_cb, &tc);
    }
    for (int m = 0; m < num_props; m++) {
        if (queries[m].status == 1) {
            if (queries[m].t_vaddr != 0) {
                uint64_t pg = queries[m].t_vaddr >> 12;
                tbl_bits[pg & 63] |= (1ULL << ((pg >> 6) & 63));
                (*tbl_candidates)++;
            }
            if (queries[m].g_vaddr != 0) {
                uint64_t pg = queries[m].g_vaddr >> 12;
                tbl_bits[pg & 63] |= (1ULL << ((pg >> 6) & 63));
                (*tbl_candidates)++;
            }
        }
    }
}

typedef struct { const char *prop; char res[128]; uint64_t call_addr; const char *api_sym; uint8_t kind; } PendingSysprop;

static uint8_t sysprop_kind_to_api_type(uint8_t kind) {
    switch (kind) {
        case SYSPROP_ARG_BOOL:
        case SYSPROP_OPT_BOOL: return API_TYPE_BOOL;
        case SYSPROP_ARG_INT:
        case SYSPROP_OPT_INT32:
        case SYSPROP_OPT_INT64: return API_TYPE_INT;
        default: return API_TYPE_GENERIC;
    }
}

static uint8_t infer_elf_value_type(uint8_t vid, uint8_t api_type) {
    if (vid == VERDICT_BOOL || api_type == API_TYPE_BOOL) return VTYPE_BOOL;
    if (vid == VERDICT_INT) return VTYPE_INT;
    if (vid == VERDICT_FLOAT) return VTYPE_FLOAT;
    if (vid == VERDICT_STR) return VTYPE_STR;
    if (api_type == API_TYPE_INT) return VTYPE_INT;
    if (api_type == API_TYPE_STR) return VTYPE_STR;
    return VTYPE_UNKNOWN;
}

static void elf_resolve_sysprop_plt(ElfContext *ctx, size_t start_idx);
static int analyze_sysprop_call_site(ElfContext *ctx, const uint32_t *insts, size_t cnt, uint64_t seg_v,
                                     size_t bl_idx, uint8_t kind, char *out_res, size_t out_sz);

static void elf_try_register_stripped_sysprop(ElfContext *ctx, const uint32_t *insts, size_t icnt,
                                              uint64_t seg_v, size_t i, size_t add_idx, uint32_t rd, const char *prop) {
    if (rd != 0 || add_idx + 1 >= icnt || !prop) return;
    uint32_t next_i = insts[add_idx + 1];
    if (!arm64_is_b(next_i)) return;
    uint64_t target = arm64_branch26_target(next_i, seg_v + (add_idx + 1) * 4);
    int st_type = API_TYPE_NONE;
    if (!is_call_to_property_api(ctx, target, 0, &st_type, NULL)) return;
    size_t e = i;
    if (e > 0 && insts[e - 1] == 0xD503201Fu) {
        if (e >= 2 && (insts[e - 2] == 0xD503245Fu || insts[e - 2] == 0xD50324DFu || insts[e - 2] == 0xD503249Fu)) {
            e -= 2;
        }
    } else if (e > 0 && (insts[e - 1] == 0xD503245Fu || insts[e - 1] == 0xD50324DFu || insts[e - 1] == 0xD503249Fu)) {
        e -= 1;
    }
    int at_boundary = (e == 0);
    if (!at_boundary) {
        uint32_t prev = insts[e - 1];
        if (arm64_is_ret(prev) || arm64_is_b(prev) || arm64_is_br(prev) ||
            arm64_is_pac_epilogue(prev) || prev == 0xD503201Fu || (prev & 0xFFE0001Fu) == 0xD4200000u || prev == 0) {
            at_boundary = 1;
        }
    }
    if (!at_boundary) return;
    uint64_t entry_va = seg_v + e * 4;
    for (size_t si = 0; si < ctx->sysprops_cnt; si++) {
        if (ctx->sysprops[si].call_vaddr == entry_va) return;
    }
    elf_push_sysprop(&ctx->sysprops, &ctx->sysprops_cnt, &ctx->sysprops_cap,
                     (ElfSyspropTarget){ entry_va, 0, prop, SYSPROP_OPT_AUTO });
}

static void execute_queries(ElfContext *ctx, PropQuery **qs_p, size_t *qcap_p, int *qcnt_p, int active, int do_sysprop) {
    PropQuery *queries = *qs_p;
    int num_props = *qcnt_p;
    if ((active <= 0 && (!do_sysprop || ctx->sysprops_cnt == 0)) || num_props < 0) return;
    memset(ctx->memo_val, 0, sizeof(ctx->memo_val));

    uint64_t page_bits[64] = {0};
    uint64_t min_v = ~0ULL, max_v = 0;
    int htsz = 1;
    while (htsz < (num_props > 0 ? num_props * 4 : 16)) htsz <<= 1;
    int *vht = malloc((size_t)htsz * sizeof(int));
    if (!vht) return;
    memset(vht, -1, (size_t)htsz * sizeof(int));

    for (int m = 0; m < num_props; m++) {
        if (queries[m].status == 1) {
            uint64_t v = queries[m].vaddr;
            if (v < min_v) min_v = v;
            if (v > max_v) max_v = v;
            uint64_t pg = queries[m].page >> 12;
            page_bits[pg & 63] |= (1ULL << ((pg >> 6) & 63));
            uint32_t h = (uint32_t)((v ^ (v >> 12) ^ (v >> 24)) * 2654435761u) & (uint32_t)(htsz - 1);
            while (vht[h] != -1) h = (h + 1) & (uint32_t)(htsz - 1);
            vht[h] = m;
        }
    }

    // Pre-build sysprop_ht before single .text pass
    size_t initial_sysprops_cnt = ctx->sysprops_cnt;
    int *sp_ht = NULL; int sp_hsz = 0;
    PendingSysprop *pending_sp = NULL; size_t psp_cnt = 0, psp_cap = 0;
    if (do_sysprop && ctx->sysprops_cnt > 0) {
        elf_resolve_sysprop_plt(ctx, 0);
        sp_hsz = 1;
        while (sp_hsz < (int)ctx->sysprops_cnt * 4) sp_hsz <<= 1;
        sp_ht = malloc((size_t)sp_hsz * sizeof(int));
        if (sp_ht) {
            memset(sp_ht, -1, (size_t)sp_hsz * sizeof(int));
            int act_sp = 0;
            for (size_t si = 0; si < ctx->sysprops_cnt; si++) {
                uint64_t va = ctx->sysprops[si].call_vaddr;
                if (!va) continue;
                uint32_t h = (uint32_t)((va ^ (va >> 12)) * 2654435761u) & (uint32_t)(sp_hsz - 1);
                while (sp_ht[h] != -1) h = (h + 1) & (uint32_t)(sp_hsz - 1);
                sp_ht[h] = (int)si;
                act_sp++;
            }
            if (!act_sp) { free(sp_ht); sp_ht = NULL; }
        }
    }

    // Pass 1: direct ADRP/ADR references + known sysprop BL calls (fast single sweep, no table overhead)
    int upgradable = active;
    int saw_new_g_vaddr = 0;
    for (int p = 0; p < ctx->ehdr->e_phnum; p++) {
        if (ctx->phdr[p].p_type != PT_LOAD || !(ctx->phdr[p].p_flags & PF_X) || ctx->phdr[p].p_offset >= ctx->size) continue;
        size_t fsz = ctx->phdr[p].p_filesz;
        if (ctx->phdr[p].p_offset + fsz > ctx->size) fsz = ctx->size - ctx->phdr[p].p_offset;
        const uint32_t *insts = (const uint32_t *)(ctx->data + ctx->phdr[p].p_offset);
        size_t icnt = fsz / 4; uint64_t seg_v = ctx->phdr[p].p_vaddr;
        for (size_t i = 0; i < icnt; i++) {
            uint32_t i1 = insts[i];
            if (sp_ht && arm64_is_bl(i1)) {
                uint64_t tgt = arm64_branch26_target(i1, seg_v + i * 4);
                uint32_t h = (uint32_t)((tgt ^ (tgt >> 12)) * 2654435761u) & (uint32_t)(sp_hsz - 1);
                int si = -1;
                while (sp_ht[h] != -1) {
                    if (ctx->sysprops[sp_ht[h]].call_vaddr == tgt) { si = sp_ht[h]; break; }
                    h = (h + 1) & (uint32_t)(sp_hsz - 1);
                }
                if (si >= 0) {
                    const char *pname = ctx->sysprops[si].prop;
                    if (pname && prop_passes_filters(pname)) {
                        char res_buf[128] = {0};
                        if (analyze_sysprop_call_site(ctx, insts, icnt, seg_v, i, ctx->sysprops[si].kind, res_buf, sizeof(res_buf))) {
                            if (psp_cnt >= psp_cap) {
                                size_t nc = psp_cap ? psp_cap * 2 : 32;
                                PendingSysprop *tmp = realloc(pending_sp, nc * sizeof(PendingSysprop));
                                if (tmp) { pending_sp = tmp; psp_cap = nc; }
                            }
                            if (pending_sp && psp_cnt < psp_cap) {
                                pending_sp[psp_cnt].prop = pname;
                                strncpy(pending_sp[psp_cnt].res, res_buf, sizeof(pending_sp[psp_cnt].res) - 1);
                                pending_sp[psp_cnt].res[sizeof(pending_sp[psp_cnt].res) - 1] = '\0';
                                pending_sp[psp_cnt].call_addr = seg_v + i * 4;
                                pending_sp[psp_cnt].kind = ctx->sysprops[si].kind;
                                if (g_output_fmt == FMT_TSV_EXT || g_output_fmt == FMT_JSONL) {
                                    const char *sn = get_vaddr_symbol_name(ctx, tgt);
                                    pending_sp[psp_cnt].api_sym = sn ? sn : "sysprop_stub";
                                } else {
                                    pending_sp[psp_cnt].api_sym = NULL;
                                }
                                psp_cnt++;
                            }
                        }
                    }
                }
                continue;
            }
            if (upgradable <= 0) continue;
            uint32_t rd = 0; uint64_t pc = seg_v + i * 4, base_va = 0;
            int is_adr = arm64_decode_adr(i1, pc, &rd, &base_va);
            int is_adrp = !is_adr && arm64_decode_adrp(i1, pc, &rd, &base_va);
            if (!is_adr && !is_adrp) continue;
            uint64_t pg = base_va >> 12;
            if (!(page_bits[pg & 63] & (1ULL << ((pg >> 6) & 63)))) continue;

            if (is_adrp) {
                for (size_t d = 1; d <= 32 && (i + d) < icnt; d++) {
                    uint32_t ca = insts[i + d];
                    if (((ca >> 5) & 0x1Fu) != rd) continue;
                    int is_add = ((ca & 0xFF800000u) == 0x91000000u);
                    int is_ldr = ((ca & 0xFFC00000u) == 0xF9400000u);
                    if (!is_add && !is_ldr) continue;
                    uint64_t full = is_add ? (base_va + ((ca >> 10) & 0xFFFu)) : (base_va + (((uint64_t)((ca >> 10) & 0xFFFu)) << 3));
                    if (full < min_v || full > max_v) continue;
                    uint32_t h = (uint32_t)((full ^ (full >> 12) ^ (full >> 24)) * 2654435761u) & (uint32_t)(htsz - 1);
                    while (vht[h] != -1) {
                        int m = vht[h];
                        int want_got = is_ldr ? 1 : 0;
                        int was_dyn = (queries[m].status == 2 && (!strncmp(queries[m].res, "DYNAMIC_DEFAULT", 15) || !strcmp(queries[m].res, "DYNAMIC_SETTER")));
                        if (queries[m].is_got_ptr == want_got && (queries[m].status == 1 || was_dyn) && queries[m].vaddr == full) {
                            int was_st = queries[m].status;
                            uint64_t prev_g = queries[m].g_vaddr;
                            analyze_call_site(ctx, insts, icnt, seg_v, i, i + d, ca & 0x1Fu, &queries[m]);
                            if (queries[m].g_vaddr && !prev_g) saw_new_g_vaddr = 1;
                            if (was_st == 1 && queries[m].status == 2) active--;
                            if (queries[m].status == 2 && strncmp(queries[m].res, "DEFAULT_", 8) == 0) upgradable--;
                            if (do_sysprop && is_add) {
                                elf_try_register_stripped_sysprop(ctx, insts, icnt, seg_v, i, i + d, ca & 0x1Fu, queries[m].name);
                            }
                        }
                        h = (h + 1) & (uint32_t)(htsz - 1);
                    }
                }
            } else {
                if (base_va < min_v || base_va > max_v) continue;
                uint32_t h = (uint32_t)((base_va ^ (base_va >> 12) ^ (base_va >> 24)) * 2654435761u) & (uint32_t)(htsz - 1);
                while (vht[h] != -1) {
                    int m = vht[h];
                    int was_dyn = (queries[m].status == 2 && (!strncmp(queries[m].res, "DYNAMIC_DEFAULT", 15) || !strcmp(queries[m].res, "DYNAMIC_SETTER")));
                    if ((queries[m].status == 1 || was_dyn) && queries[m].vaddr == base_va) {
                        int was_st = queries[m].status;
                        uint64_t prev_g = queries[m].g_vaddr;
                        analyze_call_site(ctx, insts, icnt, seg_v, i, i, rd, &queries[m]);
                        if (queries[m].g_vaddr && !prev_g) saw_new_g_vaddr = 1;
                        if (was_st == 1 && queries[m].status == 2) active--;
                        if (queries[m].status == 2 && strncmp(queries[m].res, "DEFAULT_", 8) == 0) upgradable--;
                        if (do_sysprop) {
                            elf_try_register_stripped_sysprop(ctx, insts, icnt, seg_v, i, i, rd, queries[m].name);
                        }
                    }
                    h = (h + 1) & (uint32_t)(htsz - 1);
                }
            }
        }
    }
    free(sp_ht);

    // Flush pending sysprop upgrades/appends
    if (pending_sp) {
        for (size_t pi = 0; pi < psp_cnt; pi++) {
            int upgraded = 0;
            for (int qi = 0; qi < *qcnt_p; qi++) {
                if (!strcmp((*qs_p)[qi].name, pending_sp[pi].prop)) {
                    if ((*qs_p)[qi].status != 2 || !strcmp((*qs_p)[qi].res, "DYNAMIC_DEFAULT") ||
                        !strcmp((*qs_p)[qi].res, "DYNAMIC_SETTER") || !strcmp((*qs_p)[qi].res, "NOT_A_PROPERTY")) {
                        (*qs_p)[qi].status = 2;
                        strncpy((*qs_p)[qi].res, pending_sp[pi].res, sizeof((*qs_p)[qi].res) - 1);
                        (*qs_p)[qi].res[sizeof((*qs_p)[qi].res) - 1] = '\0';
                        (*qs_p)[qi].call_addr = pending_sp[pi].call_addr;
                        (*qs_p)[qi].api_sym = pending_sp[pi].api_sym;
                        (*qs_p)[qi].detail = "sysprop";
                        (*qs_p)[qi].api_type = sysprop_kind_to_api_type(pending_sp[pi].kind);
                    }
                    upgraded = 1; break;
                }
            }
            if (!upgraded) {
                if ((size_t)(*qcnt_p) >= *qcap_p) {
                    size_t ncap = *qcap_p ? (*qcap_p * 2) : 64;
                    PropQuery *tmp = realloc(*qs_p, ncap * sizeof(PropQuery));
                    if (!tmp) break;
                    *qs_p = tmp; *qcap_p = ncap;
                }
                PropQuery nq = {0};
                nq.name = pending_sp[pi].prop; nq.status = 2; nq.pat_idx = -1;
                nq.call_addr = pending_sp[pi].call_addr;
                nq.api_sym = pending_sp[pi].api_sym;
                nq.detail = "sysprop";
                nq.api_type = sysprop_kind_to_api_type(pending_sp[pi].kind);
                strncpy(nq.res, pending_sp[pi].res, sizeof(nq.res) - 1);
                (*qs_p)[(*qcnt_p)++] = nq;
            }
        }
        free(pending_sp);
    }

    // Re-sync pointer after potential realloc
    queries = *qs_p; num_props = *qcnt_p;

    // Lazy Pass 2: preindex table pointers ONLY for remaining status==1 entries, combined with any new stripped sysprops
    uint64_t tbl_bits[64] = {0};
    int tbl_candidates = 0;
    int *tbl_idxs = NULL; int tbl_idx_cnt = 0;
    uint64_t tbl_min_v = ~0ULL, tbl_max_v = 0;
    if ((active > 0 || saw_new_g_vaddr) && ctx->has_property_api) {
        elf_preindex_table_ptrs(ctx, queries, num_props, vht, htsz, min_v, max_v, page_bits, tbl_bits, &tbl_candidates);
        if (tbl_candidates > 0) {
            tbl_idxs = malloc((size_t)num_props * sizeof(int));
            if (tbl_idxs) {
                for (int m = 0; m < num_props; m++) {
                    if (queries[m].status == 1 && (queries[m].t_vaddr != 0 || queries[m].g_vaddr != 0)) {
                        tbl_idxs[tbl_idx_cnt++] = m;
                        if (queries[m].t_vaddr != 0) {
                            if (queries[m].t_vaddr < tbl_min_v) tbl_min_v = queries[m].t_vaddr;
                            if (queries[m].t_vaddr > tbl_max_v) tbl_max_v = queries[m].t_vaddr;
                        }
                        if (queries[m].g_vaddr != 0) {
                            if (queries[m].g_vaddr < tbl_min_v) tbl_min_v = queries[m].g_vaddr;
                            if (queries[m].g_vaddr > tbl_max_v) tbl_max_v = queries[m].g_vaddr;
                        }
                    }
                }
            }
        }
    }
    free(vht);

    int *nht = NULL; int nhsz = 0;
    if (do_sysprop && ctx->sysprops_cnt > initial_sysprops_cnt) {
        size_t ncnt = ctx->sysprops_cnt - initial_sysprops_cnt;
        nhsz = 1; while (nhsz < (int)ncnt * 4) nhsz <<= 1;
        nht = malloc((size_t)nhsz * sizeof(int));
        if (nht) {
            memset(nht, -1, (size_t)nhsz * sizeof(int));
            int nact = 0;
            for (size_t si = initial_sysprops_cnt; si < ctx->sysprops_cnt; si++) {
                uint64_t va = ctx->sysprops[si].call_vaddr;
                if (!va) continue;
                uint32_t h = (uint32_t)((va ^ (va >> 12)) * 2654435761u) & (uint32_t)(nhsz - 1);
                while (nht[h] != -1) h = (h + 1) & (uint32_t)(nhsz - 1);
                nht[h] = (int)si; nact++;
            }
            if (!nact) { free(nht); nht = NULL; }
        }
    }

    if ((tbl_candidates > 0 && tbl_idx_cnt > 0) || nht) {
        PendingSysprop *p2_sp = NULL; size_t p2_cnt = 0, p2_cap = 0;
        for (int p = 0; p < ctx->ehdr->e_phnum; p++) {
            if (ctx->phdr[p].p_type != PT_LOAD || !(ctx->phdr[p].p_flags & PF_X) || ctx->phdr[p].p_offset >= ctx->size) continue;
            size_t fsz = ctx->phdr[p].p_filesz;
            if (ctx->phdr[p].p_offset + fsz > ctx->size) fsz = ctx->size - ctx->phdr[p].p_offset;
            const uint32_t *insts = (const uint32_t *)(ctx->data + ctx->phdr[p].p_offset);
            size_t icnt = fsz / 4; uint64_t seg_v = ctx->phdr[p].p_vaddr;
            for (size_t i = 0; i < icnt; i++) {
                uint32_t i1 = insts[i];
                if (nht && arm64_is_bl(i1)) {
                    uint64_t tgt = arm64_branch26_target(i1, seg_v + i * 4);
                    uint32_t h = (uint32_t)((tgt ^ (tgt >> 12)) * 2654435761u) & (uint32_t)(nhsz - 1);
                    int si = -1;
                    while (nht[h] != -1) {
                        if (ctx->sysprops[nht[h]].call_vaddr == tgt) { si = nht[h]; break; }
                        h = (h + 1) & (uint32_t)(nhsz - 1);
                    }
                    if (si >= 0) {
                        const char *pname = ctx->sysprops[si].prop;
                        if (pname && prop_passes_filters(pname)) {
                            char res_buf[128] = {0};
                            if (analyze_sysprop_call_site(ctx, insts, icnt, seg_v, i, ctx->sysprops[si].kind, res_buf, sizeof(res_buf))) {
                                if (p2_cnt >= p2_cap) {
                                    size_t nc = p2_cap ? p2_cap * 2 : 32;
                                    PendingSysprop *tmp = realloc(p2_sp, nc * sizeof(PendingSysprop));
                                    if (tmp) { p2_sp = tmp; p2_cap = nc; }
                                }
                                if (p2_sp && p2_cnt < p2_cap) {
                                    p2_sp[p2_cnt].prop = pname;
                                    strncpy(p2_sp[p2_cnt].res, res_buf, sizeof(p2_sp[p2_cnt].res) - 1);
                                    p2_sp[p2_cnt].res[sizeof(p2_sp[p2_cnt].res) - 1] = '\0';
                                    p2_sp[p2_cnt].call_addr = seg_v + i * 4;
                                    p2_sp[p2_cnt].kind = ctx->sysprops[si].kind;
                                    if (g_output_fmt == FMT_TSV_EXT || g_output_fmt == FMT_JSONL) {
                                        const char *sn = get_vaddr_symbol_name(ctx, tgt);
                                        p2_sp[p2_cnt].api_sym = sn ? sn : "sysprop_stub";
                                    } else {
                                        p2_sp[p2_cnt].api_sym = NULL;
                                    }
                                    p2_cnt++;
                                }
                            }
                        }
                    }
                    continue;
                }
                if (tbl_candidates <= 0 || tbl_idx_cnt <= 0) continue;
                uint32_t rd = 0; uint64_t accessed_base = 0;
                int is_single_ptr = 0; size_t d_start = 0;
                uint64_t pc = seg_v + i * 4, base_va = 0;
                if (arm64_decode_adr(i1, pc, &rd, &base_va)) {
                    uint64_t apg = base_va >> 12;
                    if (!(tbl_bits[apg & 63] & (1ULL << ((apg >> 6) & 63)))) continue;
                    accessed_base = base_va; is_single_ptr = 1; d_start = 0;
                } else if (arm64_decode_adrp(i1, pc, &rd, &base_va)) {
                    uint64_t cpg = base_va >> 12;
                    if (!(tbl_bits[cpg & 63] & (1ULL << ((cpg >> 6) & 63)))) continue;
                    for (size_t d = 1; d <= 8 && (i + d) < icnt; d++) {
                        uint32_t ca = insts[i + d];
                        if (((ca >> 5) & 0x1Fu) == rd) {
                            if ((ca & 0xFF800000u) == 0x91000000u) { accessed_base = base_va + ((ca >> 10) & 0xFFFu); is_single_ptr = 0; d_start = d; break; }
                            if ((ca & 0xFFC00000u) == 0xF9400000u) { accessed_base = base_va + (((uint64_t)((ca >> 10) & 0xFFFu)) << 3); is_single_ptr = 1; d_start = d; break; }
                        }
                    }
                } else continue;
                if (!accessed_base) continue;

                uint64_t base_min = (accessed_base >= 64) ? (accessed_base - 64) : 0;
                uint64_t base_max = (accessed_base <= ~0ULL - 1024) ? (accessed_base + 1024) : ~0ULL;
                if (base_max < tbl_min_v || base_min > tbl_max_v) continue;

                int has_prop_call = -1, prop_api_type = 0; size_t call_idx = 0;
                for (int ti = 0; ti < tbl_idx_cnt; ti++) {
                    int m = tbl_idxs[ti];
                    if (queries[m].status != 1) continue;
                    if (queries[m].g_vaddr != 0) {
                        if (queries[m].g_vaddr != accessed_base) continue;
                        analyze_call_site(ctx, insts, icnt, seg_v, i, i + d_start, rd, &queries[m]);
                        if (queries[m].status == 2) tbl_candidates--;
                        continue;
                    }
                    if (queries[m].t_vaddr == 0) continue;
                    if (is_single_ptr) { if (queries[m].t_vaddr != accessed_base) continue; }
                    else if (queries[m].t_vaddr < base_min || queries[m].t_vaddr >= accessed_base + 1024 ||
                             ((queries[m].t_vaddr - accessed_base) % 8 != 0)) continue;
                    uint32_t tbl_reg = (d_start > 0) ? (insts[i + d_start] & 0x1Fu) : rd;
                    analyze_call_site(ctx, insts, icnt, seg_v, i, i + d_start, tbl_reg, &queries[m]);
                    if (queries[m].status == 1) {
                        if (has_prop_call == -1) {
                            has_prop_call = 0;
                            for (size_t k = 1; k <= 128 && (i + k) < icnt; k++) {
                                uint32_t cand = insts[i + k];
                                if (arm64_is_ret(cand) || arm64_is_br(cand) || arm64_is_pac_prologue(cand)) break;
                                if (arm64_is_bl(cand) || arm64_is_b(cand)) {
                                    uint64_t cv = arm64_branch26_target(cand, seg_v + (i + k) * 4);
                                    if (arm64_is_b(cand) && !extract_plt_got_target(ctx, cv)) break;
                                    int atype = 0;
                                    if (is_call_to_property_api(ctx, cv, 0, &atype, NULL)) {
                                        has_prop_call = 1; call_idx = i + k; prop_api_type = atype; break;
                                    }
                                }
                            }
                        }
                        if (has_prop_call == 1) {
                            queries[m].status = 2;
                            strcpy(queries[m].res, (prop_api_type == API_TYPE_SET) ? "DYNAMIC_SETTER" : "DYNAMIC_DEFAULT");
                            queries[m].call_addr = call_idx ? (seg_v + call_idx * 4) : 0;
                            queries[m].api_type = (uint8_t)prop_api_type;
                            queries[m].detail = "table";
                            if ((g_output_fmt == FMT_TSV_EXT || g_output_fmt == FMT_JSONL) && call_idx > 0) {
                                uint64_t cv = arm64_branch26_target(insts[call_idx], seg_v + call_idx * 4);
                                queries[m].api_sym = get_vaddr_symbol_name(ctx, cv);
                            }
                            if (call_idx > 0) {
                                for (size_t j = 1; j <= 8 && call_idx >= j; j++) {
                                    uint32_t pi = insts[call_idx - j];
                                    if (arm64_is_ret(pi)) break;
                                    if (prop_api_type == API_TYPE_INT || prop_api_type == API_TYPE_BOOL) {
                                        uint32_t ird = 0; int64_t iv = 0;
                                        if ((pi & 0x1Fu) == 1 && arm64_decode_imm_load(pi, 0, 0, &ird, &iv)) {
                                            if (iv == 0) strcpy(queries[m].res, (prop_api_type == API_TYPE_BOOL) ? "DEFAULT_FALSE" : "DEFAULT_INT: 0");
                                            else if (iv == 1 && prop_api_type == API_TYPE_BOOL) strcpy(queries[m].res, "DEFAULT_TRUE");
                                            else snprintf(queries[m].res, sizeof(queries[m].res), "DEFAULT_INT: %lld", (long long)iv);
                                            break;
                                        }
                                    } else if (prop_api_type == API_TYPE_STR && (pi == 0x2A1F03E2u || pi == 0xAA1F03E2u)) {
                                        strcpy(queries[m].res, "DEFAULT_STR: \"\""); break;
                                    }
                                }
                            }
                            tbl_candidates--;
                        }
                    } else tbl_candidates--;
                }
            }
        }
        if (p2_sp) {
            for (size_t pi = 0; pi < p2_cnt; pi++) {
                int upgraded = 0;
                for (int qi = 0; qi < *qcnt_p; qi++) {
                    if (!strcmp((*qs_p)[qi].name, p2_sp[pi].prop)) {
                        if ((*qs_p)[qi].status != 2 || !strcmp((*qs_p)[qi].res, "DYNAMIC_DEFAULT") ||
                            !strcmp((*qs_p)[qi].res, "DYNAMIC_SETTER") || !strcmp((*qs_p)[qi].res, "NOT_A_PROPERTY")) {
                            (*qs_p)[qi].status = 2;
                            strncpy((*qs_p)[qi].res, p2_sp[pi].res, sizeof((*qs_p)[qi].res) - 1);
                            (*qs_p)[qi].res[sizeof((*qs_p)[qi].res) - 1] = '\0';
                            (*qs_p)[qi].call_addr = p2_sp[pi].call_addr;
                            (*qs_p)[qi].api_sym = p2_sp[pi].api_sym;
                            (*qs_p)[qi].detail = "sysprop";
                            (*qs_p)[qi].api_type = sysprop_kind_to_api_type(p2_sp[pi].kind);
                        }
                        upgraded = 1; break;
                    }
                }
                if (!upgraded) {
                    if ((size_t)(*qcnt_p) >= *qcap_p) {
                        size_t ncap = *qcap_p ? (*qcap_p * 2) : 64;
                        PropQuery *tmp = realloc(*qs_p, ncap * sizeof(PropQuery));
                        if (!tmp) break;
                        *qs_p = tmp; *qcap_p = ncap;
                    }
                    PropQuery nq = {0};
                    nq.name = p2_sp[pi].prop; nq.status = 2; nq.pat_idx = -1;
                    nq.call_addr = p2_sp[pi].call_addr;
                    nq.api_sym = p2_sp[pi].api_sym;
                    nq.detail = "sysprop";
                    nq.api_type = sysprop_kind_to_api_type(p2_sp[pi].kind);
                    strncpy(nq.res, p2_sp[pi].res, sizeof(nq.res) - 1);
                    (*qs_p)[(*qcnt_p)++] = nq;
                }
            }
            free(p2_sp);
        }
    }
    free(nht);
    free(tbl_idxs);
}

static char **g_files = NULL, **g_radar_pats = NULL;
static OutSink *g_elf_sinks = NULL;
static int *g_radar_strict = NULL, *g_radar_ht = NULL;
static _Atomic int *g_radar_alive = NULL;
static int g_num_files = 0, g_radar_cnt = 0, g_radar_hsize = 0;
static _Atomic int g_next_file = 0;
static int g_is_all = 0, g_is_search = 0;

static inline int is_valid_rust_str_slice(const uint8_t *s, size_t len) {
    if (len < 3 || len > 120) return 0;
    uint8_t c0 = s[0];
    if (!((c0 >= 'a' && c0 <= 'z') || c0 == '%')) return 0;
    for (size_t k = 1; k < len; k++) {
        uint8_t ch = s[k];
        if (!(isalnum(ch) || ch == '.' || ch == '_' || ch == '-' || ch == '%' || ch == '{' || ch == '}'))
            return 0;
    }
    return 1;
}

static _Atomic uint64_t g_seen_ino[INO_TABLE_SIZE];
static _Atomic uint64_t g_xso_seen_ino[INO_TABLE_SIZE];
static uint8_t *g_file_skip = NULL;
static uint64_t *g_file_size = NULL;
static int *g_elf_order = NULL;
static int g_elf_active_files = 0;
static _Atomic int g_xso_next_file = 0, g_xso_done = 0, g_elf_done = 0;

typedef struct { char *sym; char *prop; } XsoSym;
typedef struct { XsoSym *items; int cnt; int cap; } XsoBucket;
static XsoSym *g_xso_syms = NULL;
static int g_xso_cnt = 0, g_xso_cap = 0, g_xso_hsize = 0;
static int *g_xso_ht = NULL;
static XsoBucket *g_xso_buckets = NULL;

typedef struct { SyspropSym *items; int cnt; int cap; } SyspropBucket;
static int g_sysprop_cnt = 0, g_sysprop_cap = 0, g_sysprop_hsize = 0;
static int *g_sysprop_ht = NULL;
static SyspropBucket *g_sysprop_buckets = NULL;

static int lookup_sysprop_sym(const char *sym) {
    if (!g_sysprop_ht || !sym || !sym[0]) return -1;
    uint32_t h = fnv1a(sym) & (g_sysprop_hsize - 1);
    while (g_sysprop_ht[h] != -1) {
        int idx = g_sysprop_ht[h];
        if (!strcmp(g_sysprop_syms[idx].sym, sym)) return idx;
        h = (h + 1) & (g_sysprop_hsize - 1);
    }
    return -1;
}

static int classify_sysprop_stub(ElfContext *ctx, const char *sname, uint64_t st_value, uint64_t st_size,
                                 const char **out_prop, uint8_t *out_kind) {
    if (!st_value || st_size < 12 || st_size > 4096 || !sname) return 0;
    if (!strstr(sname, "sysprop") || strstr(sname, "GetProp") || strstr(sname, "__invoke") ||
        strstr(sname, "_ZTV") || strstr(sname, "_ZTI") || strstr(sname, "_ZTS")) return 0;

    // Strip trailing .cfi / .llvm / [clone suffixes for ABI parameter suffix inspection
    const char *end = sname;
    while (*end && *end != '.' && *end != ' ') end++;
    size_t slen = (size_t)(end - sname);
    if (slen < 4) return 0;

    const uint32_t *code = (const uint32_t *)resolve_vaddr_bounded(ctx, st_value, st_size < 192 ? st_size : 192);
    if (!code) return 0;
    size_t n = st_size / 4;
    if (n > 48) n = 48;

    uint8_t kind = SYSPROP_NONE;
    if (slen >= 2 && end[-2] == 'E' && end[-1] == 'b') kind = SYSPROP_ARG_BOOL;
    else if (slen >= 2 && end[-2] == 'E' && (end[-1] == 'i' || end[-1] == 'j' || end[-1] == 'l' || end[-1] == 'm')) kind = SYSPROP_ARG_INT;
    else if (slen >= 2 && end[-2] == 'E' && end[-1] == 'v') {
        int has_branch_or_call = 0;
        for (size_t k = 0; k < n; k++) {
            uint32_t inst = code[k];
            if (arm64_is_bl(inst) || arm64_is_b(inst)) {
                has_branch_or_call = 1;
                uint64_t tgt = arm64_branch26_target(inst, st_value + k * 4);
                const char *cn = get_vaddr_symbol_name(ctx, tgt);
                if (!cn) continue;
                if (strstr(cn, "8optionalIb")) { kind = SYSPROP_OPT_BOOL; break; }
                if (strstr(cn, "8optionalIi") || strstr(cn, "8optionalIj")) { kind = SYSPROP_OPT_INT32; break; }
                if (strstr(cn, "8optionalIl") || strstr(cn, "8optionalIm")) { kind = SYSPROP_OPT_INT64; break; }
            }
        }
        if (kind == SYSPROP_NONE && has_branch_or_call && st_size <= 160) {
            kind = SYSPROP_OPT_AUTO;
        }
    }
    if (kind == SYSPROP_NONE) return 0;

    // Extract property string loaded into X0 (or X1 fallback) inside the stub
    uint64_t pg[32] = {0};
    const char *found_p = NULL;
    for (size_t k = 0; k < n && !found_p; k++) {
        uint32_t inst = code[k], rd = 0;
        uint64_t va = 0;
        if (arm64_decode_adr(inst, st_value + k * 4, &rd, &va)) {
            if (rd == 0 || rd == 1) {
                const char *ps = (const char *)resolve_vaddr_bounded(ctx, va, 1);
                if (is_valid_prop_str(ctx, ps, 120)) {
                    size_t pl = strlen(ps);
                    if (pl >= 3 && is_candidate_prop_syntax(ps, pl) && !is_aidl_or_type_descriptor(ps)) found_p = ps;
                }
            }
        } else if (arm64_decode_adrp(inst, st_value + k * 4, &rd, &va)) {
            pg[rd] = va;
        } else if ((inst & 0xFFC00000u) == 0x91000000u && pg[(inst >> 5) & 0x1Fu]) {
            rd = inst & 0x1Fu;
            va = pg[(inst >> 5) & 0x1Fu] + ((inst >> 10) & 0xFFFu);
            if (rd == 0 || rd == 1) {
                const char *ps = (const char *)resolve_vaddr_bounded(ctx, va, 1);
                if (is_valid_prop_str(ctx, ps, 120)) {
                    size_t pl = strlen(ps);
                    if (pl >= 3 && is_candidate_prop_syntax(ps, pl) && !is_aidl_or_type_descriptor(ps)) found_p = ps;
                }
            }
        }
    }
    if (!found_p) return 0;
    *out_prop = found_p;
    *out_kind = kind;
    return 1;
}

static int lookup_xso_sym(const char *sym) {
    if (!g_xso_ht || !sym || !sym[0]) return -1;
    uint32_t h = fnv1a(sym) & (g_xso_hsize - 1);
    while (g_xso_ht[h] != -1) {
        int idx = g_xso_ht[h];
        if (!strcmp(g_xso_syms[idx].sym, sym)) return idx;
        h = (h + 1) & (g_xso_hsize - 1);
    }
    return -1;
}

static int cmp_elf_order_lpt(const void *a, const void *b) {
    int ia = *(const int *)a, ib = *(const int *)b;
    uint64_t sa = g_file_size[ia], sb = g_file_size[ib];
    return (sb > sa) - (sb < sa);
}

static void *collect_xso_worker(void *arg) {
    (void)arg;
    while (1) {
        int fi = atomic_fetch_add_explicit(&g_xso_next_file, 1, memory_order_relaxed);
        if (fi >= g_num_files) break;
        int fd = open(g_files[fi], O_RDONLY);
        if (fd < 0) {
            g_file_skip[fi] = 1;
            emit_progress("XSO", atomic_fetch_add_explicit(&g_xso_done, 1, memory_order_relaxed) + 1, g_num_files, 0);
            continue;
        }
        struct stat st;
        if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
            close(fd);
            g_file_skip[fi] = 1;
            emit_progress("XSO", atomic_fetch_add_explicit(&g_xso_done, 1, memory_order_relaxed) + 1, g_num_files, 0);
            continue;
        }
        g_file_size[fi] = (uint64_t)st.st_size;
        uint64_t ino_key = ((uint64_t)st.st_dev << 32) ^ (uint64_t)st.st_ino;
        if (ino_set_insert(g_xso_seen_ino, ino_key)) {
            close(fd);
            g_file_skip[fi] = 1;
            emit_progress("XSO", atomic_fetch_add_explicit(&g_xso_done, 1, memory_order_relaxed) + 1, g_num_files, 0);
            continue;
        }
        size_t size = (size_t)st.st_size;
        const uint8_t *data = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
        close(fd);
        if (data == MAP_FAILED) {
            g_file_skip[fi] = 1;
            emit_progress("XSO", atomic_fetch_add_explicit(&g_xso_done, 1, memory_order_relaxed) + 1, g_num_files, 0);
            continue;
        }
        Elf64_Ehdr *ehdr = (Elf64_Ehdr *)data;
        if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) || ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
            !is_valid_range(data, size, data + ehdr->e_phoff, (size_t)ehdr->e_phnum * sizeof(Elf64_Phdr))) {
            g_file_skip[fi] = 1;
            munmap((void *)data, size);
            emit_progress("XSO", atomic_fetch_add_explicit(&g_xso_done, 1, memory_order_relaxed) + 1, g_num_files, 0);
            continue;
        }
        Elf64_Phdr *phdr = (Elf64_Phdr *)(data + ehdr->e_phoff);
        ElfContext ctx;
        init_elf_context(&ctx, data, size, ehdr, phdr, 1);
        int has_api_or_dlsym = 0;
        if (ctx.syms && ctx.dynstr && ctx.sym_count > 0) {
            XsoBucket *b = &g_xso_buckets[fi];
            SyspropBucket *sb = g_sysprop_buckets ? &g_sysprop_buckets[fi] : NULL;
            for (size_t s = 0; s < ctx.sym_count; s++) {
                if (!is_valid_range(data, size, &ctx.syms[s], sizeof(Elf64_Sym))) break;
                const Elf64_Sym *sym = &ctx.syms[s];
                const char *sname = get_sym_name(&ctx, (uint32_t)s);
                if (sname && sname[0]) {
                    if (!has_api_or_dlsym && (get_symbol_property_api_type(sname, NULL) != API_TYPE_NONE || !strcmp(sname, "dlsym"))) {
                        has_api_or_dlsym = 1;
                    }
                }
                if (sym->st_shndx == SHN_UNDEF || sym->st_value == 0 || !sname || !sname[0]) continue;
                uint8_t stype = ELF64_ST_TYPE(sym->st_info);
                if (stype == STT_OBJECT && sym->st_size == 8) {
                    const uint64_t *pptr = (const uint64_t *)resolve_vaddr_bounded(&ctx, sym->st_value, 8);
                    if (!pptr || *pptr == 0) continue;
                    const char *pstr = (const char *)resolve_vaddr_bounded(&ctx, *pptr, 1);
                    if (!is_valid_prop_str(&ctx, pstr, 120)) continue;
                    size_t plen = strlen(pstr);
                    if (plen < 3 || !is_candidate_prop_syntax(pstr, plen) || is_aidl_or_type_descriptor(pstr)) continue;
                    if (b->cnt >= b->cap) {
                        int ncap = b->cap ? b->cap * 2 : 16;
                        XsoSym *tmp = realloc(b->items, (size_t)ncap * sizeof(XsoSym));
                        if (tmp) { b->items = tmp; b->cap = ncap; }
                    }
                    if (b->items && b->cnt < b->cap) {
                        b->items[b->cnt].sym = strdup(sname);
                        b->items[b->cnt].prop = strdup(pstr);
                        b->cnt++;
                    }
                } else if (stype == STT_FUNC && sb && sym->st_size >= 12 && sym->st_size <= 4096) {
                    const char *pstr = NULL; uint8_t kind = SYSPROP_NONE;
                    if (classify_sysprop_stub(&ctx, sname, sym->st_value, sym->st_size, &pstr, &kind)) {
                        has_api_or_dlsym = 1;
                        if (sb->cnt >= sb->cap) {
                            int ncap = sb->cap ? sb->cap * 2 : 16;
                            SyspropSym *tmp = realloc(sb->items, (size_t)ncap * sizeof(SyspropSym));
                            if (tmp) { sb->items = tmp; sb->cap = ncap; }
                        }
                        if (sb->items && sb->cnt < sb->cap) {
                            sb->items[sb->cnt].sym = strdup(sname);
                            sb->items[sb->cnt].prop = strdup(pstr);
                            sb->items[sb->cnt].kind = kind;
                            sb->cnt++;
                        }
                    }
                }
            }
        }
        if (!has_api_or_dlsym && ctx.sym_count > 0 && ctx.symtab_count == 0) {
            g_file_skip[fi] = 1;
        }
        munmap((void *)data, size);
        emit_progress("XSO", atomic_fetch_add_explicit(&g_xso_done, 1, memory_order_relaxed) + 1, g_num_files, 0);
    }
    return NULL;
}

static void collect_xso_exports(void) {
    if (g_num_files < 2) return;
    g_file_skip = calloc((size_t)g_num_files, 1);
    g_file_size = calloc((size_t)g_num_files, sizeof(uint64_t));
    g_xso_buckets = calloc((size_t)g_num_files, sizeof(XsoBucket));
    g_sysprop_buckets = calloc((size_t)g_num_files, sizeof(SyspropBucket));
    if (!g_file_skip || !g_file_size || !g_xso_buckets) {
        free(g_file_skip); g_file_skip = NULL;
        free(g_file_size); g_file_size = NULL;
        free(g_xso_buckets); g_xso_buckets = NULL;
        free(g_sysprop_buckets); g_sysprop_buckets = NULL;
        return;
    }
    atomic_store_explicit(&g_xso_next_file, 0, memory_order_relaxed);
    atomic_store_explicit(&g_xso_done, 0, memory_order_relaxed);
    memset(g_xso_seen_ino, 0, sizeof(g_xso_seen_ino));
    emit_progress("XSO", 0, g_num_files, 1);
    pthread_t th[MAX_THREADS];
    int nt = g_num_files < g_num_threads ? g_num_files : g_num_threads;
    if (nt < 1) nt = 1;
    for (int t = 0; t < nt; t++) pthread_create(&th[t], NULL, collect_xso_worker, NULL);
    for (int t = 0; t < nt; t++) pthread_join(th[t], NULL);
    emit_progress("XSO", g_num_files, g_num_files, 1);

    // O(N) hash-deduplicated merge for g_xso_syms
    int xso_est = 0;
    for (int fi = 0; fi < g_num_files; fi++) xso_est += g_xso_buckets[fi].cnt;
    if (xso_est > 0) {
        g_xso_hsize = 1;
        while (g_xso_hsize < xso_est * 4) g_xso_hsize <<= 1;
        g_xso_ht = malloc((size_t)g_xso_hsize * sizeof(int));
        g_xso_syms = malloc((size_t)xso_est * sizeof(XsoSym));
        g_xso_cap = xso_est;
        if (g_xso_ht && g_xso_syms) {
            memset(g_xso_ht, -1, (size_t)g_xso_hsize * sizeof(int));
            for (int fi = 0; fi < g_num_files; fi++) {
                XsoBucket *b = &g_xso_buckets[fi];
                for (int bi = 0; bi < b->cnt; bi++) {
                    const char *sname = b->items[bi].sym;
                    uint32_t h = fnv1a(sname) & (uint32_t)(g_xso_hsize - 1);
                    int dup = 0;
                    while (g_xso_ht[h] != -1) {
                        if (!strcmp(g_xso_syms[g_xso_ht[h]].sym, sname)) { dup = 1; break; }
                        h = (h + 1) & (uint32_t)(g_xso_hsize - 1);
                    }
                    if (dup) { free(b->items[bi].sym); free(b->items[bi].prop); continue; }
                    g_xso_syms[g_xso_cnt] = b->items[bi];
                    g_xso_ht[h] = g_xso_cnt++;
                }
                free(b->items);
            }
        } else {
            free(g_xso_ht); g_xso_ht = NULL;
            free(g_xso_syms); g_xso_syms = NULL;
            for (int fi = 0; fi < g_num_files; fi++) {
                XsoBucket *b = &g_xso_buckets[fi];
                for (int bi = 0; bi < b->cnt; bi++) { free(b->items[bi].sym); free(b->items[bi].prop); }
                free(b->items);
            }
        }
    } else {
        for (int fi = 0; fi < g_num_files; fi++) free(g_xso_buckets[fi].items);
    }
    free(g_xso_buckets);
    g_xso_buckets = NULL;

    if (g_sysprop_buckets) {
        int est = 0;
        for (int fi = 0; fi < g_num_files; fi++) est += g_sysprop_buckets[fi].cnt;
        if (est > 0) {
            g_sysprop_hsize = 1;
            while (g_sysprop_hsize < est * 4) g_sysprop_hsize <<= 1;
            g_sysprop_ht = malloc((size_t)g_sysprop_hsize * sizeof(int));
            g_sysprop_syms = malloc((size_t)est * sizeof(SyspropSym));
            g_sysprop_cap = est;
            if (g_sysprop_ht && g_sysprop_syms) {
                memset(g_sysprop_ht, -1, (size_t)g_sysprop_hsize * sizeof(int));
                for (int fi = 0; fi < g_num_files; fi++) {
                    SyspropBucket *sb = &g_sysprop_buckets[fi];
                    for (int bi = 0; bi < sb->cnt; bi++) {
                        const char *sn = sb->items[bi].sym;
                        uint32_t h = fnv1a(sn) & (uint32_t)(g_sysprop_hsize - 1);
                        int dup = 0;
                        while (g_sysprop_ht[h] != -1) {
                            if (!strcmp(g_sysprop_syms[g_sysprop_ht[h]].sym, sn)) { dup = 1; break; }
                            h = (h + 1) & (uint32_t)(g_sysprop_hsize - 1);
                        }
                        if (dup) { free(sb->items[bi].sym); free(sb->items[bi].prop); continue; }
                        g_sysprop_syms[g_sysprop_cnt] = sb->items[bi];
                        g_sysprop_ht[h] = g_sysprop_cnt++;
                    }
                    free(sb->items);
                }
            } else {
                free(g_sysprop_ht); g_sysprop_ht = NULL;
                free(g_sysprop_syms); g_sysprop_syms = NULL;
                for (int fi = 0; fi < g_num_files; fi++) {
                    SyspropBucket *sb = &g_sysprop_buckets[fi];
                    for (int bi = 0; bi < sb->cnt; bi++) { free(sb->items[bi].sym); free(sb->items[bi].prop); }
                    free(sb->items);
                }
            }
        } else {
            for (int fi = 0; fi < g_num_files; fi++) free(g_sysprop_buckets[fi].items);
        }
        free(g_sysprop_buckets);
        g_sysprop_buckets = NULL;
    }

    // LPT order: descending by file size, skipping already-ruled-out files
    g_elf_order = malloc((size_t)g_num_files * sizeof(int));
    if (g_elf_order) {
        g_elf_active_files = 0;
        for (int fi = 0; fi < g_num_files; fi++) {
            if (!g_file_skip[fi]) g_elf_order[g_elf_active_files++] = fi;
        }
        if (g_elf_active_files > 1) {
            qsort(g_elf_order, (size_t)g_elf_active_files, sizeof(int), cmp_elf_order_lpt);
        }
    }
}

static int analyze_sysprop_opt_bool(const uint32_t *insts, size_t cnt, size_t bl_idx, char *out_res, size_t out_sz) {
    uint32_t opt_mask = (1u << 0);
    int saw_tst100 = 0, saw_and100 = 0, saw_cset_eq = 0;
    uint32_t and100_reg = 31;
    int pre_w0_def = -1;
    for (size_t f = 1; f <= 12 && (bl_idx + f) < cnt; f++) {
        uint32_t ins = insts[bl_idx + f];
        if (arm64_is_ret(ins) || arm64_is_bl(ins) || arm64_is_blr(ins) || arm64_is_b(ins)) break;
        uint32_t rd = ins & 0x1Fu, rn = (ins >> 5) & 0x1Fu, rm = (ins >> 16) & 0x1Fu;
        if ((ins & 0x7FE003E0u) == 0x2A0003E0u) {
            if (rm == 31 && rd == 0 && (opt_mask & ~1u)) { pre_w0_def = 0; continue; }
            if (rm < 31 && rd < 31) {
                if (opt_mask & (1u << rm)) opt_mask |= (1u << rd);
                else opt_mask &= ~(1u << rd);
            }
            continue;
        }
        if ((ins & 0xFF80001Fu) == 0x52800000u && (opt_mask & ~1u)) {
            uint32_t imm16 = (ins >> 5) & 0xFFFFu;
            if (imm16 == 0 || imm16 == 1) pre_w0_def = (int)imm16;
            continue;
        }
        if (pre_w0_def >= 0 && (ins & 0xFFF80000u) == 0x36400000u && (opt_mask & (1u << rd))) {
            snprintf(out_res, out_sz, "%s", pre_w0_def ? "DEFAULT_TRUE" : "DEFAULT_FALSE");
            return 1;
        }
        if ((ins & 0xFFFFFC00u) == 0x12180000u && (opt_mask & (1u << rn))) {
            saw_and100 = 1; and100_reg = rd; continue;
        }
        if (saw_and100 && (ins & 0xFFE0FC00u) == 0x0A402000u && rm == and100_reg && (opt_mask & (1u << rn))) {
            snprintf(out_res, out_sz, "DEFAULT_FALSE"); return 1;
        }
        if ((ins & 0xFFFFFC1Fu) == 0x7218001Fu && (opt_mask & (1u << rn))) {
            saw_tst100 = 1; continue;
        }
        if (saw_tst100 && (ins & 0xFFFFFFE0u) == 0x1A9F17E0u) {
            saw_cset_eq = 1; continue;
        }
        if (saw_cset_eq && (ins & 0xFFE0FC00u) == 0x2A000000u &&
            ((opt_mask & (1u << rn)) || (opt_mask & (1u << rm)))) {
            snprintf(out_res, out_sz, "DEFAULT_TRUE"); return 1;
        }
        if (saw_tst100 && (ins & 0x7FE00C00u) == 0x1A800000u) {
            uint32_t cond = (ins >> 12) & 0xFu;
            if ((cond == 0x1u && rm == 31) || (cond == 0x0u && rn == 31)) {
                snprintf(out_res, out_sz, "DEFAULT_FALSE"); return 1;
            }
        }
        if (saw_tst100 && (ins & 0x7FE00C00u) == 0x1A800400u) {
            uint32_t cond = (ins >> 12) & 0xFu;
            if (cond == 0x1u && rm == 31) {
                snprintf(out_res, out_sz, "DEFAULT_TRUE"); return 1;
            }
        }
    }
    return 0;
}

static int analyze_sysprop_opt_int(ElfContext *ctx, const uint32_t *insts, size_t cnt, uint64_t seg_v,
                                   size_t bl_idx, uint8_t kind, char *out_res, size_t out_sz) {
    int64_t cval[32] = {0}; int chas[32] = {0}; uint64_t pg[32] = {0};
    size_t pre_s = (bl_idx >= 12) ? bl_idx - 12 : 0;
    for (size_t k = pre_s; k < bl_idx; k++) {
        uint32_t ins = insts[k], rd = ins & 0x1Fu, ird = 0; int64_t iv = 0;
        if (arm64_is_ret(ins) || arm64_is_bl(ins)) {
            for (int r = 0; r <= 18; r++) { chas[r] = 0; pg[r] = 0; }
            continue;
        }
        if (arm64_decode_imm_load(ins, cval[rd], chas[rd], &ird, &iv)) { chas[ird] = 1; cval[ird] = iv; }
    }
    for (int r = 0; r <= 18; r++) { chas[r] = 0; pg[r] = 0; }
    int saw_tst = 0;
    for (size_t f = 1; f <= 14 && (bl_idx + f) < cnt; f++) {
        uint32_t ins = insts[bl_idx + f], rd = ins & 0x1Fu, rn = (ins >> 5) & 0x1Fu, rm = (ins >> 16) & 0x1Fu;
        if (arm64_is_ret(ins) || arm64_is_bl(ins) || arm64_is_blr(ins) || arm64_is_b(ins)) break;
        uint32_t ard = 0; uint64_t apg = 0;
        if (arm64_decode_adrp(ins, seg_v + (bl_idx + f) * 4, &ard, &apg) && ard < 31) { pg[ard] = apg; continue; }
        if ((ins & 0xFFC00000u) == 0xB9400000u && pg[rn] && rd < 31) {
            int32_t gv = 0;
            if (read_elf_init_int32(ctx, pg[rn] + (((uint64_t)((ins >> 10) & 0xFFFu)) << 2), &gv)) {
                chas[rd] = 1; cval[rd] = (int64_t)gv;
            }
            continue;
        }
        uint32_t ird = 0; int64_t iv = 0;
        if (arm64_decode_imm_load(ins, cval[rd], chas[rd], &ird, &iv)) { chas[ird] = 1; cval[ird] = iv; continue; }
        if (kind == SYSPROP_OPT_INT32 && (ins & 0xFFFFFC1Fu) == 0xF260001Fu && rn == 0) { saw_tst = 1; continue; }
        if (kind == SYSPROP_OPT_INT64 && (ins & 0xFFFFFC1Fu) == 0x7200001Fu && rn == 1) { saw_tst = 1; continue; }
        if (saw_tst && (ins & 0x7FE00C00u) == 0x1A800000u) {
            uint32_t cond = (ins >> 12) & 0xFu;
            if (cond == 0x1u && rn == 0 && (rm == 31 || chas[rm])) {
                snprintf(out_res, out_sz, "DEFAULT_INT: %lld", (long long)(rm == 31 ? 0 : cval[rm])); return 1;
            }
            if (cond == 0x0u && rm == 0 && (rn == 31 || chas[rn])) {
                snprintf(out_res, out_sz, "DEFAULT_INT: %lld", (long long)(rn == 31 ? 0 : cval[rn])); return 1;
            }
        }
        if (saw_tst && (ins & 0x7FE00C00u) == 0x1A800400u && ((ins >> 12) & 0xFu) == 0x1u && rn == 0 && rm == 31) {
            snprintf(out_res, out_sz, "DEFAULT_INT: 1"); return 1;
        }
        if (saw_tst && (ins & 0x7FE00C00u) == 0x5A800000u && ((ins >> 12) & 0xFu) == 0x1u && rn == 0 && rm == 31) {
            snprintf(out_res, out_sz, "DEFAULT_INT: -1"); return 1;
        }
    }
    return 0;
}

static int analyze_sysprop_call_site(ElfContext *ctx, const uint32_t *insts, size_t cnt, uint64_t seg_v,
                                     size_t bl_idx, uint8_t kind, char *out_res, size_t out_sz) {
    if (kind == SYSPROP_ARG_BOOL || kind == SYSPROP_ARG_INT) {
        int64_t val = 0; int has_val = 0;
        for (size_t b = 1; b <= 12 && bl_idx >= b; b++) {
            uint32_t pi = insts[bl_idx - b];
            if (arm64_is_ret(pi) || arm64_is_bl(pi) || arm64_is_blr(pi) || arm64_is_b(pi)) break;
            uint32_t ird = 0; int64_t iv = 0;
            if ((pi & 0x1Fu) == 0 && arm64_decode_imm_load(pi, 0, 0, &ird, &iv)) {
                val = iv; has_val = 1; break;
            }
            uint32_t w1 = 31, w2 = 31;
            if (instruction_writes_reg(pi, &w1, &w2) && (w1 == 0 || w2 == 0)) break;
        }
        if (!has_val) return 0;
        if (kind == SYSPROP_ARG_BOOL) snprintf(out_res, out_sz, "%s", val ? "DEFAULT_TRUE" : "DEFAULT_FALSE");
        else {
            if (val == 2147483647LL || val == -2147483648LL) return 0;
            snprintf(out_res, out_sz, "DEFAULT_INT: %lld", (long long)val);
        }
        return 1;
    }
    if (kind == SYSPROP_OPT_BOOL) return analyze_sysprop_opt_bool(insts, cnt, bl_idx, out_res, out_sz);
    if (kind == SYSPROP_OPT_INT32 || kind == SYSPROP_OPT_INT64) return analyze_sysprop_opt_int(ctx, insts, cnt, seg_v, bl_idx, kind, out_res, out_sz);
    if (kind == SYSPROP_OPT_AUTO) {
        if (analyze_sysprop_opt_bool(insts, cnt, bl_idx, out_res, out_sz)) return 1;
        if (analyze_sysprop_opt_int(ctx, insts, cnt, seg_v, bl_idx, SYSPROP_OPT_INT32, out_res, out_sz)) return 1;
        if (analyze_sysprop_opt_int(ctx, insts, cnt, seg_v, bl_idx, SYSPROP_OPT_INT64, out_res, out_sz)) return 1;
    }
    return 0;
}

static void elf_resolve_sysprop_plt(ElfContext *ctx, size_t start_idx) {
    if (!ctx->sysprops || ctx->sysprops_cnt <= start_idx || !ctx->plt_start || !ctx->plt_end) return;
    int need = 0;
    for (size_t si = start_idx; si < ctx->sysprops_cnt; si++) {
        if (ctx->sysprops[si].call_vaddr == 0 && ctx->sysprops[si].got_off != 0) { need = 1; break; }
    }
    if (!need) return;

    for (int p = 0; p < ctx->ehdr->e_phnum; p++) {
        if (ctx->phdr[p].p_type != PT_LOAD || !(ctx->phdr[p].p_flags & PF_X) || ctx->phdr[p].p_offset >= ctx->size) continue;
        if (ctx->plt_start < ctx->phdr[p].p_vaddr || ctx->plt_start >= ctx->phdr[p].p_vaddr + ctx->phdr[p].p_filesz) continue;
        uint64_t end_va = ctx->plt_end;
        uint64_t seg_end = ctx->phdr[p].p_vaddr + ctx->phdr[p].p_filesz;
        if (end_va > seg_end) end_va = seg_end;
        for (uint64_t va = ctx->plt_start; va + 8 <= end_va; va += 4) {
            const uint32_t *code = (const uint32_t *)resolve_vaddr_bounded(ctx, va, 8);
            if (!code) break;
            uint32_t rd1 = 0; uint64_t pg = 0;
            if (!arm64_decode_adrp(code[0], va, &rd1, &pg)) continue;
            if ((code[1] & 0xFFC00000u) != 0xF9400000u || rd1 != ((code[1] >> 5) & 0x1Fu)) continue;
            uint64_t got = pg + (((code[1] >> 10) & 0xFFFu) << 3);
            for (size_t si = start_idx; si < ctx->sysprops_cnt; si++) {
                if (ctx->sysprops[si].call_vaddr == 0 && ctx->sysprops[si].got_off == got) {
                    uint64_t entry_va = va;
                    if (entry_va >= ctx->plt_start + 4) {
                        const uint32_t *prev = (const uint32_t *)resolve_vaddr_bounded(ctx, entry_va - 4, 4);
                        if (prev && (*prev == 0xD503245Fu || *prev == 0xD50324DFu || *prev == 0xD503249Fu)) {
                            entry_va -= 4;
                        }
                    }
                    ctx->sysprops[si].call_vaddr = entry_va;
                    break;
                }
            }
        }
    }
}

typedef struct {
    ElfContext *ctx;
    PropQuery **qs_p;
    size_t *qcap_p;
    int *qcnt_p;
    int *active_p;
} XsoGotCtx;

static void xso_got_query_insert(XsoGotCtx *xc, uint64_t gv, const char *sname) {
    if (!sname) return;
    int xi = lookup_xso_sym(sname);
    if (xi < 0) return;
    const char *pstr = g_xso_syms[xi].prop;
    if (!prop_passes_filters(pstr)) return;
    if ((size_t)(*xc->qcnt_p) >= *xc->qcap_p) {
        size_t ncap = *xc->qcap_p ? (*xc->qcap_p * 2) : 64;
        PropQuery *tmp = realloc(*xc->qs_p, ncap * sizeof(PropQuery));
        if (!tmp) return;
        *xc->qs_p = tmp; *xc->qcap_p = ncap;
    }
    (*xc->qs_p)[*xc->qcnt_p] = (PropQuery){ .name = pstr, .vaddr = gv, .page = gv & ~0xFFFULL, .offset = (uint32_t)(gv & 0xFFFULL), .status = 1, .pat_idx = -1, .res = "NOT_A_PROPERTY", .is_got_ptr = 1 };
    (*xc->qcnt_p)++; (*xc->active_p)++;
}

static void aps2_xso_got_cb(uint64_t off, uint64_t info, int64_t addend, void *ud) {
    (void)addend;
    XsoGotCtx *xc = (XsoGotCtx *)ud;
    uint32_t rtype = (uint32_t)(info & 0xFFFFFFFFULL);
    if (rtype != 1025 && rtype != 1024) return;
    uint32_t sidx = (uint32_t)(info >> 32);
    if (!sidx) return;
    xso_got_query_insert(xc, off, get_sym_name(xc->ctx, sidx));
}

static void add_xso_got_queries(ElfContext *ctx, PropQuery **qs_p, size_t *qcap_p, int *qcnt_p, int *active_p) {
    if (g_xso_cnt <= 0 || !g_xso_ht || !ctx->has_property_api || !ctx->syms || !ctx->dynstr) return;
    XsoGotCtx xc = { ctx, qs_p, qcap_p, qcnt_p, active_p };
    if (ctx->got_ht) {
        size_t hsz = ctx->got_ht_mask + 1;
        for (size_t i = 0; i < hsz; i++) {
            const ElfGotSlot *sl = &ctx->got_ht[i];
            if (sl->got_off && sl->is_got_data && sl->sym_name) {
                xso_got_query_insert(&xc, sl->got_off, sl->sym_name);
            }
        }
        return;
    }
    if (ctx->relas_dyn) {
        for (size_t r = 0; r < ctx->count_dyn; r++) {
            if (!is_valid_range(ctx->data, ctx->size, &ctx->relas_dyn[r], sizeof(Elf64_Rela))) break;
            uint32_t rtype = ELF64_R_TYPE(ctx->relas_dyn[r].r_info);
            if (rtype != 1025 && rtype != 1024) continue;
            uint32_t sidx = ELF64_R_SYM(ctx->relas_dyn[r].r_info);
            if (!sidx) continue;
            xso_got_query_insert(&xc, ctx->relas_dyn[r].r_offset, get_sym_name(ctx, sidx));
        }
    }
    if (ctx->android_rela && ctx->android_rela_sz >= 6) {
        elf_foreach_android_rela(ctx, aps2_xso_got_cb, &xc);
    }
}

static void *mt_worker(void *arg) {
    int is_radar = (int)(intptr_t)arg;
    int total_work = (!is_radar && g_elf_order) ? g_elf_active_files : g_num_files;
    while (1) {
        int pos = atomic_fetch_add_explicit(&g_next_file, 1, memory_order_relaxed);
        if (pos >= total_work) break;
        int idx = (!is_radar && g_elf_order) ? g_elf_order[pos] : pos;
        if (!is_radar && g_file_skip && g_file_skip[idx]) {
            emit_progress("ELF", atomic_fetch_add_explicit(&g_elf_done, 1, memory_order_relaxed) + 1, total_work, 0);
            continue;
        }
        const char *path = g_files[idx];
        int fd = open(path, O_RDONLY);
        if (fd < 0) {
            if (!is_radar) {
                if (g_stats_mode) atomic_fetch_add_explicit(&g_stats.elf_skipped, 1, memory_order_relaxed);
                emit_progress("ELF", atomic_fetch_add_explicit(&g_elf_done, 1, memory_order_relaxed) + 1, total_work, 0);
            }
            continue;
        }
        struct stat st;
        if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
            close(fd);
            if (!is_radar) {
                if (g_stats_mode) atomic_fetch_add_explicit(&g_stats.elf_skipped, 1, memory_order_relaxed);
                emit_progress("ELF", atomic_fetch_add_explicit(&g_elf_done, 1, memory_order_relaxed) + 1, total_work, 0);
            }
            continue;
        }
        uint64_t ino_key = ((uint64_t)st.st_dev << 32) ^ (uint64_t)st.st_ino;
        if (ino_set_insert(g_seen_ino, ino_key)) {
            close(fd);
            if (!is_radar) {
                if (g_stats_mode) atomic_fetch_add_explicit(&g_stats.elf_skipped, 1, memory_order_relaxed);
                emit_progress("ELF", atomic_fetch_add_explicit(&g_elf_done, 1, memory_order_relaxed) + 1, total_work, 0);
            }
            continue;
        }
        size_t size = (size_t)st.st_size;
        const uint8_t *data = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
        close(fd);
        if (data == MAP_FAILED) {
            if (!is_radar) {
                if (g_stats_mode) atomic_fetch_add_explicit(&g_stats.elf_skipped, 1, memory_order_relaxed);
                emit_progress("ELF", atomic_fetch_add_explicit(&g_elf_done, 1, memory_order_relaxed) + 1, total_work, 0);
            }
            continue;
        }
        Elf64_Ehdr *ehdr = (Elf64_Ehdr *)data;
        if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) || ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
            !is_valid_range(data, size, data + ehdr->e_phoff, (size_t)ehdr->e_phnum * sizeof(Elf64_Phdr))) {
            if (is_radar && !memcmp(ehdr->e_ident, ELFMAG, SELFMAG)) {
                size_t i = 0;
                while (i < size) {
                    if (!isprint(data[i])) { i++; continue; }
                    size_t start = i;
                    while (i < size && isprint(data[i])) i++;
                    size_t l = i - start;
                    if (i < size && data[i] == '\0' && l >= 4 && l <= 120) {
                        const char *s = (const char *)(data + start);
                        uint32_t h = fnv1a(s) & (g_radar_hsize - 1);
                        while (g_radar_ht[h] != -1) {
                            int pidx = g_radar_ht[h];
                            if (!g_radar_strict[pidx] && !strcmp(g_radar_pats[pidx], s)) {
                                atomic_store_explicit(&g_radar_alive[pidx], 1, memory_order_relaxed);
                                break;
                            }
                            h = (h + 1) & (g_radar_hsize - 1);
                        }
                    }
                    i++;
                }
            }
            munmap((void*)data, size);
            if (!is_radar) {
                if (g_stats_mode) atomic_fetch_add_explicit(&g_stats.elf_skipped, 1, memory_order_relaxed);
                emit_progress("ELF", atomic_fetch_add_explicit(&g_elf_done, 1, memory_order_relaxed) + 1, total_work, 0);
            }
            continue;
        }
        Elf64_Phdr *phdr = (Elf64_Phdr *)(data + ehdr->e_phoff);
        ElfContext ctx;
        init_elf_context(&ctx, data, size, ehdr, phdr, 0);
        if (!is_radar && !ctx.has_property_api && !ctx.dlsym_got && ctx.sym_count > 0) {
            free_elf_context(&ctx);
            munmap((void*)data, size);
            if (g_stats_mode) atomic_fetch_add_explicit(&g_stats.elf_skipped, 1, memory_order_relaxed);
            emit_progress("ELF", atomic_fetch_add_explicit(&g_elf_done, 1, memory_order_relaxed) + 1, total_work, 0);
            continue;
        }
        if (!is_radar && g_stats_mode) atomic_fetch_add_explicit(&g_stats.elf_scanned, 1, memory_order_relaxed);
        int has_ro_seg = 0;
        for (int p = 0; p < ehdr->e_phnum; p++) {
            if (phdr[p].p_type == PT_LOAD && !(phdr[p].p_flags & PF_X) && !(phdr[p].p_flags & PF_W)) {
                has_ro_seg = 1; break;
            }
        }
        size_t qcap = 256; int qcnt = 0, active = 0;
        PropQuery *qs = calloc(qcap, sizeof(PropQuery));
        for (int p = 0; p < ehdr->e_phnum && qs; p++) {
            if (phdr[p].p_type != PT_LOAD || (has_ro_seg && (phdr[p].p_flags & PF_X)) || phdr[p].p_offset >= size) continue;
            size_t slen = phdr[p].p_filesz; if (phdr[p].p_offset + slen > size) slen = size - phdr[p].p_offset;
            const uint8_t *seg = data + phdr[p].p_offset;
            size_t start = 0;
            while (start < slen) {
                uint8_t c0 = seg[start];
                if (c0 == '\0') { start++; continue; }
                const uint8_t *nul = memchr(seg + start, '\0', slen - start);
                if (!nul) break;
                size_t l = (size_t)(nul - (seg + start));
                int clean_str = (l >= 3 && l <= 120 && ((c0 >= 'a' && c0 <= 'z') || (is_radar && c0 == '%')));
                if (clean_str) {
                    for (size_t k = 1; k < l; k++) {
                        uint8_t ch = seg[start + k];
                        if (!(isalnum(ch) || ch == '.' || ch == '_' || ch == '-' || (is_radar && (ch == '%' || ch == '{' || ch == '}')))) {
                            clean_str = 0; break;
                        }
                    }
                }
                if (!clean_str) {
                    if (is_radar) {
                        const uint8_t *cur_p = seg + start;
                        while (cur_p < nul) {
                            while (cur_p < nul && !(isalnum(*cur_p) || *cur_p == '.' || *cur_p == '_' || *cur_p == '-' || *cur_p == '%' || *cur_p == '{' || *cur_p == '}')) cur_p++;
                            const uint8_t *tok_s = cur_p;
                            while (cur_p < nul && (isalnum(*cur_p) || *cur_p == '.' || *cur_p == '_' || *cur_p == '-' || *cur_p == '%' || *cur_p == '{' || *cur_p == '}')) cur_p++;
                            if (tok_s < cur_p) {
                                size_t tl = (size_t)(cur_p - tok_s);
                                if (is_valid_rust_str_slice(tok_s, tl)) {
                                    uint32_t h = fnv1a_len((const char *)tok_s, tl) & (g_radar_hsize - 1);
                                    while (g_radar_ht[h] != -1) {
                                        int pidx = g_radar_ht[h];
                                        if (!strncmp(g_radar_pats[pidx], (const char *)tok_s, tl) && g_radar_pats[pidx][tl] == '\0') {
                                            if (!g_radar_strict[pidx] && !is_aidl_or_type_descriptor(g_radar_pats[pidx])) {
                                                atomic_store_explicit(&g_radar_alive[pidx], 1, memory_order_relaxed);
                                            } else if (!atomic_load_explicit(&g_radar_alive[pidx], memory_order_relaxed) && !is_aidl_or_type_descriptor(g_radar_pats[pidx])) {
                                                if ((size_t)qcnt >= qcap) {
                                                    size_t ncap = qcap * 2;
                                                    PropQuery *tmp = realloc(qs, ncap * sizeof(PropQuery));
                                                    if (!tmp) break;
                                                    qs = tmp; qcap = ncap;
                                                }
                                                uint64_t v = file_offset_to_vaddr(ehdr, phdr, phdr[p].p_offset + (size_t)(tok_s - seg));
                                                qs[qcnt] = (PropQuery){ .name = g_radar_pats[pidx], .vaddr = v, .page = v & ~0xFFFULL, .offset = (uint32_t)(v & 0xFFFULL), .status = 1, .pat_idx = pidx, .res = "NOT_A_PROPERTY" };
                                                qcnt++; active++;
                                            }
                                            break;
                                        }
                                        h = (h + 1) & (g_radar_hsize - 1);
                                    }
                                }
                            }
                        }
                    }
                    const uint8_t *tp = nul - 1;
                    while (tp >= seg + start && (isalnum(*tp) || *tp == '.' || *tp == '_' || *tp == '-' || (is_radar && (*tp == '%' || *tp == '{' || *tp == '}')))) tp--;
                    tp++;
                    if (tp >= seg + start && tp < nul) {
                        size_t tl = (size_t)(nul - tp);
                        uint8_t tc = *tp;
                        if (tl >= 3 && tl <= 91 && ((tc >= 'a' && tc <= 'z') || (is_radar && tc == '%'))) {
                            start = (size_t)(tp - seg); c0 = tc; l = tl; clean_str = 1;
                        }
                    }
                }
                if (clean_str && l >= 3 && l <= 120 && ((c0 >= 'a' && c0 <= 'z') || (is_radar && c0 == '%'))) {
                    const char *s = (const char *)(seg + start);
                    if (is_radar) {
                        uint32_t h = fnv1a(s) & (g_radar_hsize - 1);
                        while (g_radar_ht[h] != -1) {
                            int pidx = g_radar_ht[h];
                            if (!strcmp(g_radar_pats[pidx], s)) {
                                if (!g_radar_strict[pidx] && !is_aidl_or_type_descriptor(s)) {
                                    atomic_store_explicit(&g_radar_alive[pidx], 1, memory_order_relaxed);
                                } else if (!atomic_load_explicit(&g_radar_alive[pidx], memory_order_relaxed) && !is_aidl_or_type_descriptor(s)) {
                                    if ((size_t)qcnt >= qcap) {
                                        size_t ncap = qcap * 2;
                                        PropQuery *tmp = realloc(qs, ncap * sizeof(PropQuery));
                                        if (!tmp) break;
                                        qs = tmp; qcap = ncap;
                                    }
                                    uint64_t v = file_offset_to_vaddr(ehdr, phdr, phdr[p].p_offset + start);
                                    qs[qcnt] = (PropQuery){ .name = s, .vaddr = v, .page = v & ~0xFFFULL, .offset = (uint32_t)(v & 0xFFFULL), .status = 1, .pat_idx = pidx, .res = "NOT_A_PROPERTY" };
                                    qcnt++; active++;
                                }
                                break;
                            }
                            h = (h + 1) & (g_radar_hsize - 1);
                        }
                    } else if (is_candidate_prop_syntax(s, l) && prop_passes_filters(s)) {
                        if ((size_t)qcnt >= qcap) {
                            size_t ncap = qcap * 2;
                            PropQuery *tmp = realloc(qs, ncap * sizeof(PropQuery));
                            if (!tmp) break;
                            qs = tmp; qcap = ncap;
                        }
                        uint64_t v = file_offset_to_vaddr(ehdr, phdr, phdr[p].p_offset + start);
                        int aidl = is_aidl_or_type_descriptor(s);
                        qs[qcnt] = (PropQuery){ .name = s, .vaddr = v, .page = v & ~0xFFFULL, .offset = (uint32_t)(v & 0xFFFULL), .status = aidl ? 2 : 1, .pat_idx = -1, .res = "NOT_A_PROPERTY" };
                        if (!aidl) active++;
                        qcnt++;
                    }
                }
                start = (size_t)(nul - seg) + 1;
            }
        }
        if (!is_radar && qs) {
            add_xso_got_queries(&ctx, &qs, &qcap, &qcnt, &active);
        }
        if (qs && (active > 0 || (!is_radar && ctx.sysprops_cnt > 0))) {
            elf_build_core_indexes(&ctx);
            execute_queries(&ctx, &qs, &qcap, &qcnt, active, !is_radar);
        }
        if (qcnt > 0) {
            if (is_radar) {
                for (int m = 0; m < qcnt; m++) if (qs[m].status == 2) atomic_store_explicit(&g_radar_alive[qs[m].pat_idx], 1, memory_order_relaxed);
            } else {
                OutSink *sink = &g_elf_sinks[idx];
                if (g_dedup_mode == DEDUP_NONE) sink->fp = open_memstream(&sink->buf, &sink->bsz);
                if (g_dedup_mode != DEDUP_NONE || sink->fp) {
                    for (int m = 0; m < qcnt; m++) {
                        if ((g_is_all || g_is_search) && (qs[m].status != 2 || !strcmp(qs[m].res, "NOT_A_PROPERTY"))) continue;
                        uint8_t vid = VERDICT_OTHER;
                        const char *vstr = NULL;
                        char def_buf[256];
                        parse_raw_verdict(qs[m].res, &vid, &vstr, def_buf, sizeof(def_buf));
                        ScanRecordView rv = {
                            .kind = REC_KIND_ELF,
                            .verdict_id = vid,
                            .val_type = infer_elf_value_type(vid, qs[m].api_type),
                            .prop = qs[m].name,
                            .verdict_str = vstr,
                            .def_val = def_buf,
                            .source = path,
                            .symbol = qs[m].api_sym,
                            .detail = qs[m].detail,
                            .addr = qs[m].call_addr
                        };
                        emit_scan_record(sink, &rv);
                    }
                    if (sink->fp) { fclose(sink->fp); sink->fp = NULL; }
                }
            }
        }
        free_elf_context(&ctx);
        free(qs); munmap((void*)data, size);
        if (!is_radar) emit_progress("ELF", atomic_fetch_add_explicit(&g_elf_done, 1, memory_order_relaxed) + 1, total_work, 0);
    }
    return NULL;
}

// ============================================================================
// Нативный многопоточный декодер байткода Dalvik (.dex внутри .jar / .apk)
// ============================================================================
enum DexPropApi {
    DEX_API_NONE = 0,
    DEX_API_BOOL,
    DEX_API_INT,
    DEX_API_LONG,
    DEX_API_STR1,
    DEX_API_STR2,
    DEX_API_FLOAT,
    DEX_API_SET,
    DEX_API_PERF,
    DEX_API_DC_BOOL,
    DEX_API_DC_INT,
    DEX_API_DC_LONG,
    DEX_API_DC_STR,
    DEX_API_DC_FLOAT,
    DEX_API_DC_PROP1
};

typedef struct {
    const char *path;
    uint64_t size;
    OutSink sink;
} DexFileJob;

static DexFileJob *g_dex_jobs = NULL;
static int *g_dex_order = NULL;
static int g_dex_job_cnt = 0;
static _Atomic int g_next_dex_task = 0, g_dex_done = 0;

static inline uint32_t read_uleb128(const uint8_t **p, const uint8_t *end) {
    const uint8_t *ptr = *p;
    uint32_t res = 0; int shift = 0;
    while (ptr < end) {
        uint8_t b = *ptr++;
        res |= (uint32_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) break;
        shift += 7;
    }
    *p = ptr;
    return res;
}

static const char *dex_get_str(const uint8_t *dex, size_t dex_sz, const uint32_t *str_ids, uint32_t str_cnt, uint32_t idx, size_t *out_len) {
    if (idx >= str_cnt) return NULL;
    uint32_t off = str_ids[idx];
    if (off >= dex_sz) return NULL;
    const uint8_t *p = dex + off, *end = dex + dex_sz;
    uint32_t u16_len = read_uleb128(&p, end);
    (void)u16_len;
    if (p >= end) return NULL;
    const uint8_t *nul = memchr(p, '\0', (size_t)(end - p));
    if (!nul) return NULL;
    if (out_len) *out_len = (size_t)(nul - p);
    return (const char *)p;
}

static inline int is_dex_token_str(const char *s, size_t len) {
    if (!s || len < 2 || len > 91) return 0;
    if (!isalnum((unsigned char)s[0]) || !isalnum((unsigned char)s[len - 1])) return 0;
    for (size_t i = 0; i < len; i++) {
        char ch = s[i];
        if (!(isalnum((unsigned char)ch) || ch == '.' || ch == '_' || ch == '-' || ch == '/')) return 0;
    }
    return 1;
}

static int is_dex_prop_cand(const char *s, size_t len) {
    if (!is_candidate_prop_syntax(s, len)) return 0;
    return 1;
}

static int32_t dex_find_str_bsearch(const uint8_t *dex, size_t dex_sz, const uint32_t *str_ids, uint32_t str_cnt, const char *target) {
    int32_t low = 0, high = (int32_t)str_cnt - 1;
    while (low <= high) {
        int32_t mid = low + (high - low) / 2;
        const char *s = dex_get_str(dex, dex_sz, str_ids, str_cnt, (uint32_t)mid, NULL);
        if (!s) return -1;
        int cmp = strcmp(target, s);
        if (cmp == 0) return mid;
        if (cmp < 0) high = mid - 1;
        else low = mid + 1;
    }
    return -1;
}

static int is_valid_dc_namespace(const char *s, size_t len) {
    if (!s || len < 2 || len > 32) return 0;
    if (s[0] < 'a' || s[0] > 'z') return 0;
    char last = s[len - 1];
    if (!((last >= 'a' && last <= 'z') || (last >= '0' && last <= '9'))) return 0;
    int underscores = 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == '_') {
            if (i + 1 < len && s[i + 1] == '_') return 0; // "__" marks feature flag names
            underscores++;
        } else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) {
            return 0;
        }
    }
    if (underscores > 3) return 0;
    static const char *const kFlagSuffixes[] = {
        "_enabled", "_disabled", "_secs", "_ms", "_millis", "_seconds",
        "_timeout", "_threshold", "_url", "_count", "_size", "_limit",
        "_list", "_hex", "_version", "_idle", "_type", "_sources", "_window",
        NULL
    };
    for (int i = 0; kFlagSuffixes[i] != NULL; i++) {
        size_t sl = strlen(kFlagSuffixes[i]);
        if (len > sl && !strcmp(s + len - sl, kFlagSuffixes[i])) return 0;
    }
    return 1;
}

static int dex_proto_has_type_substr(const uint8_t *dex, size_t dex_sz, const uint32_t *str_ids, uint32_t str_cnt,
                                     const uint32_t *type_ids, uint32_t type_cnt, uint32_t proto_off, uint32_t proto_cnt,
                                     uint16_t p_idx, const char *needle) {
    if (p_idx >= proto_cnt) return 0;
    const uint32_t *pr = (const uint32_t *)(dex + proto_off + p_idx * 12);
    uint32_t param_off = pr[2];
    if (!param_off || (uint64_t)param_off + 6 > dex_sz) return 0;
    uint32_t p_cnt = *(const uint32_t *)(dex + param_off);
    if (p_cnt == 0 || p_cnt > 16 || (uint64_t)param_off + 4 + p_cnt * 2 > dex_sz) return 0;
    const uint16_t *ptypes = (const uint16_t *)(dex + param_off + 4);
    for (uint32_t i = 0; i < p_cnt; i++) {
        if (ptypes[i] >= type_cnt) continue;
        const char *td = dex_get_str(dex, dex_sz, str_ids, str_cnt, type_ids[ptypes[i]], NULL);
        if (td && strstr(td, needle)) return 1;
    }
    return 0;
}

static int dex_is_pure_prop_wrapper_proto(const uint8_t *dex, size_t dex_sz, const uint32_t *str_ids, uint32_t str_cnt,
                                          const uint32_t *type_ids, uint32_t type_cnt, uint32_t proto_off, uint32_t proto_cnt,
                                          uint16_t p_idx, int32_t str_type_idx) {
    if (p_idx >= proto_cnt) return 0;
    const uint32_t *pr = (const uint32_t *)(dex + proto_off + p_idx * 12);
    uint32_t param_off = pr[2];
    if (!param_off || (uint64_t)param_off + 6 > dex_sz) return 0;
    uint32_t p_cnt = *(const uint32_t *)(dex + param_off);
    if (p_cnt < 1 || p_cnt > 4 || (uint64_t)param_off + 4 + p_cnt * 2 > dex_sz) return 0;
    const uint16_t *ptypes = (const uint16_t *)(dex + param_off + 4);
    for (uint32_t i = 0; i < p_cnt; i++) {
        if (ptypes[i] >= type_cnt) return 0;
        if (str_type_idx >= 0 && ptypes[i] == (uint16_t)str_type_idx) continue;
        const char *td = dex_get_str(dex, dex_sz, str_ids, str_cnt, type_ids[ptypes[i]], NULL);
        if (!td || strlen(td) != 1) return 0;
        if (!strchr("ZBCSIJFD", td[0])) return 0;
    }
    return 1;
}

static uint8_t dex_proto_to_wrap_api(const uint8_t *dex, size_t dex_sz, const uint32_t *str_ids, uint32_t str_cnt,
                                     uint32_t proto_off, uint32_t proto_cnt, uint16_t p_idx, int32_t str_type_idx, int is_dc) {
    if (p_idx >= proto_cnt) return DEX_API_NONE;
    const uint32_t *pr = (const uint32_t *)(dex + proto_off + p_idx * 12);
    uint32_t sh_idx = pr[0], ret_type = pr[1], param_off = pr[2];
    if (!param_off || (uint64_t)param_off + 6 > dex_sz) return DEX_API_NONE;
    uint32_t p_cnt = *(const uint32_t *)(dex + param_off);
    if (p_cnt < 1 || p_cnt > 6 || (uint64_t)param_off + 4 + p_cnt * 2 > dex_sz) return DEX_API_NONE;
    const uint16_t *ptypes = (const uint16_t *)(dex + param_off + 4);
    if (str_type_idx >= 0) {
        int has_s = 0;
        for (uint32_t i = 0; i < p_cnt; i++) {
            if (ptypes[i] == (uint16_t)str_type_idx) { has_s = 1; break; }
        }
        if (!has_s) return DEX_API_NONE;
    }
    const char *sh = dex_get_str(dex, dex_sz, str_ids, str_cnt, sh_idx, NULL);
    if (!sh || !sh[0]) return DEX_API_NONE;
    if (is_dc) {
        if (p_cnt == 1 || (p_cnt == 2 && ptypes[1] != (uint16_t)str_type_idx)) return DEX_API_DC_PROP1;
        if (sh[0] == 'Z') return DEX_API_DC_BOOL;
        if (sh[0] == 'I') return DEX_API_DC_INT;
        if (sh[0] == 'J') return DEX_API_DC_LONG;
        if (sh[0] == 'F') return DEX_API_DC_FLOAT;
        if (sh[0] == 'L') return DEX_API_DC_STR;
        return DEX_API_NONE;
    }
    if (sh[0] == 'Z' && (p_cnt >= 1 && p_cnt <= 4)) return DEX_API_BOOL;
    if (sh[0] == 'I' && (p_cnt >= 1 && p_cnt <= 4)) return DEX_API_INT;
    if (sh[0] == 'J' && (p_cnt >= 1 && p_cnt <= 4)) return DEX_API_LONG;
    if (sh[0] == 'F' && (p_cnt >= 1 && p_cnt <= 4)) return DEX_API_FLOAT;
    if (sh[0] == 'L' && (str_type_idx < 0 || ret_type == (uint32_t)str_type_idx)) {
        if (p_cnt == 1) return DEX_API_STR1;
        if (p_cnt >= 2 && p_cnt <= 4) return DEX_API_STR2;
    }
    if (!strcmp(sh, "VLL")) return DEX_API_SET;
    return DEX_API_NONE;
}

static uint8_t check_multidex_static_getter(const uint8_t *dex, size_t dex_sz, const uint32_t *str_ids, uint32_t str_cnt,
                                            const uint32_t *type_ids, uint32_t type_cnt, uint32_t proto_off, uint32_t proto_cnt,
                                            uint32_t meth_off, uint32_t meth_cnt, uint16_t midx, int32_t str_type_idx, const char *pname) {
    if (midx >= meth_cnt || !pname) return DEX_API_NONE;
    if (strncmp(pname, "persist.", 8) && strncmp(pname, "ro.", 3) &&
        strncmp(pname, "sys.", 4) && strncmp(pname, "debug.", 6) && strncmp(pname, "vendor.", 7)) {
        return DEX_API_NONE;
    }
    const uint16_t *mid = (const uint16_t *)(dex + meth_off + midx * 8);
    uint16_t c_idx = mid[0], p_idx = mid[1];
    uint32_t n_idx = *(const uint32_t *)(mid + 2);
    if (c_idx >= type_cnt || p_idx >= proto_cnt) return DEX_API_NONE;

    const char *cdesc = dex_get_str(dex, dex_sz, str_ids, str_cnt, type_ids[c_idx], NULL);
    const char *mname = dex_get_str(dex, dex_sz, str_ids, str_cnt, n_idx, NULL);
    if (!cdesc || !mname) return DEX_API_NONE;

    if (!strncmp(cdesc, "Ljava/", 6) || !strncmp(cdesc, "Ljavax/", 7) || !strncmp(cdesc, "Lkotlin/", 8) ||
        !strncmp(cdesc, "Ldalvik/", 8) || !strncmp(cdesc, "Lorg/json/", 10) || !strncmp(cdesc, "Landroid/text/", 14) ||
        !strncmp(cdesc, "Landroid/util/", 14) || !strncmp(cdesc, "Landroid/os/Bundle", 18) ||
        !strncmp(cdesc, "Landroid/os/BaseBundle", 22) || !strncmp(cdesc, "Landroid/content/", 17) ||
        !strncmp(cdesc, "Landroid/net/", 13) || !strncmp(cdesc, "Landroid/database/", 18) ||
        strstr(cdesc, "Settings") || strstr(cdesc, "Log") || strstr(cdesc, "Json") || strstr(cdesc, "JSON") ||
        strstr(cdesc, "Prefs") || strstr(cdesc, "Preferences")) {
        return DEX_API_NONE;
    }
    if (!strncmp(mname, "set", 3) || !strncmp(mname, "put", 3) || !strncmp(mname, "write", 5) ||
        !strncmp(mname, "parse", 5) || !strncmp(mname, "valueOf", 7) || !strncmp(mname, "format", 6) ||
        !strncmp(mname, "check", 5) || !strncmp(mname, "enforce", 7) || !strncmp(mname, "remove", 6) ||
        !strncmp(mname, "delete", 6) || !strncmp(mname, "clear", 5) || !strncmp(mname, "log", 3) ||
        !strncmp(mname, "print", 5) || !strncmp(mname, "opt", 3) || !strncmp(mname, "create", 6) ||
        !strncmp(mname, "init", 4) || !strncmp(mname, "notify", 6) || !strncmp(mname, "send", 4) ||
        !strncmp(mname, "post", 4) || !strncmp(mname, "register", 8) || !strncmp(mname, "add", 3) ||
        !strncmp(mname, "append", 6) || !strncmp(mname, "split", 5) || !strncmp(mname, "contains", 8) ||
        !strncmp(mname, "equals", 6)) {
        return DEX_API_NONE;
    }
    uint8_t w_api = dex_proto_to_wrap_api(dex, dex_sz, str_ids, str_cnt, proto_off, proto_cnt, p_idx, str_type_idx, 0);
    if (w_api == DEX_API_SET) return DEX_API_NONE;
    if (w_api == DEX_API_STR2 && strlen(mname) > 3 && strncmp(mname, "get", 3) != 0) return DEX_API_NONE;
    return w_api;
}

static int dalvik_insn_width(const uint16_t *insns, uint32_t pc, uint32_t insns_sz) {
    uint16_t inst = insns[pc];
    uint8_t op = inst & 0xFF;
    if (op == 0x00) {
        if (inst == 0x0100 && pc + 1 < insns_sz) return 4 + insns[pc + 1] * 2;
        if (inst == 0x0200 && pc + 1 < insns_sz) return 2 + insns[pc + 1] * 4;
        if (inst == 0x0300 && pc + 3 < insns_sz) {
            uint32_t elem_w = insns[pc + 1];
            uint32_t elem_c = (uint32_t)insns[pc + 2] | ((uint32_t)insns[pc + 3] << 16);
            return 4 + (int)((elem_w * elem_c + 1) / 2);
        }
        return 1;
    }
    if ((op >= 0x01 && op <= 0x01) || op == 0x04 || op == 0x07 || (op >= 0x0a && op <= 0x12) ||
        (op >= 0x1d && op <= 0x1e) || op == 0x21 || (op >= 0x27 && op <= 0x28) ||
        (op >= 0x3e && op <= 0x43) || op == 0x73 || (op >= 0x79 && op <= 0x8f) ||
        (op >= 0xb0 && op <= 0xcf) || (op >= 0xe3 && op <= 0xf9)) return 1;
    if (op == 0x02 || op == 0x05 || op == 0x08 || op == 0x13 || op == 0x15 || op == 0x16 ||
        op == 0x19 || op == 0x1a || op == 0x1c || (op >= 0x1f && op <= 0x20) ||
        (op >= 0x22 && op <= 0x23) || op == 0x29 || (op >= 0x2d && op <= 0x3d) ||
        (op >= 0x44 && op <= 0x6d) || (op >= 0x90 && op <= 0xaf) ||
        (op >= 0xd0 && op <= 0xe2) || (op >= 0xfe && op <= 0xff)) return 2;
    if (op == 0x18) return 5;
    if (op == 0xfa || op == 0xfb) return 4;
    return 3;
}

static inline int is_lowercase_flag_token(const char *s, size_t len) {
    if (!s || len < 10 || len > 72) return 0;
    if (s[0] < 'a' || s[0] > 'z') return 0;
    char last = s[len - 1];
    if (!((last >= 'a' && last <= 'z') || (last >= '0' && last <= '9'))) return 0;
    int has_sep = 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == '_' || c == '-' || c == '/') has_sep = 1;
        else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.')) return 0;
    }
    return has_sep;
}

static void emit_dex_dc_token(OutSink *sink, const char *s, size_t slen, const char *jar_name) {
    if (g_output_fmt != FMT_LEGACY || g_dedup_mode != DEDUP_NONE || g_no_device_config || !sink || !sink->fp) return;
    if (!s || slen < 10 || !is_dex_token_str(s, slen)) return;
    if (!strchr(s, '_') && !strchr(s, '-') && !strchr(s, '/')) return;
    if ((g_keys_active || g_use_regex) && !prop_passes_filters(s)) return;
    FILE *out = sink->fp;
    fprintf(out, "__DEX_TOKEN__:%s=DYNAMIC_DEFAULT|%s\n", s, jar_name);
    const char *slash = strrchr(s, '/');
    if (slash && strlen(slash + 1) >= 10 && (strchr(slash + 1, '_') || strchr(slash + 1, '-'))) {
        fprintf(out, "__DEX_TOKEN__:%s=DYNAMIC_DEFAULT|%s\n", slash + 1, jar_name);
    }
    const char *dot = strrchr(s, '.');
    if (dot && strlen(dot + 1) >= 10 && (strchr(dot + 1, '_') || strchr(dot + 1, '-'))) {
        fprintf(out, "__DEX_TOKEN__:%s=DYNAMIC_DEFAULT|%s\n", dot + 1, jar_name);
    }
}

typedef struct {
    const uint8_t *dex;
    const uint8_t *dex_end;
    size_t dex_sz;
    const uint32_t *str_ids;
    const uint32_t *type_ids;
    uint32_t str_cnt, type_cnt, proto_off, proto_cnt, field_cnt, meth_off, meth_cnt, cls_off, cls_cnt;
    int32_t str_perf, str_sysprop_dot, str_jls, str_on_prop_chg, str_clinit, str_type_idx;
    int has_any_field_prop;
    uint8_t *meth_api;
    const char **field_prop;
    int64_t *field_int;
    float *field_flt;
    uint8_t *field_kind;
    uint8_t *field_final;
    uint8_t *str_cand_cache; // 0=unknown, 1=no, 2=yes
    const char *jar_name;
} DexCtx;

static inline int dex_str_is_cand(DexCtx *d, uint32_t sidx, const char **out_s, size_t *out_len) {
    size_t slen = 0;
    const char *s = dex_get_str(d->dex, d->dex_sz, d->str_ids, d->str_cnt, sidx, &slen);
    if (out_s) *out_s = s;
    if (out_len) *out_len = slen;
    if (!s) return 0;
    if (d->str_cand_cache && sidx < d->str_cnt) {
        uint8_t c = d->str_cand_cache[sidx];
        if (c != 0) return c == 2;
        int ok = is_dex_prop_cand(s, slen);
        d->str_cand_cache[sidx] = ok ? 2 : 1;
        return ok;
    }
    return is_dex_prop_cand(s, slen);
}

static int dex_collect_api_methods(DexCtx *d) {
    uint8_t *is_prop_type = calloc(d->type_cnt, 1);
    if (!is_prop_type) return 0;
    int has_any_prop_class = 0;

    for (uint32_t t = 0; t < d->type_cnt; t++) {
        uint32_t desc_idx = d->type_ids[t];
        if (d->str_jls >= 0 && desc_idx == (uint32_t)d->str_jls) d->str_type_idx = (int32_t)t;
        const char *desc = dex_get_str(d->dex, d->dex_sz, d->str_ids, d->str_cnt, desc_idx, NULL);
        if (!desc) continue;
        if (strstr(desc, "SystemProperties")) { is_prop_type[t] = 1; has_any_prop_class = 1; }
        else if (!g_no_device_config && (strstr(desc, "DeviceConfig;") || strstr(desc, "DeviceConfigUtils;"))) { is_prop_type[t] = 2; has_any_prop_class = 1; }
        else if (!g_no_device_config && (strstr(desc, "DeviceConfig$Properties;") || strstr(desc, "AconfigPackage;") ||
                 strstr(desc, "FeatureFlagUtils;") || strstr(desc, "OnPropertiesChangedListener;"))) { is_prop_type[t] = 3; has_any_prop_class = 1; }
    }
    if (!has_any_prop_class && d->str_perf < 0 && d->str_sysprop_dot < 0) { free(is_prop_type); return 0; }

    d->meth_api = calloc(d->meth_cnt, 1);
    if (!d->meth_api) { free(is_prop_type); return 0; }
    int has_any_api = 0;

    for (uint32_t m = 0; m < d->meth_cnt; m++) {
        const uint16_t *mid = (const uint16_t *)(d->dex + d->meth_off + m * 8);
        uint16_t c_idx = mid[0], p_idx = mid[1];
        uint32_t n_idx = *(const uint32_t *)(mid + 2);
        if (c_idx >= d->type_cnt || p_idx >= d->proto_cnt) continue;
        if (d->str_perf >= 0 && n_idx == (uint32_t)d->str_perf) { d->meth_api[m] = DEX_API_PERF; has_any_api = 1; continue; }
        uint8_t pt = is_prop_type[c_idx];
        const char *mname = dex_get_str(d->dex, d->dex_sz, d->str_ids, d->str_cnt, n_idx, NULL);
        if (!mname) continue;
        if (pt == 1) {
            if (!strcmp(mname, "getBoolean")) { d->meth_api[m] = DEX_API_BOOL; has_any_api = 1; }
            else if (!strcmp(mname, "getInt")) { d->meth_api[m] = DEX_API_INT; has_any_api = 1; }
            else if (!strcmp(mname, "getLong")) { d->meth_api[m] = DEX_API_LONG; has_any_api = 1; }
            else if (!strcmp(mname, "set")) { d->meth_api[m] = DEX_API_SET; has_any_api = 1; }
            else if (!strcmp(mname, "get")) {
                uint32_t sh_idx = *(const uint32_t *)(d->dex + d->proto_off + p_idx * 12);
                const char *sh = dex_get_str(d->dex, d->dex_sz, d->str_ids, d->str_cnt, sh_idx, NULL);
                d->meth_api[m] = (sh && !strcmp(sh, "LLL")) ? DEX_API_STR2 : DEX_API_STR1;
                has_any_api = 1;
            }
        } else if (pt == 2) {
            if (!strcmp(mname, "getBoolean") || !strcmp(mname, "getDeviceConfigPropertyBoolean") ||
                !strncmp(mname, "isFeatureEnabled", 16) || !strncmp(mname, "isTetheringFeature", 18)) { d->meth_api[m] = DEX_API_DC_BOOL; has_any_api = 1; }
            else if (!strcmp(mname, "getInt") || !strcmp(mname, "getDeviceConfigPropertyInt")) { d->meth_api[m] = DEX_API_DC_INT; has_any_api = 1; }
            else if (!strcmp(mname, "getLong")) { d->meth_api[m] = DEX_API_DC_LONG; has_any_api = 1; }
            else if (!strcmp(mname, "getFloat")) { d->meth_api[m] = DEX_API_DC_FLOAT; has_any_api = 1; }
            else if (!strcmp(mname, "getString") || !strcmp(mname, "getProperty") || !strcmp(mname, "getProperties")) { d->meth_api[m] = DEX_API_DC_STR; has_any_api = 1; }
        } else if (pt == 3) {
            if (!strcmp(mname, "getBoolean") || !strcmp(mname, "getInt") || !strcmp(mname, "getLong") ||
                !strcmp(mname, "getFloat") || !strcmp(mname, "getString") || !strcmp(mname, "getBooleanFlagValue") ||
                !strcmp(mname, "getKeyset") || !strcmp(mname, "isEnabled") || !strcmp(mname, "onPropertiesChanged")) {
                d->meth_api[m] = DEX_API_DC_PROP1; has_any_api = 1;
            }
        } else if (!g_no_device_config && !strncmp(mname, "getDeviceConfigProperty", 23)) {
            if (strstr(mname, "Boolean")) d->meth_api[m] = DEX_API_DC_BOOL;
            else if (strstr(mname, "Int")) d->meth_api[m] = DEX_API_DC_INT;
            else if (strstr(mname, "Long")) d->meth_api[m] = DEX_API_DC_LONG;
            else d->meth_api[m] = DEX_API_DC_STR;
            has_any_api = 1;
        }
    }
    free(is_prop_type);
    return has_any_api ? 1 : (d->str_sysprop_dot >= 0 ? -1 : 0);
}

enum DexClsFlags { CF_WRITABLE_FLAGS = 1, CF_CALLS_DC = 2, CF_CALLS_GETTER = 4, CF_IS_SETTER = 8 };
enum DexMethFlags { MF_HAS_PROP_STR = 1, MF_HAS_SGET_OBJ = 2, MF_HAS_INVOKE = 4, MF_CALLS_API = 8, MF_CALLS_DC = 16, MF_CALLS_SET = 32 };
typedef struct { uint32_t m_id; uint32_t code_off; uint32_t insns_sz; } DexWrapCand;

static void dex_index_classes_pass1(DexCtx *d, uint8_t *cls_flags, uint8_t *meth_flags) {
    DexWrapCand *wcands = NULL; size_t wcnt = 0, wcap = 0;
    int added_wrappers = 0;

    for (uint32_t c = 0; c < d->cls_cnt; c++) {
        uint32_t c_type_idx = *(const uint32_t *)(d->dex + d->cls_off + c * 32);
        uint32_t cdata_off = *(const uint32_t *)(d->dex + d->cls_off + c * 32 + 24);
        uint32_t sval_off = *(const uint32_t *)(d->dex + d->cls_off + c * 32 + 28);
        const char *cdesc = (c_type_idx < d->type_cnt) ? dex_get_str(d->dex, d->dex_sz, d->str_ids, d->str_cnt, d->type_ids[c_type_idx], NULL) : NULL;
        if (cdesc && strstr(cdesc, "WritableFlags")) { cls_flags[c] |= CF_WRITABLE_FLAGS; continue; }
        if (!g_no_device_config && cdesc && (strstr(cdesc, "Flags;") || strstr(cdesc, "FeatureFlag") || strstr(cdesc, "DeviceConfig") || strstr(cdesc, "Aconfig"))) {
            cls_flags[c] |= CF_CALLS_DC;
        }
        if (!cdata_off || cdata_off >= d->dex_sz) continue;

        const uint8_t *p = d->dex + cdata_off;
        uint32_t sf_cnt = read_uleb128(&p, d->dex_end);
        uint32_t if_cnt = read_uleb128(&p, d->dex_end);
        uint32_t dm_cnt = read_uleb128(&p, d->dex_end);
        uint32_t vm_cnt = read_uleb128(&p, d->dex_end);

        uint32_t sf_idx = 0;
        const uint8_t *svp = (d->field_prop && sval_off > 0 && sval_off < d->dex_sz) ? (d->dex + sval_off) : NULL;
        uint32_t sv_cnt = svp ? read_uleb128(&svp, d->dex_end) : 0;

        for (uint32_t i = 0; i < sf_cnt && p < d->dex_end; i++) {
            sf_idx += read_uleb128(&p, d->dex_end);
            uint32_t f_acc = read_uleb128(&p, d->dex_end);
            int is_final = (f_acc & 0x0010) != 0;
            if (d->field_final && is_final && sf_idx < d->field_cnt) d->field_final[sf_idx] = 1;
            if (svp && i < sv_cnt && svp < d->dex_end) {
                uint8_t hdr_b = *svp++;
                uint8_t vtype = hdr_b & 0x1fu;
                uint8_t varg = (hdr_b >> 5) & 0x7u;
                if (vtype == 0x1e) continue;
                else if (vtype == 0x1f) {
                    if (is_final && d->field_int && d->field_kind && sf_idx < d->field_cnt) { d->field_int[sf_idx] = (varg != 0) ? 1 : 0; d->field_kind[sf_idx] = 1; }
                } else if (vtype == 0x00 && svp + 1 <= d->dex_end) {
                    int8_t bv = (int8_t)svp[0]; svp += 1;
                    if (is_final && d->field_int && d->field_kind && sf_idx < d->field_cnt) { d->field_int[sf_idx] = bv; d->field_kind[sf_idx] = 1; }
                } else if ((vtype == 0x02 || vtype == 0x04 || vtype == 0x06) && svp + varg + 1 <= d->dex_end) {
                    uint64_t u = 0;
                    for (uint8_t b = 0; b <= varg; b++) u |= ((uint64_t)svp[b] << (b * 8));
                    if (varg < 7 && (svp[varg] & 0x80)) u |= (~0ULL << ((varg + 1) * 8));
                    svp += varg + 1;
                    if (is_final && d->field_int && d->field_kind && sf_idx < d->field_cnt) { d->field_int[sf_idx] = (int64_t)u; d->field_kind[sf_idx] = 1; }
                } else if (vtype == 0x03 && svp + varg + 1 <= d->dex_end) {
                    uint64_t u = 0;
                    for (uint8_t b = 0; b <= varg; b++) u |= ((uint64_t)svp[b] << (b * 8));
                    svp += varg + 1;
                    if (is_final && d->field_int && d->field_kind && sf_idx < d->field_cnt) { d->field_int[sf_idx] = (int64_t)u; d->field_kind[sf_idx] = 1; }
                } else if (vtype == 0x10 && varg <= 3 && svp + varg + 1 <= d->dex_end) {
                    uint32_t fb = 0;
                    for (uint8_t b = 0; b <= varg; b++) fb |= ((uint32_t)svp[b] << ((3 - varg + b) * 8));
                    svp += varg + 1;
                    if (is_final && d->field_flt && d->field_kind && sf_idx < d->field_cnt && (fb & 0x7F800000u) != 0x7F800000u) {
                        float fv = 0.0f; memcpy(&fv, &fb, 4); d->field_flt[sf_idx] = fv; d->field_kind[sf_idx] = 2;
                    }
                } else if (vtype == 0x11 && varg <= 7 && svp + varg + 1 <= d->dex_end) {
                    uint64_t db = 0;
                    for (uint8_t b = 0; b <= varg; b++) db |= ((uint64_t)svp[b] << ((7 - varg + b) * 8));
                    svp += varg + 1;
                    if (is_final && d->field_flt && d->field_kind && sf_idx < d->field_cnt && (db & 0x7FF0000000000000ULL) != 0x7FF0000000000000ULL) {
                        double dv = 0.0; memcpy(&dv, &db, 8); d->field_flt[sf_idx] = (float)dv; d->field_kind[sf_idx] = 2;
                    }
                } else if (vtype == 0x17 && svp + varg + 1 <= d->dex_end) {
                    uint32_t sidx = 0;
                    for (uint8_t b = 0; b <= varg; b++) sidx |= ((uint32_t)svp[b] << (b * 8));
                    svp += varg + 1;
                    if (sf_idx < d->field_cnt) {
                        size_t slen = 0;
                        const char *s = dex_get_str(d->dex, d->dex_sz, d->str_ids, d->str_cnt, sidx, &slen);
                        if (s && is_dex_token_str(s, slen)) { d->field_prop[sf_idx] = s; d->has_any_field_prop = 1; }
                    }
                } else if ((vtype >= 0x18 && vtype <= 0x1b) && svp + varg + 1 <= d->dex_end) {
                    svp += varg + 1;
                } else {
                    svp = NULL;
                }
            }
        }
        for (uint32_t i = 0; i < if_cnt * 2 && p < d->dex_end; i++) read_uleb128(&p, d->dex_end);

        uint32_t total_m = dm_cnt + vm_cnt, m_id = 0;
        int cls_has_refl_sysprop = 0;
        for (uint32_t m = 0; m < total_m && p < d->dex_end; m++) {
            if (m == dm_cnt) m_id = 0;
            m_id += read_uleb128(&p, d->dex_end);
            read_uleb128(&p, d->dex_end);
            uint32_t code_off = read_uleb128(&p, d->dex_end);
            if (m_id < d->meth_cnt && d->str_on_prop_chg >= 0) {
                const uint16_t *mid = (const uint16_t *)(d->dex + d->meth_off + m_id * 8);
                if (*(const uint32_t *)(mid + 2) == (uint32_t)d->str_on_prop_chg) {
                    cls_flags[c] |= CF_CALLS_DC;
                    meth_flags[m_id] |= MF_CALLS_DC;
                }
            }
            if (!code_off || (uint64_t)code_off + 16 > d->dex_sz || m_id >= d->meth_cnt) continue;
            uint32_t insns_sz = *(const uint32_t *)(d->dex + code_off + 12);
            if (!insns_sz || (uint64_t)code_off + 16 + (uint64_t)insns_sz * 2 > d->dex_sz) continue;
            const uint16_t *insns = (const uint16_t *)(d->dex + code_off + 16);

            int m_has_cand = 0, m_loads_refl = 0, m_has_inv = 0;
            uint8_t called_api = 0;
            const uint16_t *mid0 = (const uint16_t *)(d->dex + d->meth_off + m_id * 8);
            int is_clinit = (d->str_clinit >= 0 && *(const uint32_t *)(mid0 + 2) == (uint32_t)d->str_clinit);
            int cl_has_c = 0; uint8_t cl_reg = 0; int64_t cl_val = 0;

            for (uint32_t pc = 0; pc < insns_sz; ) {
                uint16_t inst = insns[pc]; uint8_t op = inst & 0xFF;
                int w = dalvik_insn_width(insns, pc, insns_sz);
                if (w <= 0 || pc + w > insns_sz) break;
                if (is_clinit && d->field_final && d->field_int && d->field_kind) {
                    if (op == 0x12) { cl_reg = (inst >> 8) & 0xF; cl_val = (int8_t)(inst >> 8) >> 4; cl_has_c = 1; }
                    else if (op == 0x13 || op == 0x16) { cl_reg = inst >> 8; cl_val = (int16_t)insns[pc + 1]; cl_has_c = 1; }
                    else if (op == 0x14 || op == 0x17) { cl_reg = inst >> 8; cl_val = (int32_t)((uint32_t)insns[pc + 1] | ((uint32_t)insns[pc + 2] << 16)); cl_has_c = 1; }
                    else if (op == 0x15) { cl_reg = inst >> 8; cl_val = (int32_t)((uint32_t)insns[pc + 1] << 16); cl_has_c = 1; }
                    else if (op == 0x18) {
                        cl_reg = inst >> 8;
                        uint64_t lo = (uint32_t)insns[pc + 1] | ((uint32_t)insns[pc + 2] << 16);
                        uint64_t hi = (uint32_t)insns[pc + 3] | ((uint32_t)insns[pc + 4] << 16);
                        cl_val = (int64_t)(lo | (hi << 32)); cl_has_c = 1;
                    } else if (op == 0x19) { cl_reg = inst >> 8; cl_val = (int64_t)((uint64_t)insns[pc + 1] << 48); cl_has_c = 1; }
                    else if (cl_has_c && (op == 0x67 || op == 0x68 || (op >= 0x6a && op <= 0x6d))) {
                        uint8_t sr = inst >> 8; uint16_t fidx = insns[pc + 1];
                        if (sr == cl_reg && fidx < d->field_cnt && d->field_final[fidx] && d->field_kind[fidx] == 0) {
                            d->field_int[fidx] = cl_val; d->field_kind[fidx] = 1;
                        }
                        cl_has_c = 0;
                    } else cl_has_c = 0;
                }
                if (op == 0x1a || op == 0x1b) {
                    uint32_t sidx = (op == 0x1a) ? insns[pc + 1] : ((uint32_t)insns[pc + 1] | ((uint32_t)insns[pc + 2] << 16));
                    if (d->str_sysprop_dot >= 0 && sidx == (uint32_t)d->str_sysprop_dot) { m_loads_refl = 1; cls_has_refl_sysprop = 1; }
                    const char *s = NULL; size_t slen = 0;
                    if (dex_str_is_cand(d, sidx, &s, &slen)) { m_has_cand = 1; meth_flags[m_id] |= MF_HAS_PROP_STR; }
                    if (s && d->field_prop && op == 0x1a && pc + 2 < insns_sz &&
                        (insns[pc + 2] & 0xFF) == 0x69 && (insns[pc + 2] >> 8) == (inst >> 8)) {
                        uint16_t fidx = insns[pc + 3];
                        if (fidx < d->field_cnt && is_dex_token_str(s, slen)) { d->field_prop[fidx] = s; d->has_any_field_prop = 1; }
                    }
                } else if (op == 0x62 && d->field_prop && insns[pc + 1] < d->field_cnt) {
                    meth_flags[m_id] |= MF_HAS_SGET_OBJ;
                } else if (((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)) && insns[pc + 1] < d->meth_cnt) {
                    m_has_inv = 1; meth_flags[m_id] |= MF_HAS_INVOKE;
                    uint8_t ca = d->meth_api[insns[pc + 1]];
                    if (ca) {
                        called_api = ca; meth_flags[m_id] |= MF_CALLS_API;
                        if (ca >= DEX_API_DC_BOOL && ca <= DEX_API_DC_PROP1) { meth_flags[m_id] |= MF_CALLS_DC; cls_flags[c] |= CF_CALLS_DC | CF_CALLS_GETTER; }
                        else if (ca == DEX_API_SET) { meth_flags[m_id] |= MF_CALLS_SET; cls_flags[c] |= CF_IS_SETTER; }
                        else cls_flags[c] |= CF_CALLS_GETTER;
                    }
                }
                pc += w;
            }
            if (!d->meth_api[m_id] && !m_has_cand && insns_sz <= 128) {
                if (called_api || m_loads_refl) {
                    int skip_refl_ctx = (m_loads_refl && !called_api &&
                                         dex_proto_has_type_substr(d->dex, d->dex_sz, d->str_ids, d->str_cnt, d->type_ids, d->type_cnt,
                                                                   d->proto_off, d->proto_cnt, mid0[1], "Context;"));
                    if (!skip_refl_ctx) {
                        int is_dc = (called_api >= DEX_API_DC_BOOL && called_api <= DEX_API_DC_PROP1);
                        uint8_t w_api = dex_proto_to_wrap_api(d->dex, d->dex_sz, d->str_ids, d->str_cnt, d->proto_off, d->proto_cnt, mid0[1], d->str_type_idx, is_dc);
                        if (w_api) { d->meth_api[m_id] = w_api; added_wrappers = 1; }
                    }
                } else if (m_has_inv) {
                    if (wcnt >= wcap) {
                        size_t nc = wcap ? wcap * 2 : 64;
                        DexWrapCand *tmp = realloc(wcands, nc * sizeof(DexWrapCand));
                        if (tmp) { wcands = tmp; wcap = nc; }
                    }
                    if (wcands && wcnt < wcap) wcands[wcnt++] = (DexWrapCand){ m_id, code_off, insns_sz };
                }
            }
        }
        if (cls_flags[c] & CF_CALLS_GETTER) cls_flags[c] &= ~CF_IS_SETTER;
        if (cls_has_refl_sysprop && total_m <= 40) {
            for (uint32_t m = 0; m < d->meth_cnt; m++) {
                const uint16_t *mid = (const uint16_t *)(d->dex + d->meth_off + m * 8);
                if (mid[0] == c_type_idx && !d->meth_api[m]) {
                    const char *mname = dex_get_str(d->dex, d->dex_sz, d->str_ids, d->str_cnt, *(const uint32_t *)(mid + 2), NULL);
                    if (!mname) continue;
                    int name_ok = (!strcmp(mname, "get") || !strcmp(mname, "getString") || !strcmp(mname, "getBoolean") ||
                                   !strcmp(mname, "getInt") || !strcmp(mname, "getLong") || !strcmp(mname, "getFloat") ||
                                   !strcmp(mname, "set") || strstr(mname, "Prop") || strstr(mname, "prop"));
                    if (!name_ok) continue;
                    if (!dex_is_pure_prop_wrapper_proto(d->dex, d->dex_sz, d->str_ids, d->str_cnt, d->type_ids, d->type_cnt,
                                                        d->proto_off, d->proto_cnt, mid[1], d->str_type_idx)) continue;
                    uint8_t w_api = dex_proto_to_wrap_api(d->dex, d->dex_sz, d->str_ids, d->str_cnt, d->proto_off, d->proto_cnt, mid[1], d->str_type_idx, 0);
                    if (w_api) { d->meth_api[m] = w_api; added_wrappers = 1; }
                }
            }
        }
    }

    // Fast hop 1 over candidate wrapper methods ONLY
    if (added_wrappers && wcnt > 0) {
        for (size_t wi = 0; wi < wcnt; wi++) {
            uint32_t m_id = wcands[wi].m_id, insns_sz = wcands[wi].insns_sz;
            if (d->meth_api[m_id]) continue;
            const uint16_t *insns = (const uint16_t *)(d->dex + wcands[wi].code_off + 16);
            uint8_t called_api = 0;
            for (uint32_t pc = 0; pc < insns_sz; ) {
                uint16_t inst = insns[pc]; uint8_t op = inst & 0xFF;
                int w = dalvik_insn_width(insns, pc, insns_sz);
                if (w <= 0 || pc + w > insns_sz) break;
                if (((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)) && insns[pc + 1] < d->meth_cnt) {
                    if (d->meth_api[insns[pc + 1]]) called_api = d->meth_api[insns[pc + 1]];
                }
                pc += w;
            }
            if (called_api) {
                const uint16_t *mid = (const uint16_t *)(d->dex + d->meth_off + m_id * 8);
                int is_dc = (called_api >= DEX_API_DC_BOOL && called_api <= DEX_API_DC_PROP1);
                uint8_t w_api = dex_proto_to_wrap_api(d->dex, d->dex_sz, d->str_ids, d->str_cnt, d->proto_off, d->proto_cnt, mid[1], d->str_type_idx, is_dc);
                if (w_api) d->meth_api[m_id] = w_api;
            }
        }
    }
    free(wcands);

    // If wrappers were discovered, ensure MF_CALLS_API/CF_CALLS_DC reflect them
    if (added_wrappers) {
        for (uint32_t c = 0; c < d->cls_cnt; c++) {
            if (cls_flags[c] & CF_WRITABLE_FLAGS) continue;
            uint32_t cdata_off = *(const uint32_t *)(d->dex + d->cls_off + c * 32 + 24);
            if (!cdata_off || cdata_off >= d->dex_sz) continue;
            const uint8_t *p = d->dex + cdata_off;
            uint32_t sf_cnt = read_uleb128(&p, d->dex_end);
            uint32_t if_cnt = read_uleb128(&p, d->dex_end);
            uint32_t dm_cnt = read_uleb128(&p, d->dex_end);
            uint32_t vm_cnt = read_uleb128(&p, d->dex_end);
            for (uint32_t i = 0; i < (sf_cnt + if_cnt) * 2 && p < d->dex_end; i++) read_uleb128(&p, d->dex_end);
            uint32_t total_m = dm_cnt + vm_cnt, m_id = 0;
            for (uint32_t m = 0; m < total_m && p < d->dex_end; m++) {
                if (m == dm_cnt) m_id = 0;
                m_id += read_uleb128(&p, d->dex_end);
                read_uleb128(&p, d->dex_end);
                uint32_t code_off = read_uleb128(&p, d->dex_end);
                if (m_id >= d->meth_cnt || !(meth_flags[m_id] & MF_HAS_INVOKE) || !code_off || (uint64_t)code_off + 16 > d->dex_sz) continue;
                uint32_t insns_sz = *(const uint32_t *)(d->dex + code_off + 12);
                if (!insns_sz || (uint64_t)code_off + 16 + (uint64_t)insns_sz * 2 > d->dex_sz) continue;
                const uint16_t *insns = (const uint16_t *)(d->dex + code_off + 16);
                for (uint32_t pc = 0; pc < insns_sz; ) {
                    uint16_t inst = insns[pc]; uint8_t op = inst & 0xFF;
                    int w = dalvik_insn_width(insns, pc, insns_sz);
                    if (w <= 0 || pc + w > insns_sz) break;
                    if (((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)) && insns[pc + 1] < d->meth_cnt) {
                        uint8_t ca = d->meth_api[insns[pc + 1]];
                        if (ca) {
                            meth_flags[m_id] |= MF_CALLS_API;
                            if (ca >= DEX_API_DC_BOOL && ca <= DEX_API_DC_PROP1) { meth_flags[m_id] |= MF_CALLS_DC; cls_flags[c] |= CF_CALLS_DC | CF_CALLS_GETTER; }
                            else if (ca == DEX_API_SET) { meth_flags[m_id] |= MF_CALLS_SET; cls_flags[c] |= CF_IS_SETTER; }
                            else cls_flags[c] |= CF_CALLS_GETTER;
                        }
                    }
                    pc += w;
                }
            }
            if (cls_flags[c] & CF_CALLS_GETTER) cls_flags[c] &= ~CF_IS_SETTER;
        }
    }
}

static uint8_t infer_dex_value_type(uint8_t vid, uint8_t atype) {
    if (vid == VERDICT_BOOL) return VTYPE_BOOL;
    if (vid == VERDICT_INT) return VTYPE_INT;
    if (vid == VERDICT_FLOAT) return VTYPE_FLOAT;
    if (vid == VERDICT_STR) return VTYPE_STR;
    switch (atype) {
        case DEX_API_BOOL:
        case DEX_API_DC_BOOL: return VTYPE_BOOL;
        case DEX_API_INT:
        case DEX_API_LONG:
        case DEX_API_DC_INT:
        case DEX_API_DC_LONG: return VTYPE_INT;
        case DEX_API_FLOAT:
        case DEX_API_DC_FLOAT: return VTYPE_FLOAT;
        case DEX_API_STR1:
        case DEX_API_STR2:
        case DEX_API_DC_STR:
        case DEX_API_PERF: return VTYPE_STR;
        default: return VTYPE_UNKNOWN;
    }
}

static void dex_format_method_symbol(const DexCtx *d, uint16_t midx, char *buf, size_t bsz) {
    if (!buf || bsz == 0) return;
    buf[0] = '\0';
    if (!d || midx >= d->meth_cnt) return;
    const uint16_t *mid = (const uint16_t *)(d->dex + d->meth_off + (uint32_t)midx * 8);
    uint16_t c_idx = mid[0];
    uint32_t n_idx = *(const uint32_t *)(mid + 2);
    if (c_idx >= d->type_cnt) return;
    const char *cdesc = dex_get_str(d->dex, d->dex_sz, d->str_ids, d->str_cnt, d->type_ids[c_idx], NULL);
    const char *mname = dex_get_str(d->dex, d->dex_sz, d->str_ids, d->str_cnt, n_idx, NULL);
    if (!cdesc || !mname) return;
    size_t j = 0;
    const char *cp = cdesc;
    if (*cp == 'L') cp++;
    for (; *cp && *cp != ';' && j + 1 < bsz; cp++) {
        buf[j++] = (*cp == '/') ? '.' : *cp;
    }
    if (j + 1 < bsz) buf[j++] = '.';
    for (const char *mp = mname; *mp && j + 1 < bsz; mp++) {
        buf[j++] = *mp;
    }
    buf[j] = '\0';
}

static void dex_emit_value(OutSink *sink, const DexCtx *d, uint16_t midx, uint64_t call_addr, int is_multidex_wrap,
                           const char *pname, uint8_t atype, int d_idx,
                           const int64_t *val_int, const float *val_flt, const char **val_str,
                           const uint8_t *has_int, const uint8_t *has_flt, const uint8_t *has_str) {
    if (!prop_passes_filters(pname)) return;
    uint8_t vid = VERDICT_DYNAMIC;
    const char *vstr = "DYNAMIC_DEFAULT";
    char def_buf[256];
    def_buf[0] = '\0';

    if (atype == DEX_API_SET) {
        vid = VERDICT_SETTER; vstr = "DYNAMIC_SETTER";
    } else if (atype == DEX_API_BOOL || atype == DEX_API_DC_BOOL) {
        if (d_idx >= 0 && has_int[d_idx]) {
            vid = VERDICT_BOOL; vstr = "DEFAULT_BOOL";
            strcpy(def_buf, (val_int[d_idx] == 1) ? "true" : "false");
        }
    } else if (atype == DEX_API_INT || atype == DEX_API_LONG || atype == DEX_API_DC_INT || atype == DEX_API_DC_LONG) {
        if (d_idx >= 0 && has_int[d_idx]) {
            vid = VERDICT_INT; vstr = "DEFAULT_INT";
            snprintf(def_buf, sizeof(def_buf), "%lld", (long long)val_int[d_idx]);
        }
    } else if (atype == DEX_API_FLOAT || atype == DEX_API_DC_FLOAT) {
        int got_f = 0; float fv = 0.0f;
        if (d_idx >= 0 && has_flt[d_idx]) { fv = val_flt[d_idx]; got_f = 1; }
        else if (d_idx >= 0 && has_int[d_idx]) {
            uint32_t u32 = (uint32_t)val_int[d_idx];
            if ((u32 & 0x7F800000u) != 0x7F800000u) { memcpy(&fv, &u32, 4); got_f = 1; }
        }
        if (got_f) {
            vid = VERDICT_FLOAT; vstr = "DEFAULT_FLOAT";
            snprintf(def_buf, sizeof(def_buf), "%.6g", (double)fv);
        }
    } else if (atype == DEX_API_STR1) {
        vid = VERDICT_STR; vstr = "DEFAULT_STR";
    } else {
        if (d_idx >= 0 && has_str[d_idx] && val_str[d_idx]) {
            const char *ds = val_str[d_idx];
            if (atype == DEX_API_PERF && !strcmp(ds, "false")) {
                vid = VERDICT_BOOL; vstr = "DEFAULT_BOOL"; strcpy(def_buf, "false");
            } else if (atype == DEX_API_PERF && !strcmp(ds, "true")) {
                vid = VERDICT_BOOL; vstr = "DEFAULT_BOOL"; strcpy(def_buf, "true");
            } else {
                vid = VERDICT_STR; vstr = "DEFAULT_STR";
                strncpy(def_buf, ds, sizeof(def_buf) - 1); def_buf[sizeof(def_buf) - 1] = '\0';
            }
        }
    }

    const char *detail = "sysprop";
    if (atype == DEX_API_SET) detail = "setter";
    else if (atype >= DEX_API_DC_BOOL && atype <= DEX_API_DC_PROP1) detail = "device_config";
    else if (atype == DEX_API_PERF) detail = "perf";
    else if (is_multidex_wrap) detail = "multidex_wrapper";

    char sym_buf[256];
    sym_buf[0] = '\0';
    if (g_output_fmt == FMT_TSV_EXT || g_output_fmt == FMT_JSONL) {
        dex_format_method_symbol(d, midx, sym_buf, sizeof(sym_buf));
    }

    ScanRecordView rv = {
        .kind = REC_KIND_DEX,
        .verdict_id = vid,
        .val_type = infer_dex_value_type(vid, atype),
        .prop = pname,
        .verdict_str = vstr,
        .def_val = def_buf,
        .source = d->jar_name,
        .symbol = sym_buf[0] ? sym_buf : NULL,
        .detail = detail,
        .addr = call_addr
    };
    emit_scan_record(sink, &rv);
}

static void dex_simulate_method(DexCtx *d, const uint16_t *insns, uint32_t insns_sz, uint32_t code_off,
                                int method_calls_setter, int method_calls_dc, OutSink *sink) {
    int64_t val_int[256]; float val_flt[256]; const char *val_str[256];
    uint8_t has_int[256] = {0}, has_flt[256] = {0}, has_str[256] = {0}, is_cand[256] = {0};
    const char *last_dc_ns = NULL;

    for (uint32_t pc = 0; pc < insns_sz; ) {
        uint16_t inst = insns[pc]; uint8_t op = inst & 0xFF;
        int w = dalvik_insn_width(insns, pc, insns_sz);
        if (w <= 0 || pc + w > insns_sz) break;

        if (op == 0x01) {
            uint8_t a = (inst >> 8) & 0xF, b = (inst >> 12) & 0xF;
            val_int[a] = val_int[b]; has_int[a] = has_int[b]; val_flt[a] = val_flt[b]; has_flt[a] = has_flt[b];
            has_str[a] = 0; is_cand[a] = 0;
        } else if (op == 0x02) {
            uint8_t a = inst >> 8; uint16_t b = insns[pc + 1];
            if (b < 256) { val_int[a] = val_int[b]; has_int[a] = has_int[b]; val_flt[a] = val_flt[b]; has_flt[a] = has_flt[b]; }
            else { has_int[a] = 0; has_flt[a] = 0; }
            has_str[a] = 0; is_cand[a] = 0;
        } else if (op == 0x03) {
            uint16_t a = insns[pc + 1], b = insns[pc + 2];
            if (a < 256) {
                if (b < 256) { val_int[a] = val_int[b]; has_int[a] = has_int[b]; val_flt[a] = val_flt[b]; has_flt[a] = has_flt[b]; }
                else { has_int[a] = 0; has_flt[a] = 0; }
                has_str[a] = 0; is_cand[a] = 0;
            }
        } else if (op == 0x04) {
            uint8_t a = (inst >> 8) & 0xF, b = (inst >> 12) & 0xF;
            val_int[a] = val_int[b]; has_int[a] = has_int[b]; has_flt[a] = 0; has_str[a] = 0; is_cand[a] = 0;
        } else if (op == 0x05) {
            uint8_t a = inst >> 8; uint16_t b = insns[pc + 1];
            if (b < 256) { val_int[a] = val_int[b]; has_int[a] = has_int[b]; } else has_int[a] = 0;
            has_flt[a] = 0; has_str[a] = 0; is_cand[a] = 0;
        } else if (op == 0x06) {
            uint16_t a = insns[pc + 1], b = insns[pc + 2];
            if (a < 256) {
                if (b < 256) { val_int[a] = val_int[b]; has_int[a] = has_int[b]; } else has_int[a] = 0;
                has_flt[a] = 0; has_str[a] = 0; is_cand[a] = 0;
            }
        } else if (op == 0x07) {
            uint8_t a = (inst >> 8) & 0xF, b = (inst >> 12) & 0xF;
            val_str[a] = val_str[b]; has_str[a] = has_str[b]; is_cand[a] = is_cand[b]; has_int[a] = 0; has_flt[a] = 0;
        } else if (op == 0x08) {
            uint8_t a = inst >> 8; uint16_t b = insns[pc + 1];
            if (b < 256) { val_str[a] = val_str[b]; has_str[a] = has_str[b]; is_cand[a] = is_cand[b]; }
            else { has_str[a] = 0; is_cand[a] = 0; }
            has_int[a] = 0; has_flt[a] = 0;
        } else if (op == 0x09) {
            uint16_t a = insns[pc + 1], b = insns[pc + 2];
            if (a < 256) {
                if (b < 256) { val_str[a] = val_str[b]; has_str[a] = has_str[b]; is_cand[a] = is_cand[b]; }
                else { has_str[a] = 0; is_cand[a] = 0; }
                has_int[a] = 0; has_flt[a] = 0;
            }
        } else if (op == 0x12) {
            uint8_t r = (inst >> 8) & 0xF;
            val_int[r] = (int8_t)(inst >> 8) >> 4; has_int[r] = 1; has_flt[r] = 0; has_str[r] = 0; is_cand[r] = 0;
        } else if (op == 0x13 || op == 0x16) {
            uint8_t r = inst >> 8;
            val_int[r] = (int16_t)insns[pc + 1]; has_int[r] = 1; has_flt[r] = 0; has_str[r] = 0; is_cand[r] = 0;
        } else if (op == 0x14 || op == 0x17) {
            uint8_t r = inst >> 8;
            val_int[r] = (int32_t)((uint32_t)insns[pc + 1] | ((uint32_t)insns[pc + 2] << 16));
            has_int[r] = 1; has_flt[r] = 0; has_str[r] = 0; is_cand[r] = 0;
        } else if (op == 0x15) {
            uint8_t r = inst >> 8;
            val_int[r] = (int32_t)((uint32_t)insns[pc + 1] << 16); has_int[r] = 1; has_flt[r] = 0; has_str[r] = 0; is_cand[r] = 0;
        } else if (op == 0x18) {
            uint8_t r = inst >> 8;
            uint64_t lo = (uint32_t)insns[pc + 1] | ((uint32_t)insns[pc + 2] << 16);
            uint64_t hi = (uint32_t)insns[pc + 3] | ((uint32_t)insns[pc + 4] << 16);
            val_int[r] = (int64_t)(lo | (hi << 32)); has_int[r] = 1; has_flt[r] = 0; has_str[r] = 0; is_cand[r] = 0;
        } else if (op == 0x19) {
            uint8_t r = inst >> 8;
            val_int[r] = (int64_t)((uint64_t)insns[pc + 1] << 48); has_int[r] = 1; has_flt[r] = 0; has_str[r] = 0; is_cand[r] = 0;
        } else if (op == 0x1a || op == 0x1b) {
            uint8_t r = inst >> 8;
            uint32_t sidx = (op == 0x1a) ? insns[pc + 1] : ((uint32_t)insns[pc + 1] | ((uint32_t)insns[pc + 2] << 16));
            const char *s = NULL; size_t slen = 0;
            int cand = dex_str_is_cand(d, sidx, &s, &slen);
            if (s) {
                val_str[r] = s; has_str[r] = 1; has_int[r] = 0; has_flt[r] = 0; is_cand[r] = cand ? 1 : 0;
                if (g_output_fmt == FMT_LEGACY && g_dedup_mode == DEDUP_NONE && sink->fp && !method_calls_setter) {
                    if (is_cand[r] && prop_passes_filters(s)) fprintf(sink->fp, "__DEX_TOKEN__:%s=DYNAMIC_DEFAULT|%s\n", s, d->jar_name);
                    else if (method_calls_dc) emit_dex_dc_token(sink, s, slen, d->jar_name);
                }
            }
        } else if (op == 0x69 && d->field_prop) {
            uint8_t r = inst >> 8; uint16_t fidx = insns[pc + 1];
            if (fidx < d->field_cnt && has_str[r] && is_cand[r] && val_str[r]) d->field_prop[fidx] = val_str[r];
        } else if (op == 0x62 && d->field_prop) {
            uint8_t r = inst >> 8; uint16_t fidx = insns[pc + 1];
            if (fidx < d->field_cnt && d->field_prop[fidx]) {
                const char *fs = d->field_prop[fidx]; size_t flen = strlen(fs);
                val_str[r] = fs; has_str[r] = 1; has_int[r] = 0; is_cand[r] = is_dex_prop_cand(fs, flen) ? 1 : 0;
                if (g_output_fmt == FMT_LEGACY && g_dedup_mode == DEDUP_NONE && sink->fp && !method_calls_setter) {
                    if (is_cand[r] && prop_passes_filters(fs)) fprintf(sink->fp, "__DEX_TOKEN__:%s=DYNAMIC_DEFAULT|%s\n", fs, d->jar_name);
                    else if (method_calls_dc) emit_dex_dc_token(sink, fs, flen, d->jar_name);
                }
            } else { has_str[r] = 0; has_int[r] = 0; has_flt[r] = 0; is_cand[r] = 0; }
        } else if (op == 0x60 || op == 0x61 || (op >= 0x63 && op <= 0x66)) {
            uint8_t r = inst >> 8; uint16_t fidx = insns[pc + 1];
            if (fidx < d->field_cnt && d->field_kind && d->field_kind[fidx] == 1) {
                val_int[r] = d->field_int[fidx]; has_int[r] = 1; has_flt[r] = 0; has_str[r] = 0; is_cand[r] = 0;
            } else if (fidx < d->field_cnt && d->field_kind && d->field_kind[fidx] == 2) {
                val_flt[r] = d->field_flt[fidx]; has_flt[r] = 1; has_int[r] = 0; has_str[r] = 0; is_cand[r] = 0;
            } else { has_str[r] = 0; has_int[r] = 0; has_flt[r] = 0; is_cand[r] = 0; }
        } else if ((op >= 0x52 && op <= 0x58) || op == 0x20 || op == 0x21 ||
                   (op >= 0x7b && op <= 0x8f) || (op >= 0xb0 && op <= 0xcf) || (op >= 0xd0 && op <= 0xd7)) {
            uint8_t r = (inst >> 8) & 0xF;
            has_str[r] = 0; has_int[r] = 0; has_flt[r] = 0; is_cand[r] = 0;
        } else if ((op >= 0x0a && op <= 0x0d) || op == 0x1c || op == 0x22 || op == 0x23 ||
                   (op >= 0x2d && op <= 0x31) || (op >= 0x44 && op <= 0x4a) ||
                   (op >= 0x90 && op <= 0xaf) || (op >= 0xd8 && op <= 0xe2)) {
            uint8_t r = inst >> 8;
            has_str[r] = 0; has_int[r] = 0; has_flt[r] = 0; is_cand[r] = 0;
        }

        if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)) {
            uint16_t midx = insns[pc + 1];
            int n_args = 0, args[6] = {-1, -1, -1, -1, -1, -1};
            if (op >= 0x6e && op <= 0x72) {
                n_args = (inst >> 12) & 0xF; if (n_args > 5) n_args = 5;
                uint16_t w2 = insns[pc + 2];
                args[0] = w2 & 0xF; args[1] = (w2 >> 4) & 0xF; args[2] = (w2 >> 8) & 0xF;
                args[3] = (w2 >> 12) & 0xF; args[4] = (inst >> 8) & 0xF;
            } else {
                n_args = inst >> 8; if (n_args > 6) n_args = 6;
                uint16_t r0 = insns[pc + 2];
                for (int a = 0; a < n_args; a++) args[a] = (r0 + a < 256) ? (int)(r0 + a) : -1;
            }

            uint8_t atype = (midx < d->meth_cnt) ? d->meth_api[midx] : 0;
            int is_multidex_wrap = 0;
            if (!atype && !method_calls_setter && n_args >= 1) {
                const char *cand_p = NULL;
                for (int a = 0; a < n_args; a++) {
                    if (args[a] >= 0 && has_str[args[a]] && is_cand[args[a]]) { cand_p = val_str[args[a]]; break; }
                }
                if (cand_p) {
                    atype = check_multidex_static_getter(d->dex, d->dex_sz, d->str_ids, d->str_cnt, d->type_ids, d->type_cnt,
                                                         d->proto_off, d->proto_cnt, d->meth_off, d->meth_cnt, midx, d->str_type_idx, cand_p);
                    if (atype) is_multidex_wrap = 1;
                }
            }
            uint64_t call_addr = (uint64_t)code_off + 16ULL + (uint64_t)pc * 2ULL;
            if (atype) {
                if (atype >= DEX_API_DC_BOOL && atype <= DEX_API_DC_PROP1) {
                    if (g_no_device_config) { pc += w; continue; }
                    int ns_pos = (op == 0x71 || op == 0x77) ? 0 : 1;
                    if (atype != DEX_API_DC_PROP1 && n_args > ns_pos + 1 &&
                        args[ns_pos] >= 0 && has_str[args[ns_pos]] && val_str[args[ns_pos]] &&
                        args[ns_pos + 1] >= 0 && has_str[args[ns_pos + 1]] && val_str[args[ns_pos + 1]]) {
                        const char *ns = val_str[args[ns_pos]], *fl = val_str[args[ns_pos + 1]];
                        size_t ns_len = strlen(ns), fl_len = strlen(fl);
                        int def_ok = (atype == DEX_API_DC_STR || atype == DEX_API_DC_FLOAT) ? 1 : (n_args >= ns_pos + 3);
                        if (def_ok && is_valid_dc_namespace(ns, ns_len) && is_dex_token_str(fl, fl_len)) {
                            last_dc_ns = ns;
                            char dc_pname[256];
                            snprintf(dc_pname, sizeof(dc_pname), "persist.device_config.%s.%s", ns, fl);
                            int d_idx = (n_args > ns_pos + 2) ? args[ns_pos + 2] : -1;
                            dex_emit_value(sink, d, midx, call_addr, is_multidex_wrap, dc_pname, atype, d_idx, val_int, val_flt, val_str, has_int, has_flt, has_str);
                            emit_dex_dc_token(sink, fl, fl_len, d->jar_name);
                        }
                    } else {
                        for (int a = 0; a < n_args; a++) {
                            if (args[a] >= 0 && has_str[args[a]] && val_str[args[a]]) {
                                const char *fl = val_str[args[a]]; size_t fl_len = strlen(fl);
                                if (is_dex_token_str(fl, fl_len)) {
                                    if (a == ns_pos && atype != DEX_API_DC_PROP1 && is_valid_dc_namespace(fl, fl_len)) last_dc_ns = fl;
                                    if (fl_len >= 10 && (strchr(fl, '_') || strchr(fl, '-') || strchr(fl, '.'))) {
                                        if (last_dc_ns && strcmp(last_dc_ns, fl) != 0) {
                                            char dc_pname[256];
                                            snprintf(dc_pname, sizeof(dc_pname), "persist.device_config.%s.%s", last_dc_ns, fl);
                                            int d_idx = (n_args > a + 1) ? args[a + 1] : -1;
                                            dex_emit_value(sink, d, midx, call_addr, is_multidex_wrap, dc_pname, atype, d_idx, val_int, val_flt, val_str, has_int, has_flt, has_str);
                                        }
                                        emit_dex_dc_token(sink, fl, fl_len, d->jar_name);
                                    }
                                }
                            }
                        }
                    }
                } else {
                    int k_pos = (atype == DEX_API_PERF && n_args >= 2) ? 1 : 0;
                    if (args[k_pos] < 0 || !has_str[args[k_pos]] || !is_cand[args[k_pos]]) {
                        for (int a = 0; a < n_args; a++) {
                            if (args[a] >= 0 && has_str[args[a]] && is_cand[args[a]]) { k_pos = a; break; }
                        }
                    }
                    if (n_args > k_pos && args[k_pos] >= 0 && has_str[args[k_pos]] && is_cand[args[k_pos]] && val_str[args[k_pos]]) {
                        int d_pos = (atype == DEX_API_PERF) ? ((n_args >= 3) ? 2 : 1) : (k_pos + 1);
                        int d_idx = (n_args > d_pos) ? args[d_pos] : -1;
                        dex_emit_value(sink, d, midx, call_addr, is_multidex_wrap, val_str[args[k_pos]], atype, d_idx, val_int, val_flt, val_str, has_int, has_flt, has_str);
                    }
                }
            }
        }
        pc += w;
    }
}

static void parse_dex_buffer(const uint8_t *dex, size_t dex_sz, const char *jar_name, OutSink *sink) {
    if (dex_sz < 112 || memcmp(dex, "dex\n", 4) != 0) return;
    const uint32_t *hdr = (const uint32_t *)dex;
    DexCtx d = {0};
    d.dex = dex; d.dex_end = dex + dex_sz; d.dex_sz = dex_sz; d.jar_name = jar_name;
    d.str_cnt = hdr[14]; uint32_t str_off = hdr[15];
    d.type_cnt = hdr[16]; uint32_t type_off = hdr[17];
    d.proto_cnt = hdr[18]; d.proto_off = hdr[19];
    d.field_cnt = hdr[20]; uint32_t field_off = hdr[21];
    d.meth_cnt = hdr[22]; d.meth_off = hdr[23];
    d.cls_cnt = hdr[24]; d.cls_off = hdr[25];
    d.str_type_idx = -1;

    if ((uint64_t)str_off + d.str_cnt * 4 > dex_sz || (uint64_t)type_off + d.type_cnt * 4 > dex_sz ||
        (uint64_t)d.proto_off + d.proto_cnt * 12 > dex_sz || (uint64_t)field_off + d.field_cnt * 8 > dex_sz ||
        (uint64_t)d.meth_off + d.meth_cnt * 8 > dex_sz || (uint64_t)d.cls_off + d.cls_cnt * 32 > dex_sz ||
        d.meth_cnt > 65536 || d.field_cnt > 65536) return;

    d.str_ids = (const uint32_t *)(dex + str_off);
    d.type_ids = (const uint32_t *)(dex + type_off);

    if (g_output_fmt == FMT_LEGACY && g_dedup_mode == DEDUP_NONE && sink->fp) {
        int has_writable_flags = 0;
        for (uint32_t c = 0; c < d.cls_cnt; c++) {
            uint32_t c_type_idx = *(const uint32_t *)(dex + d.cls_off + c * 32);
            const char *cdesc = (c_type_idx < d.type_cnt) ? dex_get_str(dex, dex_sz, d.str_ids, d.str_cnt, d.type_ids[c_type_idx], NULL) : NULL;
            if (cdesc && strstr(cdesc, "WritableFlags")) { has_writable_flags = 1; break; }
        }
        if (!has_writable_flags) {
            for (uint32_t i = 0; i < d.str_cnt; i++) {
                size_t slen = 0;
                const char *s = dex_get_str(dex, dex_sz, d.str_ids, d.str_cnt, i, &slen);
                if (!s || slen < 6 || slen > 91) continue;
                if (is_dex_prop_cand(s, slen)) {
                    if (prop_passes_filters(s)) fprintf(sink->fp, "__DEX_TOKEN__:%s=DYNAMIC_DEFAULT|%s\n", s, jar_name);
                } else if (is_lowercase_flag_token(s, slen)) {
                    emit_dex_dc_token(sink, s, slen, jar_name);
                }
            }
        }
    }

    d.str_perf = dex_find_str_bsearch(dex, dex_sz, d.str_ids, d.str_cnt, "perfGetProp");
    d.str_sysprop_dot = dex_find_str_bsearch(dex, dex_sz, d.str_ids, d.str_cnt, "android.os.SystemProperties");
    d.str_jls = dex_find_str_bsearch(dex, dex_sz, d.str_ids, d.str_cnt, "Ljava/lang/String;");
    d.str_on_prop_chg = dex_find_str_bsearch(dex, dex_sz, d.str_ids, d.str_cnt, "onPropertiesChanged");
    d.str_clinit = dex_find_str_bsearch(dex, dex_sz, d.str_ids, d.str_cnt, "<clinit>");

    int api_rc = dex_collect_api_methods(&d);
    if (api_rc == 0) return;

    d.field_prop = d.field_cnt > 0 ? calloc(d.field_cnt, sizeof(const char *)) : NULL;
    d.field_int = d.field_cnt > 0 ? calloc(d.field_cnt, sizeof(int64_t)) : NULL;
    d.field_flt = d.field_cnt > 0 ? calloc(d.field_cnt, sizeof(float)) : NULL;
    d.field_kind = d.field_cnt > 0 ? calloc(d.field_cnt, 1) : NULL;
    d.field_final = d.field_cnt > 0 ? calloc(d.field_cnt, 1) : NULL;
    d.str_cand_cache = d.str_cnt > 0 ? calloc(d.str_cnt, 1) : NULL;
    uint8_t *cls_flags = d.cls_cnt > 0 ? calloc(d.cls_cnt, 1) : NULL;
    uint8_t *meth_flags = d.meth_cnt > 0 ? calloc(d.meth_cnt, 1) : NULL;

    if (cls_flags && meth_flags) {
        dex_index_classes_pass1(&d, cls_flags, meth_flags);

        // Pass 2: simulate only methods flagged in Pass 1
        for (uint32_t c = 0; c < d.cls_cnt; c++) {
            if (cls_flags[c] & CF_WRITABLE_FLAGS) continue;
            uint32_t cdata_off = *(const uint32_t *)(dex + d.cls_off + c * 32 + 24);
            if (!cdata_off || cdata_off >= dex_sz) continue;
            int cls_calls_dc = (cls_flags[c] & CF_CALLS_DC) != 0;
            int cls_is_setter = (cls_flags[c] & CF_IS_SETTER) != 0;

            const uint8_t *p = dex + cdata_off;
            uint32_t sf_cnt = read_uleb128(&p, d.dex_end);
            uint32_t if_cnt = read_uleb128(&p, d.dex_end);
            uint32_t dm_cnt = read_uleb128(&p, d.dex_end);
            uint32_t vm_cnt = read_uleb128(&p, d.dex_end);

            if (g_output_fmt == FMT_LEGACY && g_dedup_mode == DEDUP_NONE && sink->fp && d.field_prop && !cls_is_setter && sf_cnt > 0) {
                const uint8_t *sp = p; uint32_t sf_idx = 0;
                for (uint32_t i = 0; i < sf_cnt && sp < d.dex_end; i++) {
                    sf_idx += read_uleb128(&sp, d.dex_end); read_uleb128(&sp, d.dex_end);
                    if (sf_idx < d.field_cnt && d.field_prop[sf_idx]) {
                        const char *fs = d.field_prop[sf_idx]; size_t flen = strlen(fs);
                        if (is_dex_prop_cand(fs, flen)) {
                            if (prop_passes_filters(fs)) fprintf(sink->fp, "__DEX_TOKEN__:%s=DYNAMIC_DEFAULT|%s\n", fs, jar_name);
                        } else if (cls_calls_dc) {
                            emit_dex_dc_token(sink, fs, flen, jar_name);
                        }
                    }
                }
            }
            for (uint32_t i = 0; i < (sf_cnt + if_cnt) * 2 && p < d.dex_end; i++) read_uleb128(&p, d.dex_end);

            uint32_t total_m = dm_cnt + vm_cnt, m_id = 0;
            for (uint32_t m = 0; m < total_m && p < d.dex_end; m++) {
                if (m == dm_cnt) m_id = 0;
                m_id += read_uleb128(&p, d.dex_end);
                read_uleb128(&p, d.dex_end);
                uint32_t code_off = read_uleb128(&p, d.dex_end);
                if (!code_off || (uint64_t)code_off + 16 > dex_sz || m_id >= d.meth_cnt) continue;
                uint8_t mf = meth_flags[m_id];
                uint8_t need = (uint8_t)(MF_CALLS_API | MF_CALLS_DC | MF_HAS_PROP_STR | (d.has_any_field_prop ? MF_HAS_SGET_OBJ : 0));
                if (!(mf & need) && !cls_calls_dc) continue;
                uint32_t insns_sz = *(const uint32_t *)(dex + code_off + 12);
                if (!insns_sz || (uint64_t)code_off + 16 + (uint64_t)insns_sz * 2 > dex_sz) continue;
                const uint16_t *insns = (const uint16_t *)(dex + code_off + 16);
                dex_simulate_method(&d, insns, insns_sz, code_off, (mf & MF_CALLS_SET) != 0, (cls_calls_dc || (mf & MF_CALLS_DC)) ? 1 : 0, sink);
            }
        }
    }

    free(cls_flags); free(meth_flags); free(d.str_cand_cache);
    free(d.field_prop); free(d.field_int); free(d.field_flt); free(d.field_kind); free(d.field_final);
    free(d.meth_api);
}

static inline uint16_t r16(const void *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static inline uint32_t r32(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static int process_vdex_buffer(const uint8_t *vdata, size_t vsz, const char *jname, OutSink *sink) {
    if (vsz < 128 || memcmp(vdata, "vdex", 4) != 0) return 0;
    int found = 0;
    for (size_t off = 16; off + 112 <= vsz; off += 4) {
        if (vdata[off] == 'd' && vdata[off + 1] == 'e' && vdata[off + 2] == 'x' && vdata[off + 3] == '\n' &&
            vdata[off + 4] == '0' && vdata[off + 7] == '\0') {
            uint32_t d_sz = r32(vdata + off + 32), h_sz = r32(vdata + off + 36);
            if (h_sz == 112 && d_sz >= 112 && (uint64_t)off + d_sz <= vsz) {
                parse_dex_buffer(vdata + off, d_sz, jname, sink);
                found++;
                off += ((d_sz + 3) & ~3u) - 4;
            }
        }
    }
    return found;
}

static void *dex_file_worker(void *arg) {
    (void)arg;
    while (1) {
        int pos = atomic_fetch_add_explicit(&g_next_dex_task, 1, memory_order_relaxed);
        if (pos >= g_dex_job_cnt) break;
        int idx = g_dex_order ? g_dex_order[pos] : pos;
        DexFileJob *job = &g_dex_jobs[idx];
        OutSink *sink = &job->sink;
        const char *path = job->path;

        if (g_dedup_mode == DEDUP_NONE) {
            sink->fp = open_memstream(&sink->buf, &sink->bsz);
            if (!sink->fp) {
                if (g_stats_mode) atomic_fetch_add_explicit(&g_stats.dex_skipped, 1, memory_order_relaxed);
                emit_progress("DEX", atomic_fetch_add_explicit(&g_dex_done, 1, memory_order_relaxed) + 1, g_dex_job_cnt, 0);
                continue;
            }
        }

        char jname_buf[300];
        const char *raw_name = strrchr(path, '/');
        raw_name = raw_name ? raw_name + 1 : path;
        const char *jname = (g_output_fmt != FMT_LEGACY) ? path : raw_name;
        if (g_output_fmt == FMT_LEGACY && !strcmp(raw_name, "base.apk") && raw_name > path) {
            const char *s2 = raw_name - 1;
            while (s2 > path && *(s2 - 1) != '/') s2--;
            size_t dlen = (size_t)(raw_name - 1 - s2);
            const char *dash = memchr(s2, '-', dlen);
            if (dash && (size_t)(dash - s2) < sizeof(jname_buf) - 5) {
                snprintf(jname_buf, sizeof(jname_buf), "%.*s.apk", (int)(dash - s2), s2);
                jname = jname_buf;
            }
        }

        // Fast-path: paired oat/arm64/<stem>.vdex
        int handled = 0;
        const char *ext = strrchr(raw_name, '.');
        if (ext && (!strcmp(ext, ".apk") || !strcmp(ext, ".jar")) && raw_name > path) {
            char vdex_path[1024];
            size_t dir_len = (size_t)(raw_name - path), stem_len = (size_t)(ext - raw_name);
            if (dir_len + stem_len + 20 < sizeof(vdex_path)) {
                snprintf(vdex_path, sizeof(vdex_path), "%.*soat/arm64/%.*s.vdex",
                         (int)dir_len, path, (int)stem_len, raw_name);
                int vfd = open(vdex_path, O_RDONLY);
                if (vfd >= 0) {
                    struct stat vst;
                    if (fstat(vfd, &vst) == 0 && S_ISREG(vst.st_mode) && vst.st_size >= 128) {
                        size_t vsz = (size_t)vst.st_size;
                        const uint8_t *vdata = mmap(NULL, vsz, PROT_READ, MAP_SHARED, vfd, 0);
                        close(vfd);
                        if (vdata != MAP_FAILED) {
                            if (process_vdex_buffer(vdata, vsz, jname, sink) > 0) handled = 1;
                            munmap((void *)vdata, vsz);
                        }
                    } else close(vfd);
                }
            }
        }

        if (!handled) {
            int fd = open(path, O_RDONLY);
            if (fd >= 0) {
                struct stat st;
                if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 112) {
                    size_t sz = (size_t)st.st_size;
                    const uint8_t *data = mmap(NULL, sz, PROT_READ, MAP_SHARED, fd, 0);
                    close(fd);
                    if (data != MAP_FAILED) {
                        if (!memcmp(data, "dex\n", 4)) {
                            parse_dex_buffer(data, sz, jname, sink);
                            handled = 1;
                        } else if (!memcmp(data, "vdex", 4)) {
                            if (process_vdex_buffer(data, sz, jname, sink) > 0) handled = 1;
                        } else {
                            size_t scan_back = sz > 65557 ? 65557 : sz;
                            const uint8_t *eocd = NULL;
                            for (size_t back = 22; back <= scan_back; back++) {
                                const uint8_t *p = data + sz - back;
                                if (p[0] == 'P' && p[1] == 'K' && p[2] == 5 && p[3] == 6) { eocd = p; break; }
                            }
                            if (eocd) {
                                uint16_t cd_cnt = r16(eocd + 10);
                                uint32_t cd_off = r32(eocd + 16);
                                if ((uint64_t)cd_off < sz) {
                                    const uint8_t *cd = data + cd_off, *end = data + sz;
                                    for (uint16_t e = 0; e < cd_cnt && cd + 46 <= end; e++) {
                                        if (cd[0] != 'P' || cd[1] != 'K' || cd[2] != 1 || cd[3] != 2) break;
                                        uint16_t meth = r16(cd + 10);
                                        uint32_t c_sz = r32(cd + 20), u_sz = r32(cd + 24);
                                        uint16_t fn_len = r16(cd + 28), ex_len = r16(cd + 30), cm_len = r16(cd + 32);
                                        uint32_t lhdr_off = r32(cd + 42);
                                        const char *fn = (const char *)(cd + 46);
                                        if (cd + 46 + fn_len <= end && fn_len >= 11 && !strncmp(fn, "classes", 7) && !strncmp(fn + fn_len - 4, ".dex", 4)) {
                                            if ((uint64_t)lhdr_off + 30 <= sz && data[lhdr_off] == 'P' && data[lhdr_off + 1] == 'K') {
                                                const uint8_t *lhdr = data + lhdr_off;
                                                uint32_t data_off = lhdr_off + 30 + r16(lhdr + 26) + r16(lhdr + 28);
                                                if ((uint64_t)data_off + c_sz <= sz) {
                                                    if (meth == 0 && (uint64_t)data_off + u_sz <= sz) {
                                                        parse_dex_buffer(data + data_off, u_sz, jname, sink);
                                                        handled = 1;
                                                    } else if (meth == 8 && u_sz > 0) {
                                                        uint8_t *decomp = malloc(u_sz);
                                                        if (decomp) {
                                                            z_stream strm = {0};
                                                            strm.next_in = (Bytef *)(data + data_off);
                                                            strm.avail_in = c_sz;
                                                            strm.next_out = decomp;
                                                            strm.avail_out = u_sz;
                                                            if (inflateInit2(&strm, -MAX_WBITS) == Z_OK) {
                                                                if (inflate(&strm, Z_FINISH) == Z_STREAM_END) {
                                                                    parse_dex_buffer(decomp, u_sz, jname, sink);
                                                                    handled = 1;
                                                                }
                                                                inflateEnd(&strm);
                                                            }
                                                            free(decomp);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        cd += 46 + fn_len + ex_len + cm_len;
                                    }
                                }
                            }
                        }
                        munmap((void *)data, sz);
                    }
                } else close(fd);
            }
        }
        if (g_stats_mode) {
            if (handled) atomic_fetch_add_explicit(&g_stats.dex_scanned, 1, memory_order_relaxed);
            else atomic_fetch_add_explicit(&g_stats.dex_skipped, 1, memory_order_relaxed);
        }
        if (sink->fp) { fclose(sink->fp); sink->fp = NULL; }
        emit_progress("DEX", atomic_fetch_add_explicit(&g_dex_done, 1, memory_order_relaxed) + 1, g_dex_job_cnt, 0);
    }
    return NULL;
}

static int cmp_dex_order_lpt(const void *a, const void *b) {
    int ia = *(const int *)a, ib = *(const int *)b;
    uint64_t sa = g_dex_jobs[ia].size, sb = g_dex_jobs[ib].size;
    return (sb > sa) - (sb < sa);
}

static int is_dex_target_path(const char *path) {
    if (!path) return 0;
    const char *bn = strrchr(path, '/');
    bn = bn ? bn + 1 : path;
    const char *ext = strrchr(bn, '.');
    if (!ext) return 0;
    return (!strcasecmp(ext, ".apk") || !strcasecmp(ext, ".jar") ||
            !strcasecmp(ext, ".dex") || !strcasecmp(ext, ".vdex"));
}

static const char *output_format_name(int fmt) {
    switch (fmt) {
        case FMT_TSV: return "tsv";
        case FMT_TSV_EXT: return "tsv-ext";
        case FMT_JSONL: return "jsonl";
        default: return "legacy";
    }
}

static const char *dedup_mode_name(int mode) {
    switch (mode) {
        case DEDUP_SOURCE: return "source";
        case DEDUP_GLOBAL: return "global";
        default: return "none";
    }
}

static void print_help(void) {
    printf("overridify-scan %s\n", SCANNER_VERSION);
    printf("Usage:\n");
    printf("  overridify-scan [OPTIONS] [-i] <REGEX|.> [FILES...]\n");
    printf("  overridify-scan [OPTIONS] --dex [FILES...]\n");
    printf("  overridify-scan [OPTIONS] --auto [FILES...]\n");
    printf("  overridify-scan [OPTIONS] --elf-targets-file <F|-> [--dex-targets-file <F|->]\n");
    printf("  overridify-scan [OPTIONS] -f <PATTERNS_FILE> [FILES...]\n\n");
    printf("Options:\n");
    printf("  --format <fmt>          Output format: legacy | tsv | tsv-ext | jsonl\n");
    printf("  --tsv                   Alias for --format tsv\n");
    printf("  --tsv-ext               Alias for --format tsv-ext (9 columns with metadata)\n");
    printf("  --jsonl                 Alias for --format jsonl (1 JSON object per line)\n");
    printf("  --dedup[=mode]          Deduplicate records: source (default) | global | prop | none\n");
    printf("  --keys-file <path|->    Exact property name filter (O(1) hash table, '-' for stdin)\n");
    printf("  --regex <pattern>       Filter property names by POSIX extended regex\n");
    printf("  --icase                 Case-insensitive matching for --regex\n");
    printf("  --threads <N>           Worker threads 1..%d (0 = auto online CPUs, default %d)\n", MAX_THREADS, DEFAULT_THREADS);
    printf("  --no-xso                Skip cross-SO XSO/sysprop pre-pass in ELF phase\n");
    printf("  --no-device-config      Skip DeviceConfig/Aconfig scanning in DEX phase\n");
    printf("  --targets-file <F|->    Load target paths from file or stdin ('-')\n");
    printf("  --elf-targets-file <F|-> Load ELF target paths (unified ELF+DEX mode)\n");
    printf("  --dex-targets-file <F|-> Load DEX target paths (unified ELF+DEX mode)\n");
    printf("  --auto                  Auto-route .apk/.jar/.dex/.vdex to DEX, rest to ELF\n");
    printf("  --progress              Emit PROG\\tphase\\tdone\\ttotal lines to stderr\n");
    printf("  --stats                 Emit structured STATS\\t... summary lines to stderr\n");
    printf("  -v, --version           Print scanner version and exit\n");
    printf("  -h, --help              Print this help message and exit\n\n");
    printf("Examples:\n");
    printf("  overridify-scan --tsv --targets-file elf.txt .\n");
    printf("  overridify-scan --format jsonl --dedup --elf-targets-file elf.txt --dex-targets-file dex.txt --stats\n");
    printf("  overridify-scan --tsv-ext --keys-file keys.txt --auto < targets.txt\n");
    printf("  cat targets.txt | overridify-scan --tsv --auto --targets-file -\n");
}

static void print_stats(void) {
    uint64_t raw = atomic_load_explicit(&g_stats.records_raw, memory_order_relaxed);
    uint64_t emitted = atomic_load_explicit(&g_stats.records_emitted, memory_order_relaxed);
    uint64_t dropped = (raw >= emitted) ? (raw - emitted) : 0;
    fprintf(stderr, "STATS\tmeta\tversion=%s\tformat=%s\tdedup=%s\tthreads=%d\tno_xso=%d\tno_dc=%d\n",
            SCANNER_VERSION, output_format_name(g_output_fmt), dedup_mode_name(g_dedup_mode),
            g_num_threads, g_no_xso, g_no_device_config);
    fprintf(stderr, "STATS\tfiles\telf_targets=%llu\telf_scanned=%llu\telf_skipped=%llu\tdex_targets=%llu\tdex_scanned=%llu\tdex_skipped=%llu\n",
            (unsigned long long)atomic_load_explicit(&g_stats.elf_targets, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&g_stats.elf_scanned, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&g_stats.elf_skipped, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&g_stats.dex_targets, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&g_stats.dex_scanned, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&g_stats.dex_skipped, memory_order_relaxed));
    fprintf(stderr, "STATS\ttime_ms\txso=%llu\telf=%llu\tdex=%llu\tdedup=%llu\ttotal=%llu\n",
            (unsigned long long)g_stats.t_xso_ms,
            (unsigned long long)g_stats.t_elf_ms,
            (unsigned long long)g_stats.t_dex_ms,
            (unsigned long long)g_stats.t_dedup_ms,
            (unsigned long long)g_stats.t_total_ms);
    fprintf(stderr, "STATS\trecords\traw=%llu\temitted=%llu\tdedup_dropped=%llu\tbool=%llu\tint=%llu\tfloat=%llu\tstr=%llu\tdyn=%llu\tsetter=%llu\tother=%llu\n",
            (unsigned long long)raw,
            (unsigned long long)emitted,
            (unsigned long long)dropped,
            (unsigned long long)atomic_load_explicit(&g_stats.out_bool, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&g_stats.out_int, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&g_stats.out_float, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&g_stats.out_str, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&g_stats.out_dyn, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&g_stats.out_setter, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&g_stats.out_other, memory_order_relaxed));
}

static void free_xso_and_sysprop_tables(void) {
    if (g_xso_syms) {
        for (int i = 0; i < g_xso_cnt; i++) {
            free(g_xso_syms[i].sym);
            free(g_xso_syms[i].prop);
        }
        free(g_xso_syms);
        g_xso_syms = NULL;
    }
    free(g_xso_ht); g_xso_ht = NULL;
    g_xso_cnt = 0; g_xso_cap = 0; g_xso_hsize = 0;

    if (g_sysprop_syms) {
        for (int i = 0; i < g_sysprop_cnt; i++) {
            free(g_sysprop_syms[i].sym);
            free(g_sysprop_syms[i].prop);
        }
        free(g_sysprop_syms);
        g_sysprop_syms = NULL;
    }
    free(g_sysprop_ht); g_sysprop_ht = NULL;
    g_sysprop_cnt = 0; g_sysprop_cap = 0; g_sysprop_hsize = 0;
}

static void run_elf_phase(char **elf_paths, int elf_cnt, OutSink **out_sinks, int *out_sink_cnt) {
    *out_sinks = NULL;
    *out_sink_cnt = 0;
    if (elf_cnt <= 0) return;

    g_files = elf_paths;
    g_num_files = elf_cnt;
    atomic_store_explicit(&g_stats.elf_targets, (uint64_t)elf_cnt, memory_order_relaxed);
    memset(g_seen_ino, 0, sizeof(g_seen_ino));

    if (!g_no_xso && elf_cnt >= 2) {
        uint64_t t0 = monotonic_ms();
        collect_xso_exports();
        g_stats.t_xso_ms += monotonic_ms() - t0;
        if (g_stats_mode && g_elf_order && g_elf_active_files < elf_cnt) {
            atomic_fetch_add_explicit(&g_stats.elf_skipped, (uint64_t)(elf_cnt - g_elf_active_files), memory_order_relaxed);
        }
    } else {
        g_file_skip = NULL;
        g_file_size = NULL;
        g_elf_order = NULL;
        g_elf_active_files = elf_cnt;
    }

    int total_work = g_elf_order ? g_elf_active_files : g_num_files;
    atomic_store_explicit(&g_next_file, 0, memory_order_relaxed);
    atomic_store_explicit(&g_elf_done, 0, memory_order_relaxed);
    emit_progress("ELF", 0, total_work, 1);

    g_elf_sinks = calloc((size_t)g_num_files, sizeof(OutSink));
    if (g_elf_sinks && total_work > 0) {
        uint64_t t1 = monotonic_ms();
        pthread_t th[MAX_THREADS];
        int nt = total_work < g_num_threads ? total_work : g_num_threads;
        if (nt < 1) nt = 1;
        for (int t = 0; t < nt; t++) pthread_create(&th[t], NULL, mt_worker, (void*)0);
        for (int t = 0; t < nt; t++) pthread_join(th[t], NULL);
        g_stats.t_elf_ms += monotonic_ms() - t1;
    }
    emit_progress("ELF", total_work, total_work, 1);

    if (g_dedup_mode == DEDUP_NONE) {
        if (g_elf_sinks) {
            for (int i = 0; i < g_num_files; i++) {
                if (g_elf_sinks[i].buf) {
                    fputs(g_elf_sinks[i].buf, stdout);
                    free(g_elf_sinks[i].buf);
                }
            }
            free(g_elf_sinks);
            g_elf_sinks = NULL;
        }
    } else {
        *out_sinks = g_elf_sinks;
        *out_sink_cnt = g_elf_sinks ? g_num_files : 0;
        g_elf_sinks = NULL;
    }

    free(g_file_skip); g_file_skip = NULL;
    free(g_file_size); g_file_size = NULL;
    free(g_elf_order); g_elf_order = NULL;
    g_elf_active_files = 0;
    free_xso_and_sysprop_tables();
}

static void run_dex_phase(char **dex_paths, int dex_cnt, OutSink **out_sinks, int *out_sink_cnt) {
    *out_sinks = NULL;
    *out_sink_cnt = 0;
    if (dex_cnt <= 0) return;

    atomic_store_explicit(&g_stats.dex_targets, (uint64_t)dex_cnt, memory_order_relaxed);
    memset(g_seen_ino, 0, sizeof(g_seen_ino));
    g_dex_jobs = calloc((size_t)dex_cnt, sizeof(DexFileJob));
    g_dex_job_cnt = 0;
    if (g_dex_jobs) {
        for (int a = 0; a < dex_cnt; a++) {
            const char *path = dex_paths[a];
            struct stat st;
            if (stat(path, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 22) {
                if (g_stats_mode) atomic_fetch_add_explicit(&g_stats.dex_skipped, 1, memory_order_relaxed);
                continue;
            }
            uint64_t ino_key = ((uint64_t)st.st_dev << 32) ^ (uint64_t)st.st_ino;
            if (ino_set_insert(g_seen_ino, ino_key)) {
                if (g_stats_mode) atomic_fetch_add_explicit(&g_stats.dex_skipped, 1, memory_order_relaxed);
                continue;
            }
            g_dex_jobs[g_dex_job_cnt].path = path;
            g_dex_jobs[g_dex_job_cnt].size = (uint64_t)st.st_size;
            memset(&g_dex_jobs[g_dex_job_cnt].sink, 0, sizeof(OutSink));
            g_dex_job_cnt++;
        }
    }

    if (g_dex_job_cnt > 0) {
        g_dex_order = malloc((size_t)g_dex_job_cnt * sizeof(int));
        if (g_dex_order) {
            for (int i = 0; i < g_dex_job_cnt; i++) g_dex_order[i] = i;
            if (g_dex_job_cnt > 1) qsort(g_dex_order, (size_t)g_dex_job_cnt, sizeof(int), cmp_dex_order_lpt);
        }
        atomic_store_explicit(&g_next_dex_task, 0, memory_order_relaxed);
        atomic_store_explicit(&g_dex_done, 0, memory_order_relaxed);
        emit_progress("DEX", 0, g_dex_job_cnt, 1);

        uint64_t t0 = monotonic_ms();
        pthread_t th[MAX_THREADS];
        int nt = g_dex_job_cnt < g_num_threads ? g_dex_job_cnt : g_num_threads;
        if (nt < 1) nt = 1;
        for (int t = 0; t < nt; t++) pthread_create(&th[t], NULL, dex_file_worker, NULL);
        for (int t = 0; t < nt; t++) pthread_join(th[t], NULL);
        g_stats.t_dex_ms += monotonic_ms() - t0;

        emit_progress("DEX", g_dex_job_cnt, g_dex_job_cnt, 1);

        if (g_dedup_mode == DEDUP_NONE) {
            for (int i = 0; i < g_dex_job_cnt; i++) {
                if (g_dex_jobs[i].sink.buf) {
                    fputs(g_dex_jobs[i].sink.buf, stdout);
                    free(g_dex_jobs[i].sink.buf);
                }
            }
        } else {
            OutSink *ds = calloc((size_t)g_dex_job_cnt, sizeof(OutSink));
            if (ds) {
                for (int i = 0; i < g_dex_job_cnt; i++) ds[i] = g_dex_jobs[i].sink;
                *out_sinks = ds;
                *out_sink_cnt = g_dex_job_cnt;
            }
        }
    }

    free(g_dex_order); g_dex_order = NULL;
    free(g_dex_jobs); g_dex_jobs = NULL;
    g_dex_job_cnt = 0;
}

static int parse_format_arg(const char *val) {
    if (!strcmp(val, "legacy")) { g_output_fmt = FMT_LEGACY; return 0; }
    if (!strcmp(val, "tsv")) { g_output_fmt = FMT_TSV; return 0; }
    if (!strcmp(val, "tsv-ext")) { g_output_fmt = FMT_TSV_EXT; return 0; }
    if (!strcmp(val, "jsonl")) { g_output_fmt = FMT_JSONL; return 0; }
    return -1;
}

static int parse_dedup_arg(const char *val) {
    if (!strcmp(val, "none")) { g_dedup_mode = DEDUP_NONE; return 0; }
    if (!strcmp(val, "source")) { g_dedup_mode = DEDUP_SOURCE; return 0; }
    if (!strcmp(val, "prop") || !strcmp(val, "global")) { g_dedup_mode = DEDUP_GLOBAL; return 0; }
    return -1;
}

static int parse_threads_arg(const char *val) {
    char *endp = NULL;
    long n = strtol(val, &endp, 10);
    if (!val[0] || !endp || *endp != '\0' || n < 0 || n > MAX_THREADS) return -1;
    if (n == 0) {
        long cpus = sysconf(_SC_NPROCESSORS_ONLN);
        if (cpus < 1) cpus = DEFAULT_THREADS;
        if (cpus > MAX_THREADS) cpus = MAX_THREADS;
        g_num_threads = (int)cpus;
    } else {
        g_num_threads = (int)n;
    }
    return 0;
}

static void push_path_ptr(char ***arr, int *cnt, int *cap, char *p) {
    if (*cnt >= *cap) {
        int ncap = *cap ? (*cap * 2) : 64;
        char **tmp = realloc(*arr, (size_t)ncap * sizeof(char *));
        if (!tmp) return;
        *arr = tmp;
        *cap = ncap;
    }
    (*arr)[(*cnt)++] = p;
}

static void free_owned_paths(char **arr, int cnt) {
    if (!arr) return;
    for (int i = 0; i < cnt; i++) free(arr[i]);
    free(arr);
}

int main(int argc, char **argv) {
    uint64_t t_start = monotonic_ms();
    char **file_targets = NULL;
    int file_targets_cnt = 0;
    char **elf_file_targets = NULL;
    int elf_file_targets_cnt = 0;
    char **dex_file_targets = NULL;
    int dex_file_targets_cnt = 0;
    int auto_mode = 0;
    int explicit_icase = 0;
    const char *explicit_regex = NULL;
    int stdin_used = 0;

    int arg_i = 1;
    while (arg_i < argc) {
        const char *a = argv[arg_i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            print_help();
            return 0;
        } else if (!strcmp(a, "-v") || !strcmp(a, "--version")) {
            printf("overridify-scan %s\n", SCANNER_VERSION);
            return 0;
        } else if (!strcmp(a, "--tsv")) {
            g_output_fmt = FMT_TSV;
            arg_i++;
        } else if (!strcmp(a, "--tsv-ext")) {
            g_output_fmt = FMT_TSV_EXT;
            arg_i++;
        } else if (!strcmp(a, "--jsonl")) {
            g_output_fmt = FMT_JSONL;
            arg_i++;
        } else if (!strcmp(a, "--format") && arg_i + 1 < argc) {
            if (parse_format_arg(argv[arg_i + 1]) != 0) {
                fprintf(stderr, "Invalid --format value: %s\n", argv[arg_i + 1]);
                return 2;
            }
            arg_i += 2;
        } else if (!strncmp(a, "--format=", 9)) {
            if (parse_format_arg(a + 9) != 0) {
                fprintf(stderr, "Invalid --format value: %s\n", a + 9);
                return 2;
            }
            arg_i++;
        } else if (!strcmp(a, "--dedup")) {
            g_dedup_mode = DEDUP_SOURCE;
            arg_i++;
        } else if (!strncmp(a, "--dedup=", 8)) {
            if (parse_dedup_arg(a + 8) != 0) {
                fprintf(stderr, "Invalid --dedup value: %s\n", a + 8);
                return 2;
            }
            arg_i++;
        } else if (!strcmp(a, "--keys-file") && arg_i + 1 < argc) {
            const char *kp = argv[arg_i + 1];
            if (!strcmp(kp, "-")) {
                if (stdin_used) { fprintf(stderr, "stdin ('-') can only be used once\n"); return 2; }
                stdin_used = 1;
            }
            if (load_keys_file(kp) != 0) {
                fprintf(stderr, "Failed to open keys file: %s\n", kp);
                return 2;
            }
            arg_i += 2;
        } else if (!strncmp(a, "--keys-file=", 12)) {
            const char *kp = a + 12;
            if (!strcmp(kp, "-")) {
                if (stdin_used) { fprintf(stderr, "stdin ('-') can only be used once\n"); return 2; }
                stdin_used = 1;
            }
            if (load_keys_file(kp) != 0) {
                fprintf(stderr, "Failed to open keys file: %s\n", kp);
                return 2;
            }
            arg_i++;
        } else if (!strcmp(a, "--regex") && arg_i + 1 < argc) {
            explicit_regex = argv[arg_i + 1];
            arg_i += 2;
        } else if (!strncmp(a, "--regex=", 8)) {
            explicit_regex = a + 8;
            arg_i++;
        } else if (!strcmp(a, "--icase")) {
            explicit_icase = 1;
            arg_i++;
        } else if (!strcmp(a, "--threads") && arg_i + 1 < argc) {
            if (parse_threads_arg(argv[arg_i + 1]) != 0) {
                fprintf(stderr, "Invalid --threads value: %s (expected 0..%d)\n", argv[arg_i + 1], MAX_THREADS);
                return 2;
            }
            arg_i += 2;
        } else if (!strncmp(a, "--threads=", 10)) {
            if (parse_threads_arg(a + 10) != 0) {
                fprintf(stderr, "Invalid --threads value: %s (expected 0..%d)\n", a + 10, MAX_THREADS);
                return 2;
            }
            arg_i++;
        } else if (!strcmp(a, "--no-xso")) {
            g_no_xso = 1;
            arg_i++;
        } else if (!strcmp(a, "--no-device-config")) {
            g_no_device_config = 1;
            arg_i++;
        } else if (!strcmp(a, "--progress")) {
            g_progress_mode = 1;
            arg_i++;
        } else if (!strcmp(a, "--stats")) {
            g_stats_mode = 1;
            arg_i++;
        } else if (!strcmp(a, "--auto")) {
            auto_mode = 1;
            arg_i++;
        } else if (!strcmp(a, "--targets-file") && arg_i + 1 < argc) {
            const char *tp = argv[arg_i + 1];
            if (!strcmp(tp, "-")) {
                if (stdin_used) { fprintf(stderr, "stdin ('-') can only be used once\n"); return 2; }
                stdin_used = 1;
            }
            if (load_targets_file(tp, &file_targets, &file_targets_cnt) != 0) {
                fprintf(stderr, "Failed to open targets file: %s\n", tp);
                return 2;
            }
            arg_i += 2;
        } else if (!strncmp(a, "--targets-file=", 15)) {
            const char *tp = a + 15;
            if (!strcmp(tp, "-")) {
                if (stdin_used) { fprintf(stderr, "stdin ('-') can only be used once\n"); return 2; }
                stdin_used = 1;
            }
            if (load_targets_file(tp, &file_targets, &file_targets_cnt) != 0) {
                fprintf(stderr, "Failed to open targets file: %s\n", tp);
                return 2;
            }
            arg_i++;
        } else if (!strcmp(a, "--elf-targets-file") && arg_i + 1 < argc) {
            const char *tp = argv[arg_i + 1];
            if (!strcmp(tp, "-")) {
                if (stdin_used) { fprintf(stderr, "stdin ('-') can only be used once\n"); return 2; }
                stdin_used = 1;
            }
            if (load_targets_file(tp, &elf_file_targets, &elf_file_targets_cnt) != 0) {
                fprintf(stderr, "Failed to open ELF targets file: %s\n", tp);
                return 2;
            }
            arg_i += 2;
        } else if (!strncmp(a, "--elf-targets-file=", 19)) {
            const char *tp = a + 19;
            if (!strcmp(tp, "-")) {
                if (stdin_used) { fprintf(stderr, "stdin ('-') can only be used once\n"); return 2; }
                stdin_used = 1;
            }
            if (load_targets_file(tp, &elf_file_targets, &elf_file_targets_cnt) != 0) {
                fprintf(stderr, "Failed to open ELF targets file: %s\n", tp);
                return 2;
            }
            arg_i++;
        } else if (!strcmp(a, "--dex-targets-file") && arg_i + 1 < argc) {
            const char *tp = argv[arg_i + 1];
            if (!strcmp(tp, "-")) {
                if (stdin_used) { fprintf(stderr, "stdin ('-') can only be used once\n"); return 2; }
                stdin_used = 1;
            }
            if (load_targets_file(tp, &dex_file_targets, &dex_file_targets_cnt) != 0) {
                fprintf(stderr, "Failed to open DEX targets file: %s\n", tp);
                return 2;
            }
            arg_i += 2;
        } else if (!strncmp(a, "--dex-targets-file=", 19)) {
            const char *tp = a + 19;
            if (!strcmp(tp, "-")) {
                if (stdin_used) { fprintf(stderr, "stdin ('-') can only be used once\n"); return 2; }
                stdin_used = 1;
            }
            if (load_targets_file(tp, &dex_file_targets, &dex_file_targets_cnt) != 0) {
                fprintf(stderr, "Failed to open DEX targets file: %s\n", tp);
                return 2;
            }
            arg_i++;
        } else if (!strcmp(a, "--dex") || !strcmp(a, "-f") || !strcmp(a, "-i")) {
            break;
        } else if (!strncmp(a, "--", 2)) {
            fprintf(stderr, "Unknown option: %s (try --help)\n", a);
            return 2;
        } else {
            break;
        }
    }

    int rem_argc = argc - arg_i;
    char **rem_argv = argv + arg_i;

    if (explicit_regex) {
        int rflags = REG_EXTENDED | REG_NOSUB | (explicit_icase ? REG_ICASE : 0);
        if (regcomp(&g_regex, explicit_regex, rflags) != 0) {
            fprintf(stderr, "Invalid --regex pattern: %s\n", explicit_regex);
            return 2;
        }
        g_use_regex = 1;
    }

    int exit_rc = 0;

    // Mode 1: Unified ELF+DEX (--auto or --elf-targets-file / --dex-targets-file)
    if (auto_mode || elf_file_targets_cnt > 0 || dex_file_targets_cnt > 0) {
        g_is_all = 1;
        char **elf_list = NULL; int elf_cnt = 0, elf_cap = 0;
        char **dex_list = NULL; int dex_cnt = 0, dex_cap = 0;
        for (int i = 0; i < elf_file_targets_cnt; i++) push_path_ptr(&elf_list, &elf_cnt, &elf_cap, elf_file_targets[i]);
        for (int i = 0; i < dex_file_targets_cnt; i++) push_path_ptr(&dex_list, &dex_cnt, &dex_cap, dex_file_targets[i]);
        if (auto_mode) {
            for (int i = 0; i < file_targets_cnt; i++) {
                if (is_dex_target_path(file_targets[i])) push_path_ptr(&dex_list, &dex_cnt, &dex_cap, file_targets[i]);
                else push_path_ptr(&elf_list, &elf_cnt, &elf_cap, file_targets[i]);
            }
            for (int i = 0; i < rem_argc; i++) {
                if (rem_argc == 1 && !strcmp(rem_argv[i], ".")) continue;
                if (is_dex_target_path(rem_argv[i])) push_path_ptr(&dex_list, &dex_cnt, &dex_cap, rem_argv[i]);
                else push_path_ptr(&elf_list, &elf_cnt, &elf_cap, rem_argv[i]);
            }
        } else {
            for (int i = 0; i < file_targets_cnt; i++) {
                if (is_dex_target_path(file_targets[i])) push_path_ptr(&dex_list, &dex_cnt, &dex_cap, file_targets[i]);
                else push_path_ptr(&elf_list, &elf_cnt, &elf_cap, file_targets[i]);
            }
            for (int i = 0; i < rem_argc; i++) {
                if (rem_argc == 1 && !strcmp(rem_argv[i], ".")) continue;
                if (is_dex_target_path(rem_argv[i])) push_path_ptr(&dex_list, &dex_cnt, &dex_cap, rem_argv[i]);
                else push_path_ptr(&elf_list, &elf_cnt, &elf_cap, rem_argv[i]);
            }
        }

        OutSink *elf_sinks = NULL; int elf_sink_cnt = 0;
        OutSink *dex_sinks = NULL; int dex_sink_cnt = 0;
        if (elf_cnt > 0) run_elf_phase(elf_list, elf_cnt, &elf_sinks, &elf_sink_cnt);
        if (dex_cnt > 0) run_dex_phase(dex_list, dex_cnt, &dex_sinks, &dex_sink_cnt);
        if (g_dedup_mode != DEDUP_NONE) {
            uint64_t td0 = monotonic_ms();
            dedup_and_flush(elf_sinks, elf_sink_cnt, dex_sinks, dex_sink_cnt, stdout);
            g_stats.t_dedup_ms = monotonic_ms() - td0;
            free(elf_sinks);
            free(dex_sinks);
        }
        free(elf_list);
        free(dex_list);
        goto finish;
    }

    // Mode 2: Legacy --dex
    if (rem_argc >= 1 && !strcmp(rem_argv[0], "--dex")) {
        int total_dex = file_targets_cnt + (rem_argc - 1);
        if (total_dex > 0) {
            char **all_dex = malloc((size_t)total_dex * sizeof(char *));
            if (!all_dex) { exit_rc = 1; goto finish; }
            int di = 0;
            for (int i = 0; i < file_targets_cnt; i++) all_dex[di++] = file_targets[i];
            for (int i = 1; i < rem_argc; i++) all_dex[di++] = rem_argv[i];
            OutSink *dex_sinks = NULL; int dex_sink_cnt = 0;
            run_dex_phase(all_dex, total_dex, &dex_sinks, &dex_sink_cnt);
            if (g_dedup_mode != DEDUP_NONE) {
                uint64_t td0 = monotonic_ms();
                dedup_and_flush(NULL, 0, dex_sinks, dex_sink_cnt, stdout);
                g_stats.t_dedup_ms = monotonic_ms() - td0;
                free(dex_sinks);
            }
            free(all_dex);
        }
        goto finish;
    }

    // Mode 3: Legacy -f radar
    if (rem_argc >= 2 && !strcmp(rem_argv[0], "-f")) {
        FILE *fp = fopen(rem_argv[1], "r"); if (!fp) { exit_rc = 1; goto finish; }
        size_t cap = 512;
        g_radar_pats = malloc(cap * sizeof(char*));
        g_radar_strict = malloc(cap * sizeof(int));
        if (!g_radar_pats || !g_radar_strict) { fclose(fp); exit_rc = 1; goto finish; }
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            line[strcspn(line, "\r\n")] = 0; if (!line[0]) continue;
            if ((size_t)g_radar_cnt >= cap) {
                size_t ncap = cap * 2;
                char **tp = realloc(g_radar_pats, ncap * sizeof(char*));
                int *ts = realloc(g_radar_strict, ncap * sizeof(int));
                if (!tp || !ts) break;
                g_radar_pats = tp; g_radar_strict = ts; cap = ncap;
            }
            if (!strncmp(line, "STRICT|", 7)) {
                g_radar_strict[g_radar_cnt] = 1;
                g_radar_pats[g_radar_cnt++] = strdup(line + 7);
            } else {
                g_radar_strict[g_radar_cnt] = 0;
                g_radar_pats[g_radar_cnt++] = strdup(line);
            }
        }
        fclose(fp);
        if (!g_radar_cnt) goto finish;
        g_radar_hsize = 1; while (g_radar_hsize < g_radar_cnt * 4) g_radar_hsize <<= 1;
        g_radar_ht = malloc(g_radar_hsize * sizeof(int)); memset(g_radar_ht, -1, g_radar_hsize * sizeof(int));
        g_radar_alive = calloc((size_t)g_radar_cnt, sizeof(_Atomic int));
        for (int i = 0; i < g_radar_cnt; i++) {
            uint32_t h = fnv1a(g_radar_pats[i]) & (g_radar_hsize - 1);
            while (g_radar_ht[h] != -1) h = (h + 1) & (g_radar_hsize - 1);
            g_radar_ht[h] = i;
        }
        int total_radar = file_targets_cnt + (rem_argc - 2);
        char **all_radar = total_radar > 0 ? malloc((size_t)total_radar * sizeof(char *)) : NULL;
        int ri = 0;
        for (int i = 0; i < file_targets_cnt; i++) all_radar[ri++] = file_targets[i];
        for (int i = 2; i < rem_argc; i++) all_radar[ri++] = rem_argv[i];
        g_files = all_radar; g_num_files = total_radar;
        atomic_store_explicit(&g_next_file, 0, memory_order_relaxed);
        memset(g_seen_ino, 0, sizeof(g_seen_ino));
        pthread_t th[MAX_THREADS];
        int nt = g_num_files < g_num_threads ? g_num_files : g_num_threads;
        if (nt < 1 && g_num_files > 0) nt = 1;
        for (int t = 0; t < nt; t++) pthread_create(&th[t], NULL, mt_worker, (void*)1);
        for (int t = 0; t < nt; t++) pthread_join(th[t], NULL);
        for (int i = 0; i < g_radar_cnt; i++) if (atomic_load_explicit(&g_radar_alive[i], memory_order_relaxed)) printf("%s\n", g_radar_pats[i]);
        free(all_radar);
        goto finish;
    }

    // Mode 4: Legacy ELF [-i] <REGEX|.> [FILES...] (also allows omitting '.' when --targets-file is given)
    {
        int arg_off = 0, rflags = REG_EXTENDED | REG_NOSUB | (explicit_icase ? REG_ICASE : 0);
        int pos_files = 0;
        if (rem_argc == 0 && file_targets_cnt > 0) {
            g_is_all = 1;
        } else {
            if (rem_argc >= 2 && !strcmp(rem_argv[0], "-i")) { rflags |= REG_ICASE; arg_off = 1; g_is_search = 1; }
            if (rem_argc < arg_off + 1) { exit_rc = 1; goto finish; }
            if (strcmp(rem_argv[arg_off], ".") == 0) g_is_all = 1;
            else if (!g_use_regex && regcomp(&g_regex, rem_argv[arg_off], rflags) == 0) g_use_regex = 1;
            pos_files = rem_argc - (arg_off + 1);
        }
        int total_elf = file_targets_cnt + pos_files;
        if (total_elf > 0) {
            char **all_elf = malloc((size_t)total_elf * sizeof(char *));
            if (!all_elf) { exit_rc = 1; goto finish; }
            int ei = 0;
            for (int i = 0; i < file_targets_cnt; i++) all_elf[ei++] = file_targets[i];
            for (int i = 0; i < pos_files; i++) all_elf[ei++] = rem_argv[arg_off + 1 + i];
            OutSink *elf_sinks = NULL; int elf_sink_cnt = 0;
            run_elf_phase(all_elf, total_elf, &elf_sinks, &elf_sink_cnt);
            if (g_dedup_mode != DEDUP_NONE) {
                uint64_t td0 = monotonic_ms();
                dedup_and_flush(elf_sinks, elf_sink_cnt, NULL, 0, stdout);
                g_stats.t_dedup_ms = monotonic_ms() - td0;
                free(elf_sinks);
            }
            free(all_elf);
        }
    }

finish:
    if (g_stats_mode) {
        g_stats.t_total_ms = monotonic_ms() - t_start;
        print_stats();
    }
    if (g_use_regex) regfree(&g_regex);
    free_keys_filter();
    free_owned_paths(file_targets, file_targets_cnt);
    free_owned_paths(elf_file_targets, elf_file_targets_cnt);
    free_owned_paths(dex_file_targets, dex_file_targets_cnt);
    return exit_rc;
}