













































#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int64_t i64;



static size_t g_live_bytes = 0;

static void rt_oom(void) {
    fprintf(stderr, "zeta_runtime: out of memory (live %zu Bytes)\n", g_live_bytes);
    abort();
}

static void rt_wipe(void *p, size_t n) {
    volatile unsigned char *bytes = (volatile unsigned char *)p;
    while (n--) *bytes++ = 0;
}
























typedef struct rt_blk {
    struct rt_blk *next;
    i64 gen;
    size_t n;
} rt_blk;

static rt_blk *g_blocks = NULL; 
static i64 g_gen = 0;           





static int g_trace = -1;


static void rt_trace(size_t n) {
    if (g_trace < 0) {
        const char *e = getenv("ZETA_ARENA_TRACE");
        g_trace = (e && e[0] && e[0] != '0') ? 1 : 0;
    }
    if (g_trace && n >= (size_t)(1u << 20)) {
        fprintf(stderr, "arena: alloc %zu bytes (live %zu, blocks)\n", n, g_live_bytes);
    }
}

static void *rt_alloc(size_t n) {
    rt_trace(n);
    rt_blk *b = (rt_blk *)malloc(sizeof(rt_blk) + (n ? n : 1));
    if (!b) rt_oom();
    b->gen = g_gen;
    b->n = n;
    b->next = g_blocks;
    g_blocks = b;
    g_live_bytes += n;
    return (void *)(b + 1);
}

static void rt_free(void *p);

static void *rt_realloc(void *p, size_t n) {
    if (!p) return rt_alloc(n);
    rt_blk *b = ((rt_blk *)p) - 1;
    void *next = rt_alloc(n);
    rt_blk *nb = ((rt_blk *)next) - 1;
    nb->gen = b->gen;
    size_t old_n = b->n;
    if (old_n && n) memcpy(next, p, old_n < n ? old_n : n);
    rt_free(p);
    return next;
}


static void rt_free(void *p) {
    if (!p) return;
    rt_blk *b = ((rt_blk *)p) - 1;
    if (g_blocks == b) {
        g_blocks = b->next;
    } else {
        rt_blk *cur = g_blocks;
        while (cur && cur->next != b) cur = cur->next;
        if (!cur) return; 
        cur->next = b->next;
    }
    rt_wipe(p, b->n ? b->n : 1);
    rt_wipe(b, sizeof(*b));
    free(b);
}


i64 zeta_arena_reset(void) {
    rt_blk **pp = &g_blocks;
    i64 freed = 0;
    while (*pp) {
        rt_blk *b = *pp;
        if (b->gen == g_gen) {
            rt_blk *next = b->next;
            rt_wipe(b + 1, b->n ? b->n : 1);
            rt_wipe(b, sizeof(*b));
            free(b);
            *pp = next;
            freed++;
        } else {
            pp = &b->next;
        }
    }
    g_gen++;
    return freed;
}


i64 zeta_arena_live(void) {
    i64 n = 0;
    for (rt_blk *b = g_blocks; b; b = b->next) {
        if (b->gen == g_gen) n++;
    }
    return n;
}







i64 zeta_arena_keep(i64 p) {
    if (!p) return 0;
    rt_blk *b = ((rt_blk *)(intptr_t)p) - 1;
    for (rt_blk *cur = g_blocks; cur; cur = cur->next) {
        if (cur == b) {
            b->gen = -1;
            return 1;
        }
    }
    return 0;
}












i64 runtime_malloc(i64 n) {
    return (i64)(intptr_t)rt_alloc((size_t)(n > 0 ? n : 0));
}

i64 runtime_calloc(i64 count, i64 size) {
    size_t bytes = (size_t)(count > 0 ? count : 0) * (size_t)(size > 0 ? size : 0);
    void *p = rt_alloc(bytes);
    memset(p, 0, bytes);
    return (i64)(intptr_t)p;
}

i64 runtime_realloc(i64 p, i64 n) {
    return (i64)(intptr_t)rt_realloc((void *)(intptr_t)p, (size_t)(n > 0 ? n : 0));
}

void runtime_free(i64 p) {
    rt_free((void *)(intptr_t)p);
}















#define MAP_MIN_CAP 8

typedef struct {
    i64 *keys;
    i64 *vals;
    uint8_t *used;
    size_t cap;   
    size_t len;
    i64 next;     
} zmap;























static zmap *g_null_map = NULL;

void *map_new(void);

static zmap *map_resolve(void *mp) {
    if (mp) return (zmap *)mp;
    if (!g_null_map) g_null_map = (zmap *)map_new();
    return g_null_map;
}

static size_t map_slot(const zmap *m, i64 key) {
    uint64_t h = (uint64_t)key;
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return (size_t)h & (m->cap - 1);
}

static void map_grow(zmap *m) {
    size_t old_cap = m->cap;
    i64 *ok = m->keys, *ov = m->vals;
    uint8_t *ou = m->used;

    m->cap = old_cap * 2;
    m->keys = (i64 *)rt_alloc(m->cap * sizeof(i64));
    m->vals = (i64 *)rt_alloc(m->cap * sizeof(i64));
    m->used = (uint8_t *)rt_alloc(m->cap);
    memset(m->used, 0, m->cap);

    for (size_t i = 0; i < old_cap; i++) {
        if (!ou[i]) continue;
        size_t s = map_slot(m, ok[i]);
        while (m->used[s]) s = (s + 1) & (m->cap - 1);
        m->used[s] = 1;
        m->keys[s] = ok[i];
        m->vals[s] = ov[i];
    }
    rt_free(ok);
    rt_free(ov);
    rt_free(ou);
}

void *map_new(void) {
    zmap *m = (zmap *)rt_alloc(sizeof(zmap));
    m->cap = MAP_MIN_CAP;
    m->len = 0;
    m->next = 0;
    m->keys = (i64 *)rt_alloc(m->cap * sizeof(i64));
    m->vals = (i64 *)rt_alloc(m->cap * sizeof(i64));
    m->used = (uint8_t *)rt_alloc(m->cap);
    memset(m->used, 0, m->cap);
    return m;
}

void map_insert(void *mp, i64 key, i64 val) {
    zmap *m = map_resolve(mp);
    if (!m) return;
    if (m->len * 2 >= m->cap) map_grow(m);
    size_t s = map_slot(m, key);
    while (m->used[s] && m->keys[s] != key) s = (s + 1) & (m->cap - 1);
    if (!m->used[s]) {
        m->used[s] = 1;
        m->keys[s] = key;
        m->len++;
    }
    m->vals[s] = val;
}

i64 map_get(void *mp, i64 key) {
    zmap *m = map_resolve(mp);
    if (!m) return 0;
    size_t s = map_slot(m, key);
    while (m->used[s]) {
        if (m->keys[s] == key) return m->vals[s];
        s = (s + 1) & (m->cap - 1);
    }
    return 0; 
}

void map_free(void *mp) {
    zmap *m = (zmap *)mp;
    if (!m) return;
    rt_free(m->keys);
    rt_free(m->vals);
    rt_free(m->used);
    rt_free(m);
}

































#define ARR_MAGIC  0x41525241594D4147ULL
#define ARR_CANARY 0xDEADBEEFCAFEF00DULL
#define ARR_HDR    32 

typedef struct {
    uint64_t magic;
    uint64_t capacity;
    uint64_t len;
    uint64_t canary;
} arrhdr; 

static arrhdr *arr_hdr(i64 handle) {
    return (arrhdr *)(void *)((char *)(intptr_t)handle - ARR_HDR);
}
static i64 *arr_data(i64 handle) { return (i64 *)(intptr_t)handle; }

static i64 arr_alloc(i64 capacity) {
    if (capacity < 0) capacity = 0;
    uint64_t cap = capacity ? (uint64_t)capacity : 8;
    char *block = (char *)rt_alloc(ARR_HDR + (size_t)cap * sizeof(i64));
    arrhdr *h = (arrhdr *)block;
    h->magic = ARR_MAGIC;
    h->capacity = cap;
    h->len = (uint64_t)capacity;
    h->canary = ARR_CANARY;
    i64 *d = (i64 *)(block + ARR_HDR);
    for (uint64_t i = 0; i < cap; i++) d[i] = 0;
    return (i64)(intptr_t)d;
}

static void arr_ensure(i64 handle, i64 need) {
    arrhdr *h = arr_hdr(handle);
    if ((uint64_t)need <= h->capacity) return;
    uint64_t old_cap = h->capacity;
    uint64_t cap = old_cap ? old_cap : 8;
    while (cap < (uint64_t)need) cap *= 2;
    char *block = (char *)rt_realloc((void *)h, ARR_HDR + (size_t)cap * sizeof(i64));
    h = (arrhdr *)block;
    i64 *d = (i64 *)(block + ARR_HDR);
    for (uint64_t i = old_cap; i < cap; i++) d[i] = 0;
    h->capacity = cap;
}

i64 array_new(i64 len, i64 elem_size) {
    (void)elem_size; 
    return arr_alloc(len);
}

i64 array_len(i64 handle) {
    if (!handle) return 0;
    return (i64)arr_hdr(handle)->len;
}

i64 array_get(i64 handle, i64 index) {
    if (!handle || index < 0 || (uint64_t)index >= arr_hdr(handle)->len) return 0;
    return arr_data(handle)[index];
}

void array_set(i64 handle, i64 index, i64 value) {
    if (!handle || index < 0) return;
    arr_ensure(handle, index + 1);
    arr_data(handle)[index] = value;
    if ((uint64_t)(index + 1) > arr_hdr(handle)->len) arr_hdr(handle)->len = (uint64_t)(index + 1);
}

void array_set_len(i64 handle, i64 len) {
    if (!handle || len < 0) return;
    arr_ensure(handle, len);
    arrhdr *h = arr_hdr(handle);
    for (uint64_t i = h->len; i < (uint64_t)len; i++) arr_data(handle)[i] = 0;
    h->len = (uint64_t)len;
}

i64 array_push(i64 handle, i64 value) {
    if (!handle) return 0;
    i64 n = array_len(handle);
    arr_ensure(handle, n + 1);
    arr_data(handle)[n] = value;
    arr_hdr(handle)->len = (uint64_t)(n + 1);
    return n + 1;
}

void array_free(i64 handle) {
    if (!handle) return;
    rt_free(arr_hdr(handle));
}









i64 array_repeat(i64 value, i64 size) {
    if (size <= 0) return arr_alloc(0);
    i64 handle = arr_alloc(size);
    if (!handle) return 0;
    i64 *d = arr_data(handle);
    for (i64 i = 0; i < size; i++) d[i] = value;
    arr_hdr(handle)->len = (uint64_t)size;
    return handle;
}



void flush(void) {
    fflush(stdout);
    fflush(stderr);
}









i64 read_i64(void) {
    char buf[64];
    if (!fgets(buf, (int)sizeof(buf), stdin)) return -1;
    char *end = buf;
    long v = strtol(buf, &end, 10);
    if (end == buf) return -1;
    return (i64)v;
}

















#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>


#define ZETA_Z_BUF_ERROR (-5)


i64 mem_get(i64 base, i64 index) {
    if (!base) return 0;
    return ((const i64 *)(intptr_t)base)[index];
}


i64 mem_get8(i64 base, i64 offset) {
    if (!base) return -1;
    return (i64)((const unsigned char *)(intptr_t)base)[offset];
}

void mem_set(i64 base, i64 index, i64 value) {
    if (!base) return;
    ((i64 *)(intptr_t)base)[index] = value;
}

void mem_set8(i64 base, i64 offset, i64 value) {
    if (!base) return;
    ((unsigned char *)(intptr_t)base)[offset] = (unsigned char)value;
}


i64 fs_read_bytes(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        close(fd);
        return -1;
    }
    i64 len = (i64)st.st_size;
    unsigned char *buf = (unsigned char *)malloc((size_t)len + 8);
    if (!buf) {
        close(fd);
        return -1;
    }
    i64 got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + 8 + got, (size_t)(len - got));
        if (n <= 0) break;
        got += n;
    }
    close(fd);
    *(i64 *)buf = got;
    return (i64)(intptr_t)buf;
}


i64 fs_write_bytes(const char *path, i64 data, i64 len) {
    if (!data || len < 0) return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    i64 done = 0;
    while (done < len) {
        ssize_t n = write(fd, (const void *)(intptr_t)(data + done), (size_t)(len - done));
        if (n <= 0) {
            close(fd);
            return -1;
        }
        done += n;
    }
    close(fd);
    return 0;
}








extern int uncompress(unsigned char *dest, unsigned long *destLen,
                      const unsigned char *source, unsigned long sourceLen);

i64 zlib_uncompress(i64 src, i64 src_len) {
    if (!src || src_len <= 0) return -1;
    unsigned long cap = (unsigned long)src_len * 8u + 4096u;
    for (int attempt = 0; attempt < 8; attempt++) {
        unsigned char *out = (unsigned char *)malloc((size_t)cap + 8u);
        if (!out) return -1;
        unsigned long out_len = cap;
        int rc = uncompress(out + 8, &out_len,
                            (const unsigned char *)(intptr_t)src, (unsigned long)src_len);
        if (rc == 0) {
            *(i64 *)out = (i64)out_len;
            return (i64)(intptr_t)out;
        }
        free(out);
        if (rc != ZETA_Z_BUF_ERROR) return -1;
        cap *= 4u;
    }
    return -1;
}
