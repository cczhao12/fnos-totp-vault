// TOTP 备份箱：极简的动态码查看器（飞牛统一网关版）。
// 导入 2FAS（.2fas）备份后直接在页面显示动态码，并支持把备份原样导出。
// 单文件 C99，零第三方依赖；只监听 Unix Socket（app.sock），不开放任何 TCP 端口。
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "index_html.h"

// ---------- 基础工具 ----------

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) {
        fputs("out of memory\n", stderr);
        exit(1);
    }
    return p;
}

static void *xrealloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q) {
        fputs("out of memory\n", stderr);
        exit(1);
    }
    return q;
}

static char *xstrndup(const char *s, size_t n) {
    char *p = xmalloc(n + 1);
    memcpy(p, s, n);
    p[n] = 0;
    return p;
}

typedef struct {
    char *p;
    size_t n, cap;
} Buf;

static void b_reserve(Buf *b, size_t extra) {
    if (extra > SIZE_MAX - b->n - 1) {
        fputs("out of memory\n", stderr);
        exit(1);
    }
    size_t need = b->n + extra + 1;
    if (need <= b->cap) return;
    size_t cap = b->cap ? b->cap : 128;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    b->p = xrealloc(b->p, cap);
    b->cap = cap;
}

static void b_add(Buf *b, const void *d, size_t n) {
    b_reserve(b, n);
    if (n) memcpy(b->p + b->n, d, n);
    b->n += n;
    b->p[b->n] = 0;
}

static void b_str(Buf *b, const char *s) { b_add(b, s, strlen(s)); }

static void b_ch(Buf *b, char c) { b_add(b, &c, 1); }

static void b_int(Buf *b, long long v) {
    char t[32];
    snprintf(t, sizeof t, "%lld", v);
    b_str(b, t);
}

static void b_json_str(Buf *b, const char *s) {
    b_ch(b, '"');
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
        case '"': b_str(b, "\\\""); break;
        case '\\': b_str(b, "\\\\"); break;
        case '\b': b_str(b, "\\b"); break;
        case '\f': b_str(b, "\\f"); break;
        case '\n': b_str(b, "\\n"); break;
        case '\r': b_str(b, "\\r"); break;
        case '\t': b_str(b, "\\t"); break;
        default:
            if (*p < 0x20) {
                char t[8];
                snprintf(t, sizeof t, "\\u%04x", *p);
                b_str(b, t);
            } else {
                b_ch(b, (char)*p);
            }
        }
    }
    b_ch(b, '"');
}

// ---------- SHA1 / SHA256 / SHA512 ----------

static uint32_t rol32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static uint64_t ror64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

// ---- SHA1 ----
typedef struct {
    uint32_t h[5];
    uint64_t len;
    uint8_t buf[64];
    size_t blen;
} Sha1;

static void sha1_init(Sha1 *c) {
    c->h[0] = 0x67452301;
    c->h[1] = 0xEFCDAB89;
    c->h[2] = 0x98BADCFE;
    c->h[3] = 0x10325476;
    c->h[4] = 0xC3D2E1F0;
    c->len = 0;
    c->blen = 0;
}

static void sha1_compress(Sha1 *c, const uint8_t *p) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    for (int i = 16; i < 80; i++) w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3], e = c->h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & cc) | ((~b) & d);
            k = 0x5A827999;
        } else if (i < 40) {
            f = b ^ cc ^ d;
            k = 0x6ED9EBA1;
        } else if (i < 60) {
            f = (b & cc) | (b & d) | (cc & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ cc ^ d;
            k = 0xCA62C1D6;
        }
        uint32_t t = rol32(a, 5) + f + e + k + w[i];
        e = d;
        d = cc;
        cc = rol32(b, 30);
        b = a;
        a = t;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
}

static void sha1_update(Sha1 *c, const void *data, size_t n) {
    const uint8_t *p = data;
    c->len += n;
    if (c->blen) {
        size_t take = 64 - c->blen;
        if (take > n) take = n;
        memcpy(c->buf + c->blen, p, take);
        c->blen += take;
        p += take;
        n -= take;
        if (c->blen == 64) {
            sha1_compress(c, c->buf);
            c->blen = 0;
        }
    }
    while (n >= 64) {
        sha1_compress(c, p);
        p += 64;
        n -= 64;
    }
    if (n) {
        memcpy(c->buf, p, n);
        c->blen = n;
    }
}

static void sha1_final(Sha1 *c, uint8_t out[20]) {
    uint64_t bits = c->len * 8;
    size_t padn = c->blen < 56 ? 56 - c->blen : 120 - c->blen;
    uint8_t pad[128];
    memset(pad, 0, padn);
    pad[0] = 0x80;
    uint8_t lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
    size_t total = c->len;
    sha1_update(c, pad, padn);
    sha1_update(c, lb, 8);
    c->len = total;
    for (int i = 0; i < 5; i++) {
        out[i * 4] = (uint8_t)(c->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)c->h[i];
    }
}

// ---- SHA256 ----
typedef struct {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    size_t blen;
} Sha256;

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static void sha256_init(Sha256 *c) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, iv, sizeof iv);
    c->len = 0;
    c->blen = 0;
}

static void sha256_compress(Sha256 *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
    c->h[5] += f;
    c->h[6] += g;
    c->h[7] += h;
}

static void sha256_update(Sha256 *c, const void *data, size_t n) {
    const uint8_t *p = data;
    c->len += n;
    if (c->blen) {
        size_t take = 64 - c->blen;
        if (take > n) take = n;
        memcpy(c->buf + c->blen, p, take);
        c->blen += take;
        p += take;
        n -= take;
        if (c->blen == 64) {
            sha256_compress(c, c->buf);
            c->blen = 0;
        }
    }
    while (n >= 64) {
        sha256_compress(c, p);
        p += 64;
        n -= 64;
    }
    if (n) {
        memcpy(c->buf, p, n);
        c->blen = n;
    }
}

static void sha256_final(Sha256 *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    size_t padn = c->blen < 56 ? 56 - c->blen : 120 - c->blen;
    uint8_t pad[128];
    memset(pad, 0, padn);
    pad[0] = 0x80;
    uint8_t lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
    size_t total = c->len;
    sha256_update(c, pad, padn);
    sha256_update(c, lb, 8);
    c->len = total;
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(c->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)c->h[i];
    }
}

// ---- SHA512 ----
typedef struct {
    uint64_t h[8];
    uint64_t len_lo, len_hi;
    uint8_t buf[128];
    size_t blen;
} Sha512;

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static void sha512_init(Sha512 *c) {
    static const uint64_t iv[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
                                   0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                                   0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
    memcpy(c->h, iv, sizeof iv);
    c->len_lo = c->len_hi = 0;
    c->blen = 0;
}

static void sha512_compress(Sha512 *c, const uint8_t *p) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint64_t)p[i * 8] << 56) | ((uint64_t)p[i * 8 + 1] << 48) | ((uint64_t)p[i * 8 + 2] << 40) |
               ((uint64_t)p[i * 8 + 3] << 32) | ((uint64_t)p[i * 8 + 4] << 24) | ((uint64_t)p[i * 8 + 5] << 16) |
               ((uint64_t)p[i * 8 + 6] << 8) | (uint64_t)p[i * 8 + 7];
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = ror64(w[i - 15], 1) ^ ror64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = ror64(w[i - 2], 19) ^ ror64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint64_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + S1 + ch + K512[i] + w[i];
        uint64_t S0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39);
        uint64_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint64_t t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
    c->h[5] += f;
    c->h[6] += g;
    c->h[7] += h;
}

static void sha512_update(Sha512 *c, const void *data, size_t n) {
    const uint8_t *p = data;
    uint64_t old = c->len_lo;
    c->len_lo += (uint64_t)n;
    if (c->len_lo < old) c->len_hi++;
    if (c->blen) {
        size_t take = 128 - c->blen;
        if (take > n) take = n;
        memcpy(c->buf + c->blen, p, take);
        c->blen += take;
        p += take;
        n -= take;
        if (c->blen == 128) {
            sha512_compress(c, c->buf);
            c->blen = 0;
        }
    }
    while (n >= 128) {
        sha512_compress(c, p);
        p += 128;
        n -= 128;
    }
    if (n) {
        memcpy(c->buf, p, n);
        c->blen = n;
    }
}

static void sha512_final(Sha512 *c, uint8_t out[64]) {
    uint64_t bits_hi = (c->len_hi << 3) | (c->len_lo >> 61);
    uint64_t bits_lo = c->len_lo << 3;
    size_t padn = c->blen < 112 ? 112 - c->blen : 240 - c->blen;
    uint8_t pad[256];
    memset(pad, 0, padn);
    pad[0] = 0x80;
    uint8_t lb[16];
    for (int i = 0; i < 8; i++) {
        lb[i] = (uint8_t)(bits_hi >> (56 - 8 * i));
        lb[8 + i] = (uint8_t)(bits_lo >> (56 - 8 * i));
    }
    uint64_t slo = c->len_lo, shi = c->len_hi;
    sha512_update(c, pad, padn);
    sha512_update(c, lb, 16);
    c->len_lo = slo;
    c->len_hi = shi;
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 8; j++) out[i * 8 + j] = (uint8_t)(c->h[i] >> (56 - 8 * j));
    }
}

// ---- 通用哈希 / HMAC ----
enum { ALG_SHA1 = 1, ALG_SHA256 = 2, ALG_SHA512 = 3 };

typedef struct {
    int alg;
    union {
        Sha1 s1;
        Sha256 s256;
        Sha512 s512;
    } u;
} HCtx;

static void hc_init(HCtx *c, int alg) {
    c->alg = alg;
    if (alg == ALG_SHA256)
        sha256_init(&c->u.s256);
    else if (alg == ALG_SHA512)
        sha512_init(&c->u.s512);
    else
        sha1_init(&c->u.s1);
}

static void hc_update(HCtx *c, const void *d, size_t n) {
    if (c->alg == ALG_SHA256)
        sha256_update(&c->u.s256, d, n);
    else if (c->alg == ALG_SHA512)
        sha512_update(&c->u.s512, d, n);
    else
        sha1_update(&c->u.s1, d, n);
}

static void hc_final(HCtx *c, uint8_t *out) {
    if (c->alg == ALG_SHA256)
        sha256_final(&c->u.s256, out);
    else if (c->alg == ALG_SHA512)
        sha512_final(&c->u.s512, out);
    else
        sha1_final(&c->u.s1, out);
}

static size_t alg_block(int alg) { return alg == ALG_SHA512 ? 128 : 64; }
static size_t alg_dlen(int alg) { return alg == ALG_SHA1 ? 20 : (alg == ALG_SHA256 ? 32 : 64); }

static void hmac_calc(int alg, const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen,
                      uint8_t *out) {
    size_t B = alg_block(alg), D = alg_dlen(alg);
    uint8_t k[128];
    memset(k, 0, sizeof k);
    if (klen > B) {
        HCtx h;
        hc_init(&h, alg);
        hc_update(&h, key, klen);
        hc_final(&h, k);
    } else {
        memcpy(k, key, klen);
    }
    uint8_t ip[128], op[128], inner[64];
    for (size_t i = 0; i < B; i++) {
        ip[i] = (uint8_t)(k[i] ^ 0x36);
        op[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    HCtx h;
    hc_init(&h, alg);
    hc_update(&h, ip, B);
    hc_update(&h, msg, mlen);
    hc_final(&h, inner);
    hc_init(&h, alg);
    hc_update(&h, op, B);
    hc_update(&h, inner, D);
    hc_final(&h, out);
    memset(k, 0, sizeof k);
    memset(ip, 0, sizeof ip);
    memset(op, 0, sizeof op);
    memset(inner, 0, sizeof inner);
    memset(&h, 0, sizeof h);
}

// ---------- 极简 JSON 解析（生成带位置的 token 树） ----------

enum { J_OBJ = 1, J_ARR = 2, J_STR = 3, J_PRIM = 4 };

typedef struct {
    int type;
    int start;  // 字符串：内容起点（引号之后）；其他：token 起点
    int end;    // 字符串：内容终点（引号处）；其他：token 结束后一位
    int nchild; // 对象：键值对数量；数组：元素数量
} JTok;

typedef struct {
    const char *s;
    size_t len, pos;
    JTok *t;
    int n, cap;
} JP;

static int jp_push(JP *p, int type, int start, int end) {
    if (p->n == p->cap) {
        int nc = p->cap ? p->cap * 2 : 128;
        p->t = xrealloc(p->t, (size_t)nc * sizeof(JTok));
        p->cap = nc;
    }
    int i = p->n++;
    p->t[i].type = type;
    p->t[i].start = start;
    p->t[i].end = end;
    p->t[i].nchild = 0;
    return i;
}

static void jp_ws(JP *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
            p->pos++;
        else
            break;
    }
}

static int jp_string(JP *p) {
    size_t st = p->pos + 1, i = st;
    while (i < p->len) {
        unsigned char c = (unsigned char)p->s[i];
        if (c == '"') {
            p->pos = i + 1;
            return jp_push(p, J_STR, (int)st, (int)i);
        }
        if (c < 0x20) return -1;
        if (c == '\\') {
            i++;
            if (i >= p->len) return -1;
            char e = p->s[i];
            if (e == 'u') {
                if (i + 4 >= p->len) return -1;
                for (int k = 1; k <= 4; k++)
                    if (!isxdigit((unsigned char)p->s[i + k])) return -1;
                i += 5;
                continue;
            }
            if (!strchr("\"\\/bfnrt", e)) return -1;
            i++;
            continue;
        }
        i++;
    }
    return -1;
}

static int jp_value(JP *p, int depth);

static int jp_prim(JP *p) {
    size_t st = p->pos;
    while (p->pos < p->len) {
        char ch = p->s[p->pos];
        if (ch == ',' || ch == '}' || ch == ']' || ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r')
            break;
        p->pos++;
    }
    size_t n = p->pos - st;
    if (n == 0) return -1;
    const char *q = p->s + st;
    int ok = 0;
    if ((n == 4 && !memcmp(q, "true", 4)) || (n == 5 && !memcmp(q, "false", 5)) ||
        (n == 4 && !memcmp(q, "null", 4))) {
        ok = 1;
    } else {
        ok = 1;
        size_t k = 0;
        if (q[k] == '-') k++;
        int digits = 0;
        while (k < n && isdigit((unsigned char)q[k])) {
            k++;
            digits++;
        }
        if (!digits) ok = 0;
        if (ok && k < n && q[k] == '.') {
            k++;
            int d2 = 0;
            while (k < n && isdigit((unsigned char)q[k])) {
                k++;
                d2++;
            }
            if (!d2) ok = 0;
        }
        if (ok && k < n && (q[k] == 'e' || q[k] == 'E')) {
            k++;
            if (k < n && (q[k] == '+' || q[k] == '-')) k++;
            int d3 = 0;
            while (k < n && isdigit((unsigned char)q[k])) {
                k++;
                d3++;
            }
            if (!d3) ok = 0;
        }
        if (k != n) ok = 0;
    }
    if (!ok) return -1;
    return jp_push(p, J_PRIM, (int)st, (int)p->pos);
}

static int jp_value(JP *p, int depth) {
    if (depth > 64) return -1;
    jp_ws(p);
    if (p->pos >= p->len) return -1;
    char c = p->s[p->pos];
    if (c == '{') {
        int idx = jp_push(p, J_OBJ, (int)p->pos, 0);
        p->pos++;
        jp_ws(p);
        if (p->pos < p->len && p->s[p->pos] == '}') {
            p->pos++;
            p->t[idx].end = (int)p->pos;
            return idx;
        }
        for (;;) {
            jp_ws(p);
            if (p->pos >= p->len || p->s[p->pos] != '"') return -1;
            int kt = jp_string(p);
            if (kt < 0) return -1;
            jp_ws(p);
            if (p->pos >= p->len || p->s[p->pos] != ':') return -1;
            p->pos++;
            int vt = jp_value(p, depth + 1);
            if (vt < 0) return -1;
            (void)kt;
            p->t[idx].nchild++;
            jp_ws(p);
            if (p->pos >= p->len) return -1;
            if (p->s[p->pos] == ',') {
                p->pos++;
                continue;
            }
            if (p->s[p->pos] == '}') {
                p->pos++;
                p->t[idx].end = (int)p->pos;
                return idx;
            }
            return -1;
        }
    }
    if (c == '[') {
        int idx = jp_push(p, J_ARR, (int)p->pos, 0);
        p->pos++;
        jp_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ']') {
            p->pos++;
            p->t[idx].end = (int)p->pos;
            return idx;
        }
        for (;;) {
            int vt = jp_value(p, depth + 1);
            if (vt < 0) return -1;
            (void)vt;
            p->t[idx].nchild++;
            jp_ws(p);
            if (p->pos >= p->len) return -1;
            if (p->s[p->pos] == ',') {
                p->pos++;
                continue;
            }
            if (p->s[p->pos] == ']') {
                p->pos++;
                p->t[idx].end = (int)p->pos;
                return idx;
            }
            return -1;
        }
    }
    if (c == '"') return jp_string(p);
    return jp_prim(p);
}

// 返回 token i 之后、跳过其整棵子树的 token 下标
static int jp_skip(const JP *p, int i) {
    int j = i + 1;
    if (p->t[i].type == J_OBJ) {
        // 对象的子 token 是成对的 key / value，子节点数 nchild 是键值对数量
        for (int k = 0; k < p->t[i].nchild; k++) {
            j = jp_skip(p, j); // key
            j = jp_skip(p, j); // value
        }
        return j;
    }
    for (int k = 0; k < p->t[i].nchild; k++) j = jp_skip(p, j);
    return j;
}

// 在对象 token obj 中查找键 key 的值 token；找不到返回 -1
static int j_member(const JP *p, int obj, const char *key) {
    if (obj < 0 || p->t[obj].type != J_OBJ) return -1;
    size_t klen = strlen(key);
    int i = obj + 1;
    for (int k = 0; k < p->t[obj].nchild; k++) {
        int vt = i + 1;
        if (p->t[i].type == J_STR && (size_t)(p->t[i].end - p->t[i].start) == klen &&
            memcmp(p->s + p->t[i].start, key, klen) == 0)
            return vt;
        i = jp_skip(p, vt);
    }
    return -1;
}

static int j_is_null(const JP *p, int t) {
    return t >= 0 && p->t[t].type == J_PRIM && (p->t[t].end - p->t[t].start) == 4 &&
           memcmp(p->s + p->t[t].start, "null", 4) == 0;
}

static int j_int(const JP *p, int t, int def) {
    if (t < 0 || p->t[t].type != J_PRIM) return def;
    int n = p->t[t].end - p->t[t].start;
    if (n <= 0 || n >= 31) return def;
    char b[32];
    memcpy(b, p->s + p->t[t].start, (size_t)n);
    b[n] = 0;
    char *e;
    long v = strtol(b, &e, 10);
    if (*e || v < 0 || v > 100000000L) return def;
    return (int)v;
}

// token 的原始 JSON 文本（字符串含两侧引号）
static void tok_span(const JP *p, int idx, const char **s, size_t *n) {
    const JTok *t = &p->t[idx];
    if (t->type == J_STR) {
        *s = p->s + t->start - 1;
        *n = (size_t)(t->end - t->start) + 2;
    } else {
        *s = p->s + t->start;
        *n = (size_t)(t->end - t->start);
    }
}

static int hexv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// 解析 JSON 字符串 token（反转义）为 UTF-8，返回堆字符串
static char *json_unescape(const char *s, size_t n) {
    Buf b = {0};
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c != '\\') {
            b_ch(&b, c);
            continue;
        }
        if (++i >= n) goto bad;
        switch (s[i]) {
        case '"': b_ch(&b, '"'); break;
        case '\\': b_ch(&b, '\\'); break;
        case '/': b_ch(&b, '/'); break;
        case 'b': b_ch(&b, '\b'); break;
        case 'f': b_ch(&b, '\f'); break;
        case 'n': b_ch(&b, '\n'); break;
        case 'r': b_ch(&b, '\r'); break;
        case 't': b_ch(&b, '\t'); break;
        case 'u': {
            if (i + 4 >= n) goto bad;
            unsigned cp = 0;
            for (int k = 1; k <= 4; k++) {
                int v = hexv((unsigned char)s[i + k]);
                if (v < 0) goto bad;
                cp = (cp << 4) | (unsigned)v;
            }
            i += 4;
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                if (i + 6 >= n || s[i + 1] != '\\' || s[i + 2] != 'u') goto bad;
                unsigned lo = 0;
                for (int k = 3; k <= 6; k++) {
                    int v = hexv((unsigned char)s[i + k]);
                    if (v < 0) goto bad;
                    lo = (lo << 4) | (unsigned)v;
                }
                if (lo < 0xDC00 || lo > 0xDFFF) goto bad;
                i += 6;
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                goto bad;
            }
            if (cp < 0x80) {
                b_ch(&b, (char)cp);
            } else if (cp < 0x800) {
                b_ch(&b, (char)(0xC0 | (cp >> 6)));
                b_ch(&b, (char)(0x80 | (cp & 0x3F)));
            } else if (cp < 0x10000) {
                b_ch(&b, (char)(0xE0 | (cp >> 12)));
                b_ch(&b, (char)(0x80 | ((cp >> 6) & 0x3F)));
                b_ch(&b, (char)(0x80 | (cp & 0x3F)));
            } else {
                b_ch(&b, (char)(0xF0 | (cp >> 18)));
                b_ch(&b, (char)(0x80 | ((cp >> 12) & 0x3F)));
                b_ch(&b, (char)(0x80 | ((cp >> 6) & 0x3F)));
                b_ch(&b, (char)(0x80 | (cp & 0x3F)));
            }
            break;
        }
        default: goto bad;
        }
    }
    if (!b.p) return xstrndup("", 0);
    return b.p;
bad:
    free(b.p);
    return NULL;
}

static char *j_str_dup(const JP *p, int t) {
    if (t < 0 || p->t[t].type != J_STR) return NULL;
    return json_unescape(p->s + p->t[t].start, (size_t)(p->t[t].end - p->t[t].start));
}

// ---------- 备份模型（.2fas） ----------

typedef struct {
    char *p;
    size_t n;
} Slice;

typedef struct {
    Slice key, val; // 顶层字段，原始 JSON 文本
} Pair;

typedef struct {
    Pair *b;
    int nb;
    Slice *svc;
    int ns;
} Vault;

static void vault_free(Vault *v) {
    for (int i = 0; i < v->nb; i++) {
        free(v->b[i].key.p);
        free(v->b[i].val.p);
    }
    for (int i = 0; i < v->ns; i++) free(v->svc[i].p);
    free(v->b);
    free(v->svc);
    memset(v, 0, sizeof *v);
}

static void vault_add_pair(Vault *v, const char *k, size_t kn, const char *val, size_t vn) {
    v->b = xrealloc(v->b, (size_t)(v->nb + 1) * sizeof(Pair));
    v->b[v->nb].key.p = xstrndup(k, kn);
    v->b[v->nb].key.n = kn;
    v->b[v->nb].val.p = xstrndup(val, vn);
    v->b[v->nb].val.n = vn;
    v->nb++;
}

static void vault_add_svc(Vault *v, const char *s, size_t n) {
    v->svc = xrealloc(v->svc, (size_t)(v->ns + 1) * sizeof(Slice));
    v->svc[v->ns].p = xstrndup(s, n);
    v->svc[v->ns].n = n;
    v->ns++;
}

// 删除指定下标的 service（下标与 /api/codes 返回的 entries 顺序一致）
static int vault_remove_svc(Vault *v, int idx) {
    if (idx < 0 || idx >= v->ns) return -1;
    free(v->svc[idx].p);
    for (int i = idx; i + 1 < v->ns; i++) v->svc[i] = v->svc[i + 1];
    v->ns--;
    return 0;
}

// 解析一份 .2fas 文档；只接受未加密备份。
static int parse_doc(const char *data, size_t len, Vault *out, char *err, size_t errsz) {
    memset(out, 0, sizeof *out);
    JP p = {0};
    p.s = data;
    p.len = len;
    int root = jp_value(&p, 0);
    jp_ws(&p);
    if (root < 0 || p.pos != len) {
        snprintf(err, errsz, "不是合法的 JSON");
        free(p.t);
        return -1;
    }
    if (p.t[root].type != J_OBJ) {
        snprintf(err, errsz, "不是合法的 JSON 对象");
        free(p.t);
        return -1;
    }
    int svc = j_member(&p, root, "services");

    // services 偶尔被存成 JSON 字符串
    JP np = {0};
    char *nested = NULL;
    int nroot = -1;
    int svc_ok = 0;
    if (svc >= 0 && p.t[svc].type == J_STR) {
        nested = j_str_dup(&p, svc);
        if (!nested) {
            snprintf(err, errsz, "services 解析失败：转义无效");
            free(p.t);
            return -1;
        }
        np.s = nested;
        np.len = strlen(nested);
        nroot = jp_value(&np, 0);
        jp_ws(&np);
        if (nroot < 0 || np.pos != np.len || np.t[nroot].type != J_ARR) {
            snprintf(err, errsz, "services 解析失败");
            free(nested);
            free(np.t);
            free(p.t);
            return -1;
        }
        svc_ok = 1;
    } else if (svc >= 0 && p.t[svc].type == J_ARR) {
        svc_ok = 1;
    }
    if (!svc_ok) {
        if (svc < 0 || j_is_null(&p, svc)) {
            int enc = j_member(&p, root, "servicesEncrypted");
            if (enc >= 0 && !j_is_null(&p, enc))
                snprintf(err, errsz, "这是加密备份（servicesEncrypted），本应用只支持未加密的 .2fas");
            else
                snprintf(err, errsz, "文件里没有 services 字段，不是 2FAS 备份");
        } else {
            snprintf(err, errsz, "services 解析失败");
        }
        free(nested);
        free(np.t);
        free(p.t);
        return -1;
    }

    // 顶层字段（除 services 外原样保留）
    int i = root + 1;
    for (int k = 0; k < p.t[root].nchild; k++) {
        int kt = i, vt = i + 1;
        size_t klen = (size_t)(p.t[kt].end - p.t[kt].start);
        if (!(klen == 8 && memcmp(p.s + p.t[kt].start, "services", 8) == 0)) {
            const char *vs;
            size_t vn;
            tok_span(&p, vt, &vs, &vn);
            vault_add_pair(out, p.s + p.t[kt].start, klen, vs, vn);
        }
        i = jp_skip(&p, vt);
    }

    // services 条目
    JP *sp = nroot >= 0 ? &np : &p;
    int arr = nroot >= 0 ? nroot : svc;
    int ii = arr + 1;
    for (int k = 0; k < sp->t[arr].nchild; k++) {
        const char *ss;
        size_t sn;
        tok_span(sp, ii, &ss, &sn);
        vault_add_svc(out, ss, sn);
        ii = jp_skip(sp, ii);
    }

    free(nested);
    free(np.t);
    free(p.t);
    return 0;
}

// ---------- 单条 service 解析 ----------

typedef struct {
    char *name, *issuer, *account, *secret, *algo, *type;
    int digits, period;
} SvcInfo;

static void svc_info_free(SvcInfo *s) {
    free(s->name);
    free(s->issuer);
    free(s->account);
    free(s->secret);
    free(s->algo);
    free(s->type);
    memset(s, 0, sizeof *s);
}

static char *first_nonempty_dup(const char *a, const char *b, const char *c) {
    if (a && *a) return xstrndup(a, strlen(a));
    if (b && *b) return xstrndup(b, strlen(b));
    if (c && *c) return xstrndup(c, strlen(c));
    return xstrndup("", 0);
}

static int svc_info_parse(const char *js, size_t len, SvcInfo *out) {
    memset(out, 0, sizeof *out);
    JP p = {0};
    p.s = js;
    p.len = len;
    int root = jp_value(&p, 0);
    if (root < 0 || p.t[root].type != J_OBJ) {
        free(p.t);
        return -1;
    }
    char *name = j_str_dup(&p, j_member(&p, root, "name"));
    char *secret = j_str_dup(&p, j_member(&p, root, "secret"));
    int otp = j_member(&p, root, "otp");
    int otp_obj = otp >= 0 && p.t[otp].type == J_OBJ;
    char *o_issuer = NULL, *o_account = NULL, *o_label = NULL, *algo = NULL, *type = NULL;
    int digits = 0, period = 0;
    if (otp_obj) {
        o_issuer = j_str_dup(&p, j_member(&p, otp, "issuer"));
        o_account = j_str_dup(&p, j_member(&p, otp, "account"));
        o_label = j_str_dup(&p, j_member(&p, otp, "label"));
        digits = j_int(&p, j_member(&p, otp, "digits"), 0);
        period = j_int(&p, j_member(&p, otp, "period"), 0);
        algo = j_str_dup(&p, j_member(&p, otp, "algorithm"));
        type = j_str_dup(&p, j_member(&p, otp, "tokenType"));
    }
    free(p.t);
    out->name = name ? name : xstrndup("", 0);
    out->secret = secret ? secret : xstrndup("", 0);
    out->issuer = first_nonempty_dup(o_issuer, name, o_label);
    out->account = first_nonempty_dup(o_account, o_label, name);
    out->algo = algo;
    out->type = type;
    out->digits = digits;
    out->period = period;
    free(o_issuer);
    free(o_account);
    free(o_label);
    return 0;
}

static char *svc_dedupe_key(const char *js, size_t len) {
    SvcInfo si;
    if (svc_info_parse(js, len, &si) != 0) return NULL;
    Buf b = {0};
    b_str(&b, si.name);
    b_ch(&b, 0x1f);
    b_str(&b, si.secret);
    b_ch(&b, 0x1f);
    b_str(&b, si.issuer);
    b_ch(&b, 0x1f);
    b_str(&b, si.account);
    svc_info_free(&si);
    return b.p;
}

// ---------- TOTP ----------

static int b32_val(int c) {
    if (c >= 'a' && c <= 'z') c -= 32;
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

static int decode_secret(const char *secret, uint8_t **out, size_t *outlen) {
    Buf clean = {0};
    for (const char *p = secret; *p; p++) {
        unsigned char ch = (unsigned char)*p;
        if (ch == ' ' || ch == '-' || ch == '\t' || ch == '\n' || ch == '\r') continue;
        b_ch(&clean, (char)ch);
    }
    if (!clean.p || clean.n == 0) {
        free(clean.p);
        return -1;
    }
    Buf outb = {0};
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < clean.n; i++) {
        int c = (unsigned char)clean.p[i];
        if (c == '=') break;
        int v = b32_val(c);
        if (v < 0) {
            free(clean.p);
            free(outb.p);
            return -1;
        }
        acc = (acc << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            b_ch(&outb, (char)((acc >> bits) & 0xff));
        }
        acc &= bits ? ((1u << bits) - 1u) : 0u;
    }
    free(clean.p);
    if (outb.n == 0) {
        free(outb.p);
        return -1;
    }
    *out = (uint8_t *)outb.p;
    *outlen = outb.n;
    return 0;
}

static int compute_totp(const SvcInfo *si, int64_t t, char *out, size_t outsz, char *err, size_t errsz) {
    if (si->type && *si->type && strcasecmp(si->type, "TOTP") != 0) {
        snprintf(err, errsz, "不支持的类型：%s", si->type);
        return -1;
    }
    uint8_t *key = NULL;
    size_t klen = 0;
    if (decode_secret(si->secret, &key, &klen) != 0) {
        snprintf(err, errsz, "密钥无效");
        return -1;
    }
    int digits = (si->digits > 0 && si->digits <= 10) ? si->digits : 6;
    int period = si->period > 0 ? si->period : 30;
    int alg = ALG_SHA1;
    if (si->algo) {
        if (strcasecmp(si->algo, "SHA256") == 0)
            alg = ALG_SHA256;
        else if (strcasecmp(si->algo, "SHA512") == 0)
            alg = ALG_SHA512;
    }
    uint64_t counter = (uint64_t)t / (uint64_t)period;
    uint8_t msg[8];
    for (int i = 0; i < 8; i++) msg[i] = (uint8_t)(counter >> (56 - 8 * i));
    uint8_t sum[64];
    hmac_calc(alg, key, klen, msg, 8, sum);
    memset(key, 0, klen);
    free(key);
    size_t dl = alg_dlen(alg);
    unsigned off = sum[dl - 1] & 0x0f;
    uint32_t bin = ((uint32_t)sum[off] << 24) | ((uint32_t)sum[off + 1] << 16) |
                   ((uint32_t)sum[off + 2] << 8) | (uint32_t)sum[off + 3];
    bin &= 0x7fffffff;
    uint64_t mod = 1;
    for (int i = 0; i < digits; i++) mod *= 10;
    snprintf(out, outsz, "%0*llu", digits, (unsigned long long)(bin % mod));
    memset(sum, 0, sizeof sum);
    return 0;
}

// ---------- 存储（按飞牛账号 UID 隔离） ----------

static const char *data_root(void) {
    const char *d = getenv("TOTPVAULT_DATA");
    if (d && *d) return d;
    const char *v = getenv("TRIM_PKGVAR");
    static char buf[1024];
    if (v && *v) {
        snprintf(buf, sizeof buf, "%s/vault", v);
        return buf;
    }
    return "vault";
}

static int mkdir_p(const char *path, mode_t mode) {
    char tmp[2048];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof tmp) return -1;
    memcpy(tmp, path, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = 0;
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

static char *read_whole_file(const char *path, size_t *len, int *existed) {
    *existed = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > 64 * 1024 * 1024) {
        close(fd);
        return NULL;
    }
    size_t n = (size_t)st.st_size;
    char *buf = xmalloc(n + 1);
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, buf + off, n - off);
        if (r <= 0) break;
        off += (size_t)r;
    }
    close(fd);
    buf[off] = 0;
    *len = off;
    *existed = 1;
    return buf;
}

// 读取指定飞牛账号的备份。首次访问时会把旧版（v1.2.x）全局 vault.json 迁移给该账号。
static int load_vault(const char *uid, Vault *v, char *err, size_t errsz) {
    memset(v, 0, sizeof *v);
    const char *root = data_root();
    char ud[2048], uf[2100], lf[2100];
    snprintf(ud, sizeof ud, "%s/users/%s", root, uid);
    snprintf(uf, sizeof uf, "%s/vault.json", ud);
    snprintf(lf, sizeof lf, "%s/vault.json", root);

    size_t len = 0;
    int ex = 0;
    char *data = read_whole_file(uf, &len, &ex);
    if (!ex) {
        struct stat st;
        if (stat(lf, &st) == 0) {
            if (mkdir_p(ud, 0700) != 0) {
                snprintf(err, errsz, "%s", strerror(errno));
                return -1;
            }
            chmod(ud, 0700);
            if (rename(lf, uf) != 0) {
                snprintf(err, errsz, "%s", strerror(errno));
                return -1;
            }
            data = read_whole_file(uf, &len, &ex);
        }
    }
    if (!data || !ex) return 0;
    char perr[256];
    int rc = parse_doc(data, len, v, perr, sizeof perr);
    free(data);
    if (rc != 0) {
        snprintf(err, errsz, "%s", perr);
        return -1;
    }
    return 0;
}

static int save_vault(const char *uid, const Vault *v, char *err, size_t errsz) {
    char ud[2048], uf[2100], tf[2110];
    snprintf(ud, sizeof ud, "%s/users/%s", data_root(), uid);
    if (mkdir_p(ud, 0700) != 0) {
        snprintf(err, errsz, "%s", strerror(errno));
        return -1;
    }
    chmod(ud, 0700);
    snprintf(uf, sizeof uf, "%s/vault.json", ud);
    snprintf(tf, sizeof tf, "%s.tmp", uf);

    Buf b = {0};
    b_str(&b, "{\n");
    for (int i = 0; i < v->nb; i++) {
        b_str(&b, "  \"");
        b_add(&b, v->b[i].key.p, v->b[i].key.n);
        b_str(&b, "\": ");
        b_add(&b, v->b[i].val.p, v->b[i].val.n);
        b_str(&b, ",\n");
    }
    b_str(&b, "  \"services\": [");
    for (int i = 0; i < v->ns; i++) {
        if (i) b_ch(&b, ',');
        b_str(&b, "\n    ");
        b_add(&b, v->svc[i].p, v->svc[i].n);
    }
    if (v->ns) b_str(&b, "\n  ");
    b_str(&b, "]\n}\n");

    int fd = open(tf, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        snprintf(err, errsz, "%s", strerror(errno));
        free(b.p);
        return -1;
    }
    size_t off = 0;
    int ok = 1;
    while (off < b.n) {
        ssize_t w = write(fd, b.p + off, b.n - off);
        if (w <= 0) {
            ok = 0;
            break;
        }
        off += (size_t)w;
    }
    close(fd);
    free(b.p);
    if (!ok) {
        snprintf(err, errsz, "写入失败");
        unlink(tf);
        return -1;
    }
    if (rename(tf, uf) != 0) {
        snprintf(err, errsz, "%s", strerror(errno));
        unlink(tf);
        return -1;
    }
    return 0;
}

// ---------- 业务接口（生成 JSON 响应体） ----------

static int multipart_parse(const char *ctype, const char *body, size_t blen, const char **out,
                           size_t *outlen);

static void codes_response(const char *uid, Buf *out, int *status, char *emsg, size_t emsz) {
    *status = 200;
    Vault v;
    if (load_vault(uid, &v, emsg, emsz) != 0) {
        *status = 500;
        return;
    }
    int64_t now = (int64_t)time(NULL);
    Buf eb = {0};
    for (int i = 0; i < v.ns; i++) {
        if (i) b_ch(&eb, ',');
        SvcInfo si;
        if (svc_info_parse(v.svc[i].p, v.svc[i].n, &si) != 0) {
            b_str(&eb,
                  "{\"issuer\":\"\",\"account\":\"\",\"code\":\"\",\"nextCode\":\"\",\"digits\":6,"
                  "\"period\":30,\"remaining\":0,\"error\":\"条目解析失败\"}");
            continue;
        }
        int period = si.period > 0 ? si.period : 30;
        int digits = (si.digits > 0 && si.digits <= 10) ? si.digits : 6;
        int64_t remaining = (int64_t)period - now % (int64_t)period;
        char code[16] = "", next[16] = "", err[160] = "", err2[64];
        int ok = compute_totp(&si, now, code, sizeof code, err, sizeof err) == 0;
        if (ok) {
            if (compute_totp(&si, now + period, next, sizeof next, err2, sizeof err2) != 0) next[0] = 0;
        }
        b_str(&eb, "{\"issuer\":");
        b_json_str(&eb, si.issuer ? si.issuer : "");
        b_str(&eb, ",\"account\":");
        b_json_str(&eb, si.account ? si.account : "");
        b_str(&eb, ",\"code\":");
        b_json_str(&eb, code);
        b_str(&eb, ",\"nextCode\":");
        b_json_str(&eb, next);
        b_str(&eb, ",\"digits\":");
        b_int(&eb, digits);
        b_str(&eb, ",\"period\":");
        b_int(&eb, period);
        b_str(&eb, ",\"remaining\":");
        b_int(&eb, (long long)remaining);
        if (!ok) {
            b_str(&eb, ",\"error\":");
            b_json_str(&eb, err);
        }
        b_ch(&eb, '}');
        svc_info_free(&si);
    }
    b_str(out, "{\"count\":");
    b_int(out, v.ns);
    b_str(out, ",\"entries\":[");
    if (eb.n) b_add(out, eb.p, eb.n);
    b_str(out, "]}\n");
    free(eb.p);
    vault_free(&v);
}

static void export_response(const char *uid, Buf *out, int *status, char *emsg, size_t emsz) {
    *status = 200;
    Vault v;
    if (load_vault(uid, &v, emsg, emsz) != 0) {
        *status = 500;
        return;
    }
    int has_schema = 0;
    b_str(out, "{\n");
    for (int i = 0; i < v.nb; i++) {
        if (v.b[i].key.n == 13 && memcmp(v.b[i].key.p, "schemaVersion", 13) == 0) has_schema = 1;
        b_str(out, "  \"");
        b_add(out, v.b[i].key.p, v.b[i].key.n);
        b_str(out, "\": ");
        b_add(out, v.b[i].val.p, v.b[i].val.n);
        b_str(out, ",\n");
    }
    if (!has_schema) b_str(out, "  \"schemaVersion\": 1,\n");
    b_str(out, "  \"services\": [");
    for (int i = 0; i < v.ns; i++) {
        if (i) b_ch(out, ',');
        b_str(out, "\n    ");
        b_add(out, v.svc[i].p, v.svc[i].n);
    }
    if (v.ns) b_str(out, "\n  ");
    b_str(out, "]\n}\n");
    vault_free(&v);
}

// 解析删除请求体：仅接受 {"index":<非负整数>}（允许空白）
static int parse_delete_body(const char *body, size_t blen, int *out_idx) {
    const char *p = body, *end = body + blen;
    while (p < end && isspace((unsigned char)*p)) p++;
    if (p == end || *p != '{') return -1;
    p++;
    while (p < end && isspace((unsigned char)*p)) p++;
    const char *key = "\"index\"";
    size_t kl = strlen(key);
    if ((size_t)(end - p) < kl || memcmp(p, key, kl) != 0) return -1;
    p += kl;
    while (p < end && isspace((unsigned char)*p)) p++;
    if (p == end || *p != ':') return -1;
    p++;
    while (p < end && isspace((unsigned char)*p)) p++;
    if (p == end || !isdigit((unsigned char)*p)) return -1;
    long val = 0;
    while (p < end && isdigit((unsigned char)*p)) {
        val = val * 10 + (*p - '0');
        if (val > 100000000L) return -1;
        p++;
    }
    while (p < end && isspace((unsigned char)*p)) p++;
    if (p == end || *p != '}') return -1;
    p++;
    while (p < end && isspace((unsigned char)*p)) p++;
    if (p != end) return -1;
    *out_idx = (int)val;
    return 0;
}

static void delete_response(const char *uid, const char *body, size_t blen, Buf *out, int *status,
                            char *emsg, size_t emsz) {
    *status = 200;
    int idx = -1;
    if (parse_delete_body(body, blen, &idx) != 0) {
        *status = 400;
        snprintf(emsg, emsz, "无效的条目序号");
        return;
    }
    Vault v;
    if (load_vault(uid, &v, emsg, emsz) != 0) {
        *status = 500;
        return;
    }
    if (vault_remove_svc(&v, idx) != 0) {
        *status = 400;
        snprintf(emsg, emsz, "条目不存在");
        vault_free(&v);
        return;
    }
    int total = v.ns;
    if (save_vault(uid, &v, emsg, emsz) != 0) {
        *status = 500;
        vault_free(&v);
        return;
    }
    vault_free(&v);
    b_str(out, "{\"deleted\":1,\"total\":");
    b_int(out, total);
    b_str(out, "}\n");
}

static void import_response(const char *uid, const char *body, size_t blen, const char *ctype,
                            Buf *out, int *status, char *emsg, size_t emsz) {
    *status = 200;
    const char *fdata = NULL;
    size_t flen = 0;
    if (multipart_parse(ctype, body, blen, &fdata, &flen) != 0) {
        *status = 400;
        snprintf(emsg, emsz, "请选择 .2fas 文件");
        return;
    }
    Vault nv;
    char perr[256];
    if (parse_doc(fdata, flen, &nv, perr, sizeof perr) != 0) {
        *status = 400;
        snprintf(emsg, emsz, "%s", perr);
        return;
    }
    Vault v;
    if (load_vault(uid, &v, emsg, emsz) != 0) {
        *status = 500;
        vault_free(&nv);
        return;
    }
    char **seen = xmalloc((size_t)(v.ns + nv.ns + 1) * sizeof(char *));
    int nseen = 0;
    for (int i = 0; i < v.ns; i++) {
        char *k = svc_dedupe_key(v.svc[i].p, v.svc[i].n);
        if (k) seen[nseen++] = k;
    }
    int added = 0;
    for (int i = 0; i < nv.ns; i++) {
        char *k = svc_dedupe_key(nv.svc[i].p, nv.svc[i].n);
        if (!k) continue;
        int dup = 0;
        for (int j = 0; j < nseen; j++)
            if (strcmp(seen[j], k) == 0) {
                dup = 1;
                break;
            }
        if (dup) {
            free(k);
            continue;
        }
        seen[nseen++] = k;
        vault_add_svc(&v, nv.svc[i].p, nv.svc[i].n);
        added++;
    }
    for (int j = 0; j < nseen; j++) free(seen[j]);
    free(seen);
    for (int i = 0; i < nv.nb; i++) {
        int found = 0;
        for (int j = 0; j < v.nb; j++)
            if (v.b[j].key.n == nv.b[i].key.n &&
                memcmp(v.b[j].key.p, nv.b[i].key.p, v.b[j].key.n) == 0) {
                found = 1;
                break;
            }
        if (!found) vault_add_pair(&v, nv.b[i].key.p, nv.b[i].key.n, nv.b[i].val.p, nv.b[i].val.n);
    }
    if (save_vault(uid, &v, emsg, emsz) != 0) {
        *status = 500;
        vault_free(&v);
        vault_free(&nv);
        return;
    }
    int total = v.ns;
    vault_free(&v);
    vault_free(&nv);
    b_str(out, "{\"imported\":");
    b_int(out, added);
    b_str(out, ",\"total\":");
    b_int(out, total);
    b_str(out, "}\n");
}

// ---------- multipart/form-data 解析（只取 name="file" 的内容） ----------

static int multipart_parse(const char *ctype, const char *body, size_t blen, const char **out,
                           size_t *outlen) {
    if (!ctype) return -1;
    const char *bp = strcasestr(ctype, "boundary=");
    if (!bp) return -1;
    bp += 9;
    char boundary[128];
    size_t bn = 0;
    if (*bp == '"') {
        bp++;
        while (*bp && *bp != '"' && bn < sizeof(boundary) - 1) boundary[bn++] = *bp++;
    } else {
        while (*bp && *bp != ';' && *bp != ' ' && *bp != '\r' && bn < sizeof(boundary) - 1)
            boundary[bn++] = *bp++;
    }
    boundary[bn] = 0;
    if (bn == 0) return -1;
    char dash[144], sep[148];
    int dn = snprintf(dash, sizeof dash, "--%s", boundary);
    int sn = snprintf(sep, sizeof sep, "\r\n--%s", boundary);
    if (dn <= 0 || (size_t)dn >= sizeof dash || sn <= 0 || (size_t)sn >= sizeof sep) return -1;
    const char *found = memmem(body, blen, dash, (size_t)dn);
    if (!found) return -1;
    size_t pos = (size_t)(found - body) + (size_t)dn;
    while (pos < blen) {
        if (pos + 2 <= blen && body[pos] == '\r' && body[pos + 1] == '\n') pos += 2;
        if (pos + 2 <= blen && body[pos] == '-' && body[pos + 1] == '-') return -1;
        const char *hend = memmem(body + pos, blen - pos, "\r\n\r\n", 4);
        if (!hend) return -1;
        size_t hlen = (size_t)(hend - (body + pos));
        char *hdrs = xstrndup(body + pos, hlen);
        int is_file = 0;
        char *p = hdrs;
        while (*p) {
            char *ne = strstr(p, "\r\n");
            if (ne) *ne = 0;
            if (!strncasecmp(p, "content-disposition:", 20)) {
                if (strstr(p, "name=\"file\"") || strstr(p, "name=file")) is_file = 1;
            }
            if (!ne) break;
            p = ne + 2;
        }
        free(hdrs);
        size_t cs = pos + hlen + 4;
        const char *nb = memmem(body + cs, blen - cs, sep, (size_t)sn);
        size_t ce = nb ? (size_t)(nb - body) : blen;
        if (is_file) {
            *out = body + cs;
            *outlen = ce - cs;
            return 0;
        }
        if (!nb) return -1;
        pos = ce + 2 + (size_t)dn;
    }
    return -1;
}

// ---------- Unix Socket HTTP 服务 ----------

static int valid_uid(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > 64) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_' || c == '-')) return 0;
    }
    return 1;
}

#ifndef TOTPVAULT_NO_MAIN
static int g_stop = 0;
static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void send_resp(int fd, int status, const char *ctype, const char *extra, const void *body,
                      size_t len, int head_only) {
    const char *st = "OK";
    switch (status) {
    case 200: st = "OK"; break;
    case 400: st = "Bad Request"; break;
    case 401: st = "Unauthorized"; break;
    case 403: st = "Forbidden"; break;
    case 404: st = "Not Found"; break;
    case 405: st = "Method Not Allowed"; break;
    case 413: st = "Payload Too Large"; break;
    default: st = "Internal Server Error"; break;
    }
    Buf h = {0};
    char line[128];
    snprintf(line, sizeof line, "HTTP/1.1 %d %s\r\n", status, st);
    b_str(&h, line);
    b_str(&h, "Content-Type: ");
    b_str(&h, ctype);
    b_str(&h, "\r\nContent-Length: ");
    b_int(&h, (long long)len);
    b_str(&h, "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
              "Referrer-Policy: no-referrer\r\nConnection: close\r\n");
    if (extra) b_str(&h, extra);
    b_str(&h, "\r\n");
    size_t off = 0;
    while (off < h.n) {
        ssize_t w = send(fd, h.p + off, h.n - off, MSG_NOSIGNAL);
        if (w <= 0) break;
        off += (size_t)w;
    }
    free(h.p);
    if (head_only || !body) return;
    off = 0;
    while (off < len) {
        ssize_t w = send(fd, (const char *)body + off, len - off, MSG_NOSIGNAL);
        if (w <= 0) break;
        off += (size_t)w;
    }
}

static void resp_error(int fd, int status, const char *msg) {
    Buf b = {0};
    b_str(&b, "{\"error\":");
    b_json_str(&b, msg);
    b_str(&b, "}\n");
    send_resp(fd, status, "application/json; charset=utf-8", NULL, b.p, b.n, 0);
    free(b.p);
}

static int starts_with(const char *s, const char *pfx) { return strncmp(s, pfx, strlen(pfx)) == 0; }

static void handle_conn(int cfd) {
    Buf in = {0};
    int found = 0;
    char tmp[4096];
    while (in.n <= 64 * 1024) {
        ssize_t r = recv(cfd, tmp, sizeof tmp, 0);
        if (r <= 0) break;
        b_add(&in, tmp, (size_t)r);
        if (memmem(in.p, in.n, "\r\n\r\n", 4)) {
            found = 1;
            break;
        }
    }
    if (!found) {
        free(in.p);
        send_resp(cfd, 400, "text/plain; charset=utf-8", NULL, "bad request\n", 12, 0);
        return;
    }
    const char *he = memmem(in.p, in.n, "\r\n\r\n", 4);
    size_t hlen = (size_t)(he - in.p);
    char *head = xstrndup(in.p, hlen);

    char method[16] = "", path[1024] = "", uid[80] = "", reqwith[64] = "", ctype[512] = "";
    long long clen = 0;
    int chunked = 0;
    int bad = 0;

    char *eol = strstr(head, "\r\n");
    if (!eol) {
        bad = 1;
    } else {
        *eol = 0;
        char *sp1 = strchr(head, ' ');
        char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
        if (!sp1 || !sp2 || sp1 - head >= (long)sizeof method || sp2 - (sp1 + 1) >= (long)sizeof path) {
            bad = 1;
        } else {
            memcpy(method, head, (size_t)(sp1 - head));
            memcpy(path, sp1 + 1, (size_t)(sp2 - (sp1 + 1)));
        }
        char *p = eol + 2;
        while (!bad && *p) {
            char *ne = strstr(p, "\r\n");
            if (ne) *ne = 0;
            char *colon = strchr(p, ':');
            if (colon) {
                *colon = 0;
                char *v = colon + 1;
                while (*v == ' ' || *v == '\t') v++;
                if (!strcasecmp(p, "x-trim-userid")) {
                    snprintf(uid, sizeof uid, "%s", v);
                } else if (!strcasecmp(p, "x-requested-with")) {
                    snprintf(reqwith, sizeof reqwith, "%s", v);
                } else if (!strcasecmp(p, "content-type")) {
                    snprintf(ctype, sizeof ctype, "%s", v);
                } else if (!strcasecmp(p, "content-length")) {
                    char *end = NULL;
                    errno = 0;
                    long long v2 = strtoll(v, &end, 10);
                    if (errno || !end || *end || v2 < 0) bad = 1;
                    clen = v2;
                } else if (!strcasecmp(p, "transfer-encoding")) {
                    chunked = 1;
                }
            }
            if (!ne) break;
            p = ne + 2;
        }
    }
    free(head);

    if (bad || chunked) {
        free(in.p);
        send_resp(cfd, 400, "text/plain; charset=utf-8", NULL, "bad request\n", 12, 0);
        return;
    }
    if (clen > 32LL * 1024 * 1024) {
        free(in.p);
        send_resp(cfd, 413, "text/plain; charset=utf-8", NULL, "too large\n", 10, 0);
        return;
    }

    size_t body_have = in.n - (hlen + 4);
    size_t blen = (size_t)clen;
    char *body = NULL;
    if (blen) {
        body = xmalloc(blen + 1);
        size_t got = body_have < blen ? body_have : blen;
        memcpy(body, in.p + hlen + 4, got);
        while (got < blen) {
            ssize_t r = recv(cfd, body + got, blen - got, 0);
            if (r <= 0) break;
            got += (size_t)r;
        }
        body[got] = 0;
        if (got < blen) {
            free(body);
            free(in.p);
            send_resp(cfd, 400, "text/plain; charset=utf-8", NULL, "bad request\n", 12, 0);
            return;
        }
    }
    free(in.p);

    // 未通过飞牛网关（缺少网关注入的用户身份头）
    if (!valid_uid(uid)) {
        free(body);
        resp_error(cfd, 401, "未通过飞牛网关访问，请从飞牛桌面打开本应用");
        return;
    }

    char *q = strchr(path, '?');
    if (q) *q = 0;
    char *route = path;
    if (starts_with(route, "/app/totpvault")) {
        char *rest = route + strlen("/app/totpvault");
        if (*rest == 0)
            route = "/";
        else if (*rest == '/')
            route = rest;
    }

    int is_get = strcmp(method, "GET") == 0;
    int is_head = strcmp(method, "HEAD") == 0;
    int is_post = strcmp(method, "POST") == 0;

    if (strcmp(route, "/") == 0) {
        if (!is_get && !is_head) {
            free(body);
            resp_error(cfd, 405, "method not allowed");
            return;
        }
        send_resp(cfd, 200, "text/html; charset=utf-8",
                  "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; "
                  "script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:\r\n",
                  INDEX_HTML, INDEX_HTML_LEN, is_head);
    } else if (strcmp(route, "/api/codes") == 0) {
        if (!is_get) {
            free(body);
            resp_error(cfd, 405, "method not allowed");
            return;
        }
        Buf out = {0};
        int status = 200;
        char emsg[256] = "";
        codes_response(uid, &out, &status, emsg, sizeof emsg);
        if (status == 200)
            send_resp(cfd, 200, "application/json; charset=utf-8", NULL, out.p, out.n, 0);
        else
            resp_error(cfd, status, emsg);
        free(out.p);
    } else if (strcmp(route, "/api/export") == 0) {
        if (!is_get) {
            free(body);
            resp_error(cfd, 405, "method not allowed");
            return;
        }
        Buf out = {0};
        int status = 200;
        char emsg[256] = "";
        export_response(uid, &out, &status, emsg, sizeof emsg);
        if (status == 200)
            send_resp(cfd, 200, "application/json; charset=utf-8",
                      "Content-Disposition: attachment; filename=\"totpvault-backup.2fas\"\r\n", out.p,
                      out.n, 0);
        else
            resp_error(cfd, status, emsg);
        free(out.p);
    } else if (strcmp(route, "/api/delete") == 0) {
        if (!is_post) {
            free(body);
            resp_error(cfd, 405, "method not allowed");
            return;
        }
        // 自定义头强制同源，防止跨站请求删除条目
        if (strcmp(reqwith, "totpvault") != 0) {
            free(body);
            resp_error(cfd, 403, "forbidden");
            return;
        }
        Buf out = {0};
        int status = 200;
        char emsg[256] = "";
        delete_response(uid, body ? body : "", blen, &out, &status, emsg, sizeof emsg);
        if (status == 200)
            send_resp(cfd, 200, "application/json; charset=utf-8", NULL, out.p, out.n, 0);
        else
            resp_error(cfd, status, emsg);
        free(out.p);
    } else if (strcmp(route, "/api/import") == 0) {
        if (!is_post) {
            free(body);
            resp_error(cfd, 405, "method not allowed");
            return;
        }
        // 自定义头强制同源（跨站表单无法携带），防止 CSRF 替换备份
        if (strcmp(reqwith, "totpvault") != 0) {
            free(body);
            resp_error(cfd, 403, "forbidden");
            return;
        }
        Buf out = {0};
        int status = 200;
        char emsg[256] = "";
        import_response(uid, body ? body : "", blen, ctype, &out, &status, emsg, sizeof emsg);
        if (status == 200)
            send_resp(cfd, 200, "application/json; charset=utf-8", NULL, out.p, out.n, 0);
        else
            resp_error(cfd, status, emsg);
        free(out.p);
    } else {
        send_resp(cfd, 404, "text/plain; charset=utf-8", NULL, "404 page not found\n", 19, 0);
    }
    free(body);
}

static const char *socket_path(void) {
    const char *s = getenv("TOTPVAULT_SOCKET");
    if (s && *s) return s;
    const char *d = getenv("TRIM_APPDEST");
    if (d && *d) {
        static char buf[1024];
        snprintf(buf, sizeof buf, "%s/app.sock", d);
        return buf;
    }
    return "/var/apps/totpvault/target/app.sock";
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    if (mkdir_p(data_root(), 0700) != 0) {
        fprintf(stderr, "无法创建数据目录 %s：%s\n", data_root(), strerror(errno));
        return 1;
    }
    chmod(data_root(), 0700);

    const char *sock = socket_path();
    char sp[2048];
    snprintf(sp, sizeof sp, "%s", sock);
    char *slash = strrchr(sp, '/');
    if (slash && slash != sp) {
        *slash = 0;
        if (mkdir_p(sp, 0755) != 0) {
            fprintf(stderr, "无法创建 Socket 目录 %s：%s\n", sp, strerror(errno));
            return 1;
        }
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    if (strlen(sock) >= sizeof addr.sun_path) {
        fprintf(stderr, "Socket 路径过长：%s\n", sock);
        return 1;
    }
    strcpy(addr.sun_path, sock);
    unlink(sock);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        perror("bind");
        close(fd);
        return 1;
    }
    chmod(sock, 0666); // 网关以其他用户身份连接 socket
    if (listen(fd, 16) != 0) {
        perror("listen");
        close(fd);
        unlink(sock);
        return 1;
    }

    fprintf(stderr, "TOTP 备份箱已启动，Unix Socket %s，数据目录 %s\n", sock, data_root());
    fflush(stderr);

    while (!g_stop) {
        int cfd = accept(fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            if (errno == ECONNABORTED) continue;
            break;
        }
        struct timeval tv = {10, 0};
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        handle_conn(cfd);
        close(cfd);
    }
    close(fd);
    unlink(sock);
    return 0;
}
#endif