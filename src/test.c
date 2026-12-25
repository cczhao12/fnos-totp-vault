// 单元测试：直接包含 main.c 的核心函数（不含 main）。
#define TOTPVAULT_NO_MAIN
#include "main.c"

#include <assert.h>

static int failures = 0;

static void check(int cond, const char *what) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", what);
        failures++;
    }
}

static void to_hex(const uint8_t *d, size_t n, char *out) {
    static const char *h = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = h[d[i] >> 4];
        out[i * 2 + 1] = h[d[i] & 15];
    }
    out[n * 2] = 0;
}

static void check_hash(int alg, const char *msg, size_t len, const char *want, const char *what) {
    HCtx c;
    hc_init(&c, alg);
    hc_update(&c, msg, len);
    uint8_t out[64];
    hc_final(&c, out);
    char hex[129];
    to_hex(out, alg_dlen(alg), hex);
    if (strcmp(hex, want) != 0) {
        fprintf(stderr, "FAIL: %s\n  got  %s\n  want %s\n", what, hex, want);
        failures++;
    }
}

static void test_hashes(void) {
    check_hash(ALG_SHA1, "abc", 3, "a9993e364706816aba3e25717850c26c9cd0d89d", "sha1(abc)");
    check_hash(ALG_SHA256, "abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
               "sha256(abc)");
    check_hash(ALG_SHA512, "abc", 3,
               "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
               "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
               "sha512(abc)");
    const char *longmsg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    check_hash(ALG_SHA1, longmsg, strlen(longmsg), "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
               "sha1(long)");
    check_hash(ALG_SHA256, longmsg, strlen(longmsg),
               "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", "sha256(long)");
    check_hash(ALG_SHA512, longmsg, strlen(longmsg),
               "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335"
               "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",
               "sha512(long)");
    // 100 万个 'a'，验证多块处理与长度编码
    char *big = xmalloc(1000000);
    memset(big, 'a', 1000000);
    check_hash(ALG_SHA1, big, 1000000, "34aa973cd4c4daa4f61eeb2bdbad27316534016f", "sha1(1M a)");
    check_hash(ALG_SHA256, big, 1000000,
               "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", "sha256(1M a)");
    check_hash(ALG_SHA512, big, 1000000,
               "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
               "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
               "sha512(1M a)");
    free(big);
}

static void b32enc(const uint8_t *in, size_t n, char *out) {
    static const char *A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    size_t o = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < n; i++) {
        acc = (acc << 8) | in[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[o++] = A[(acc >> bits) & 31];
        }
    }
    if (bits > 0) out[o++] = A[(acc << (5 - bits)) & 31];
    while (o % 8) out[o++] = '=';
    out[o] = 0;
}

static void test_base32(void) {
    uint8_t *key = NULL;
    size_t klen = 0;
    check(decode_secret("JBSWY3DPEHPK3PXP", &key, &klen) == 0, "base32 decode");
    check(klen == 10 && memcmp(key, "Hello!\xde\xad\xbe\xef", 10) == 0, "base32 value");
    free(key);
    check(decode_secret("jbsw y3dp ehpk 3pxp", &key, &klen) == 0 && klen == 10, "base32 lowercase/spaces");
    free(key);
    check(decode_secret("", &key, &klen) != 0, "base32 empty");
    check(decode_secret("!!!!", &key, &klen) != 0, "base32 invalid");
}

static void test_totp(void) {
    const char *m1 = "12345678901234567890";
    const char *m256 = "12345678901234567890123456789012";
    const char *m512 = "1234567890123456789012345678901234567890123456789012345678901234";
    const uint8_t *s1 = (const uint8_t *)m1;
    const uint8_t *s256 = (const uint8_t *)m256;
    const uint8_t *s512 = (const uint8_t *)m512;
    char b1[64], b256[64], b512[128];
    b32enc(s1, 20, b1);
    b32enc(s256, 32, b256);
    b32enc(s512, 64, b512);

    struct {
        char *secret;
        char *algo;
        int64_t t;
        char *want;
        const char *what;
    } cases[] = {
        {b1, "SHA1", 59, "94287082", "totp sha1 59"},
        {b1, "SHA1", 1111111109, "07081804", "totp sha1 1111111109"},
        {b256, "SHA256", 59, "46119246", "totp sha256 59"},
        {b512, "SHA512", 59, "90693936", "totp sha512 59"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        SvcInfo si;
        memset(&si, 0, sizeof si);
        si.secret = cases[i].secret;
        si.algo = cases[i].algo;
        si.digits = 8;
        si.period = 30;
        si.type = "TOTP";
        char code[16], err[64];
        int rc = compute_totp(&si, cases[i].t, code, sizeof code, err, sizeof err);
        check(rc == 0 && strcmp(code, cases[i].want) == 0, cases[i].what);
        if (rc != 0 || strcmp(code, cases[i].want) != 0)
            fprintf(stderr, "  got %s (%s) want %s\n", code, err, cases[i].want);
    }

    // 6 位 + 小写带空格密钥
    SvcInfo si;
    memset(&si, 0, sizeof si);
    si.secret = "gezd gnbv gy3t qojq gezd gnbv gy3t qojq";
    si.digits = 6;
    si.period = 30;
    char code[16], err[64];
    check(compute_totp(&si, 59, code, sizeof code, err, sizeof err) == 0 && strcmp(code, "287082") == 0,
          "totp 6 digits");
    // HOTP 拒绝
    SvcInfo hotp;
    memset(&hotp, 0, sizeof hotp);
    hotp.secret = b1;
    hotp.type = "HOTP";
    check(compute_totp(&hotp, 59, code, sizeof code, err, sizeof err) != 0, "reject HOTP");
}

static const char *SAMPLE_2FAS =
    "{\"schemaVersion\":1,\"appVersionName\":\"5.0.0\",\"services\":["
    "{\"name\":\"GitHub\",\"secret\":\"JBSWY3DPEHPK3PXP\",\"otp\":{\"label\":\"github.com\",\"account\":"
    "\"me\",\"issuer\":\"GitHub\",\"digits\":6,\"period\":30,\"algorithm\":\"SHA1\",\"tokenType\":"
    "\"TOTP\"}},"
    "{\"name\":\"VW\",\"secret\":\"KRSXG5CTMVRXEZLU\",\"otp\":{\"label\":\"vw\",\"account\":\"u\","
    "\"issuer\":\"VW\",\"digits\":6,\"period\":30,\"algorithm\":\"SHA1\",\"tokenType\":\"TOTP\"}}"
    "]}";

static void test_parse_doc(void) {
    Vault v;
    char err[256] = "";
    check(parse_doc(SAMPLE_2FAS, strlen(SAMPLE_2FAS), &v, err, sizeof err) == 0, "parse sample");
    check(v.ns == 2, "sample has 2 services");
    check(v.nb >= 2, "sample keeps base fields");
    vault_free(&v);

    const char *enc = "{\"servicesEncrypted\":\"abc==:def==\"}";
    check(parse_doc(enc, strlen(enc), &v, err, sizeof err) != 0 && strstr(err, "加密") != NULL,
          "encrypted rejected");

    const char *nosvc = "{\"schemaVersion\":1}";
    check(parse_doc(nosvc, strlen(nosvc), &v, err, sizeof err) != 0, "missing services rejected");

    const char *bad = "{\"services\":[}";
    check(parse_doc(bad, strlen(bad), &v, err, sizeof err) != 0, "invalid json rejected");

    // services 存成字符串
    const char *as_str =
        "{\"services\":\"[{\\\"name\\\":\\\"A\\\",\\\"secret\\\":\\\"JBSWY3DPEHPK3PXP\\\",\\\"otp\\\":{}}]\"}";
    check(parse_doc(as_str, strlen(as_str), &v, err, sizeof err) == 0 && v.ns == 1,
          "services as string");
    vault_free(&v);

    // 顶层空对象时报缺少 services，不崩溃
    const char *empty = "{}";
    check(parse_doc(empty, strlen(empty), &v, err, sizeof err) != 0, "empty object rejected");
}

static void test_vault_store(void) {
    char tmpl[] = "/tmp/tpvtestXXXXXX";
    char *dir = mkdtemp(tmpl);
    check(dir != NULL, "mkdtemp");
    setenv("TOTPVAULT_DATA", dir, 1);

    Vault v;
    char err[256] = "";
    check(parse_doc(SAMPLE_2FAS, strlen(SAMPLE_2FAS), &v, err, sizeof err) == 0, "parse before save");
    check(save_vault("1000", &v, err, sizeof err) == 0, "save uid 1000");
    vault_free(&v);

    Vault a, b;
    check(load_vault("1000", &a, err, sizeof err) == 0 && a.ns == 2, "load uid 1000");
    check(load_vault("1001", &b, err, sizeof err) == 0 && b.ns == 0, "load uid 1001 isolated");
    vault_free(&a);
    vault_free(&b);

    // 非法 UID 不会越界（valid_uid 层面）
    check(!valid_uid("../x") && !valid_uid("") && valid_uid("1000"), "valid_uid");

    // 旧版全局 vault.json 自动迁移给首个访问账号
    char tmpl2[] = "/tmp/tpvlegacyXXXXXX";
    char *dir2 = mkdtemp(tmpl2);
    setenv("TOTPVAULT_DATA", dir2, 1);
    char legacy[512];
    snprintf(legacy, sizeof legacy, "%s/vault.json", dir2);
    FILE *f = fopen(legacy, "wb");
    fwrite(SAMPLE_2FAS, 1, strlen(SAMPLE_2FAS), f);
    fclose(f);
    Vault c, d;
    check(load_vault("1000", &c, err, sizeof err) == 0 && c.ns == 2, "legacy migrated");
    vault_free(&c);
    check(load_vault("1001", &d, err, sizeof err) == 0 && d.ns == 0, "legacy not visible to others");
    vault_free(&d);

    // 导入：合并去重 + 导出
    Buf mp = {0};
    b_str(&mp, "--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"b.2fas\"\r\n"
               "Content-Type: application/json\r\n\r\n");
    b_str(&mp, SAMPLE_2FAS);
    b_str(&mp, "\r\n--BOUND--\r\n");
    Buf out = {0};
    int status = 0;
    char emsg[256] = "";
    import_response("2000", mp.p, mp.n, "multipart/form-data; boundary=BOUND", &out, &status, emsg,
                    sizeof emsg);
    check(status == 200 && strstr(out.p, "\"imported\":2") && strstr(out.p, "\"total\":2"),
          "import first");
    out.n = 0;
    import_response("2000", mp.p, mp.n, "multipart/form-data; boundary=BOUND", &out, &status, emsg,
                    sizeof emsg);
    check(status == 200 && strstr(out.p, "\"imported\":0") && strstr(out.p, "\"total\":2"),
          "import dedupe");
    out.n = 0;
    codes_response("2000", &out, &status, emsg, sizeof emsg);
    check(status == 200 && strstr(out.p, "\"count\":2") && strstr(out.p, "\"nextCode\":\"") &&
              strstr(out.p, "GitHub"),
          "codes response");
    // 每个 code/nextCode 都是 6 位数字
    const char *p = out.p;
    int seen_codes = 0;
    while ((p = strstr(p, "\"nextCode\":\"")) != NULL) {
        p += 12;
        int ok = 1;
        for (int i = 0; i < 6; i++)
            if (!isdigit((unsigned char)p[i])) ok = 0;
        check(ok && p[6] == '"', "nextCode is 6 digits");
        seen_codes++;
        p += 7;
    }
    check(seen_codes == 2, "two nextCodes");
    out.n = 0;
    export_response("2000", &out, &status, emsg, sizeof emsg);
    check(status == 200 && strstr(out.p, "\"services\"") && strstr(out.p, "GitHub") &&
              strstr(out.p, "schemaVersion"),
          "export response");
    free(out.p);
    free(mp.p);

    // 加密文件导入应返回 400
    Buf enc = {0};
    b_str(&enc, "--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"e.2fas\"\r\n\r\n"
                "{\"servicesEncrypted\":\"x\"}\r\n--B--\r\n");
    out.p = NULL;
    out.n = out.cap = 0;
    status = 0;
    import_response("2000", enc.p, enc.n, "multipart/form-data; boundary=B", &out, &status, emsg,
                    sizeof emsg);
    check(status == 400 && strstr(emsg, "加密"), "encrypted import 400");
    free(enc.p);

    // 删除条目：请求体校验、下标校验、持久化
    out.n = 0;
    status = 0;
    delete_response("2000", "not json", strlen("not json"), &out, &status, emsg, sizeof emsg);
    check(status == 400, "delete bad json 400");
    out.n = 0;
    status = 0;
    delete_response("2000", "{\"index\":-1}", strlen("{\"index\":-1}"), &out, &status, emsg,
                    sizeof emsg);
    check(status == 400, "delete negative index 400");
    out.n = 0;
    status = 0;
    delete_response("2000", "{\"index\":5}", strlen("{\"index\":5}"), &out, &status, emsg,
                    sizeof emsg);
    check(status == 400 && strstr(emsg, "不存在"), "delete out of range 400");
    out.n = 0;
    status = 0;
    delete_response("2000", " { \"index\" : 1 }\n", strlen(" { \"index\" : 1 }\n"), &out,
                    &status, emsg, sizeof emsg);
    check(status == 200 && strstr(out.p, "\"deleted\":1") && strstr(out.p, "\"total\":1"),
          "delete index 1");
    out.n = 0;
    status = 0;
    codes_response("2000", &out, &status, emsg, sizeof emsg);
    check(status == 200 && strstr(out.p, "\"count\":1") && strstr(out.p, "GitHub") &&
              !strstr(out.p, "VW"),
          "codes after delete keeps GitHub only");
    out.n = 0;
    status = 0;
    export_response("2000", &out, &status, emsg, sizeof emsg);
    check(status == 200 && strstr(out.p, "GitHub") && !strstr(out.p, "VW") &&
              strstr(out.p, "\"services\""),
          "export after delete removes VW");
    out.n = 0;
    status = 0;
    delete_response("2000", "{\"index\":5}", strlen("{\"index\":5}"), &out, &status, emsg,
                    sizeof emsg);
    check(status == 400, "delete again out of range 400");
    out.n = 0;
    status = 0;
    delete_response("2000", "{\"index\":0}", strlen("{\"index\":0}"), &out, &status, emsg,
                    sizeof emsg);
    check(status == 200 && strstr(out.p, "\"total\":0"), "delete last entry");
    out.n = 0;
    status = 0;
    codes_response("2000", &out, &status, emsg, sizeof emsg);
    check(status == 200 && strstr(out.p, "\"count\":0") && !strstr(out.p, "GitHub"),
          "codes empty after deleting all");
    Vault dv;
    check(load_vault("2000", &dv, emsg, sizeof emsg) == 0 && dv.ns == 0,
          "delete persisted to disk");
    vault_free(&dv);
    free(out.p);
    out.p = NULL;

    char cmd[512];
    snprintf(cmd, sizeof cmd, "rm -rf %s %s", dir, dir2);
    if (system(cmd) != 0) { /* 清理失败不影响测试结论 */
    }
}

int main(void) {
    test_hashes();
    test_base32();
    test_totp();
    test_parse_doc();
    test_vault_store();
    if (failures) {
        fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }
    puts("all tests passed");
    return 0;
}