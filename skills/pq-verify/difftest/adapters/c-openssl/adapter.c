/* C adapter: answers difftest requests (difftest/HARNESS.md) with OpenSSL 3.5's libcrypto.
 *
 * Build:  cc -O2 -o adapter adapter.c -lcrypto       (OpenSSL 3.5 or later headers and library)
 * Run:    ADAPTER=difftest/adapters/c-openssl/adapter difftest/run.sh mlkem
 *
 * Copy this file to start an adapter for a C library: keep the line loop and the hex helpers,
 * and replace each op_* function with calls into your library. It covers ML-KEM, ML-DSA and
 * SLH-DSA (pure and internal interfaces). Pre-hash signing, LMS, HSS and XMSS answer
 * UNSUPPORTED because OpenSSL 3.5 has no API for them. */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#define MAXF 16

typedef struct { char key[32]; unsigned char *val; size_t len; char *text; } field;
static field F[MAXF];
static int nf;

static const field *get(const char *k) {
    for (int i = 0; i < nf; i++) if (!strcmp(F[i].key, k)) return &F[i];
    return NULL;
}

static unsigned char *unhex(const char *s, size_t *n) {
    size_t l = strlen(s);
    unsigned char *b = malloc(l / 2 + 1);
    for (size_t i = 0; i < l / 2; i++) sscanf(s + 2 * i, "%2hhx", &b[i]);
    *n = l / 2;
    return b;
}

static void puthex(const unsigned char *b, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
}

/* Parse "k=v,k=v" into F[]. Every value is kept as text and as bytes (when it is hex). */
static void parse_args(char *args) {
    nf = 0;
    for (char *tok = strtok(args, ","); tok && nf < MAXF; tok = strtok(NULL, ",")) {
        char *eq = strchr(tok, '=');
        if (!eq) continue;
        *eq = 0;
        snprintf(F[nf].key, sizeof F[nf].key, "%s", tok);
        F[nf].text = eq + 1;
        F[nf].val = unhex(eq + 1, &F[nf].len);
        nf++;
    }
}

static EVP_PKEY *key_from(const char *alg, const char *name, const field *f) {
    EVP_PKEY *pk = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    OSSL_PARAM p[] = { OSSL_PARAM_octet_string(name, f->val, f->len), OSSL_PARAM_END };
    int sel = !strcmp(name, OSSL_PKEY_PARAM_PUB_KEY) ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEYPAIR;
    if (!c || EVP_PKEY_fromdata_init(c) <= 0 || EVP_PKEY_fromdata(c, &pk, sel, p) <= 0) pk = NULL;
    EVP_PKEY_CTX_free(c);
    return pk;
}

/* keygen from a seed: prints pub then priv as one hex string */
static int op_keygen(const char *alg, const unsigned char *seed, size_t seedlen) {
    EVP_PKEY *pk = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    OSSL_PARAM p[] = { OSSL_PARAM_octet_string("seed", (void *)seed, seedlen), OSSL_PARAM_END };
    unsigned char pub[8192], prv[8192];
    size_t lp = 0, ls = 0;
    int ok = c && EVP_PKEY_keygen_init(c) > 0 && EVP_PKEY_CTX_set_params(c, p) > 0 && EVP_PKEY_generate(c, &pk) > 0
             && EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof pub, &lp) > 0
             && EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PRIV_KEY, prv, sizeof prv, &ls) > 0;
    if (ok) { puthex(pub, lp); puthex(prv, ls); } else printf("REJECTED keygen");
    EVP_PKEY_free(pk);
    EVP_PKEY_CTX_free(c);
    return ok;
}

static void op_mlkem(const char *op, const char *alg) {
    if (!strcmp(op, "mlkem.keygen")) {
        unsigned char seed[64];
        memcpy(seed, get("d")->val, 32);
        memcpy(seed + 32, get("z")->val, 32);
        op_keygen(alg, seed, 64);
    } else if (!strcmp(op, "mlkem.ekcheck") || !strcmp(op, "mlkem.dkcheck")) {
        int ek = !strcmp(op, "mlkem.ekcheck");
        EVP_PKEY *pk = key_from(alg, ek ? OSSL_PKEY_PARAM_PUB_KEY : OSSL_PKEY_PARAM_PRIV_KEY, get(ek ? "ek" : "dk"));
        printf("%d", pk != NULL);
        EVP_PKEY_free(pk);
    } else if (!strcmp(op, "mlkem.encaps")) {
        EVP_PKEY *pk = key_from(alg, OSSL_PKEY_PARAM_PUB_KEY, get("ek"));
        EVP_PKEY_CTX *c = pk ? EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL) : NULL;
        const field *m = get("m");
        OSSL_PARAM p[] = { OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, m->val, m->len), OSSL_PARAM_END };
        unsigned char ct[2048], k[64];
        size_t lc = sizeof ct, lk = sizeof k;
        if (c && EVP_PKEY_encapsulate_init(c, p) > 0 && EVP_PKEY_encapsulate(c, ct, &lc, k, &lk) > 0) { puthex(ct, lc); puthex(k, lk); }
        else printf("REJECTED encaps");
        EVP_PKEY_CTX_free(c);
        EVP_PKEY_free(pk);
    } else if (!strcmp(op, "mlkem.ctcheck")) {
        /* FIPS 203 section 7.3: Decaps must reject a ciphertext of the wrong length. */
        EVP_PKEY *pk = key_from(alg, OSSL_PKEY_PARAM_PRIV_KEY, get("dk"));
        EVP_PKEY_CTX *c = pk ? EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL) : NULL;
        const field *ct = get("c");
        unsigned char k[64];
        size_t lk = sizeof k;
        printf("%d", c && EVP_PKEY_decapsulate_init(c, NULL) > 0 && EVP_PKEY_decapsulate(c, k, &lk, ct->val, ct->len) > 0);
        EVP_PKEY_CTX_free(c);
        EVP_PKEY_free(pk);
    } else if (!strcmp(op, "mlkem.decaps")) {
        EVP_PKEY *pk = key_from(alg, OSSL_PKEY_PARAM_PRIV_KEY, get("dk"));
        EVP_PKEY_CTX *c = pk ? EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL) : NULL;
        const field *ct = get("c");
        unsigned char k[64];
        size_t lk = sizeof k;
        if (c && EVP_PKEY_decapsulate_init(c, NULL) > 0 && EVP_PKEY_decapsulate(c, k, &lk, ct->val, ct->len) > 0) puthex(k, lk);
        else printf("REJECTED decaps");
        EVP_PKEY_CTX_free(c);
        EVP_PKEY_free(pk);
    } else printf("UNSUPPORTED %s", op);
}

/* ML-DSA and SLH-DSA share the EVP message-signing API. */
static void op_sig(const char *op, const char *alg) {
    const char *dot = strchr(op, '.') + 1;
    const field *iface = get("iface"), *ph = get("ph"), *ctx = get("ctx");
    if (!strcmp(dot, "keygen")) {
        if (!strncmp(op, "mldsa", 5)) { op_keygen(alg, get("seed")->val, get("seed")->len); return; }
        unsigned char seed[3 * 32];
        size_t n = get("sk_seed")->len;
        memcpy(seed, get("sk_seed")->val, n);
        memcpy(seed + n, get("sk_prf")->val, n);
        memcpy(seed + 2 * n, get("pk_seed")->val, n);
        op_keygen(alg, seed, 3 * n);
        return;
    }
    if (ph && ph->text[0]) { printf("UNSUPPORTED pre-hash"); return; }
    int encoding = iface && !strcmp(iface->text, "internal") ? 0 : 1, det = 1;
    const field *rnd = get(!strncmp(op, "mldsa", 5) ? "rnd" : "addrnd");
    int sign = !strcmp(dot, "sign");
    EVP_PKEY *pk = key_from(alg, sign ? OSSL_PKEY_PARAM_PRIV_KEY : OSSL_PKEY_PARAM_PUB_KEY, get(sign ? "sk" : "pk"));
    EVP_SIGNATURE *sa = EVP_SIGNATURE_fetch(NULL, alg, NULL);
    EVP_PKEY_CTX *c = pk ? EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL) : NULL;
    OSSL_PARAM p[5];
    int np = 0;
    p[np++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, &encoding);
    if (ctx && ctx->len) p[np++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx->val, ctx->len);
    if (sign && rnd && rnd->len)
        p[np++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY, rnd->val, rnd->len);
    else if (sign) p[np++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
    p[np] = OSSL_PARAM_construct_end();
    const field *msg = get("msg");
    if (sign) {
        size_t ls = 0;
        unsigned char *sig = NULL;
        int ok = c && sa && EVP_PKEY_sign_message_init(c, sa, p) > 0 && EVP_PKEY_sign(c, NULL, &ls, msg->val, msg->len) > 0
                 && (sig = malloc(ls)) && EVP_PKEY_sign(c, sig, &ls, msg->val, msg->len) > 0;
        if (ok) puthex(sig, ls); else printf("REJECTED sign");
        free(sig);
    } else {
        const field *s = get("sig");
        int ok = c && sa && EVP_PKEY_verify_message_init(c, sa, p) > 0 && EVP_PKEY_verify(c, s->val, s->len, msg->val, msg->len) == 1;
        printf("%d", ok);
    }
    EVP_PKEY_CTX_free(c);
    EVP_SIGNATURE_free(sa);
    EVP_PKEY_free(pk);
}

int main(void) {
    static char line[1 << 20];
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        char *op = strtok(line, "\t"), *param = strtok(NULL, "\t"), *args = strtok(NULL, "\t");
        parse_args(args ? args : (char *)"");
        if (op && !strncmp(op, "mlkem.", 6)) op_mlkem(op, param);
        else if (op && (!strncmp(op, "mldsa.", 6) || !strncmp(op, "slhdsa.", 7))) op_sig(op, param);
        else printf("UNSUPPORTED %s", op ? op : "");
        printf("\n");
        fflush(stdout);
        for (int i = 0; i < nf; i++) free(F[i].val);
    }
    return 0;
}
