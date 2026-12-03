/* Line-oriented driver for XMSS/xmss-reference, xmss_core.c (not _fast).
 *   keygen NAME SEED3N                  -> "pk <hex>"    (SEED3N = S_XMSS || SK_PRF || SEED)
 *   sign   NAME SEED3N idx msg          -> "sig <hex>"   (msg "-" is empty)
 *   verify NAME pk msg sig              -> "1" or "0"    via xmss_sign_open / xmssmt_sign_open
 * NAME is an RFC 8391 / SP 800-208 parameter-set name; "XMSSMT-" selects the multi-tree API. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "xmss.h"
#include "xmss_core.h"

static size_t unhex(const char *s, unsigned char *out, size_t max) {
    if (!strcmp(s, "-")) return 0;
    size_t n = strlen(s) / 2;
    if (n > max) { fprintf(stderr, "hex too long\n"); exit(2); }
    for (size_t i = 0; i < n; i++) sscanf(s + 2 * i, "%2hhx", &out[i]);
    return n;
}

static void puthex(const char *tag, const unsigned char *b, size_t n) {
    printf("%s ", tag);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

static char *tok(void) { return strtok(NULL, " \t\n"); }

int main(void) {
    static char line[1 << 22];
    static unsigned char msg[1 << 20], sm[1 << 21], m2[1 << 21], seed[3 * 64], pk[4 + 2 * 64], sk[4096];
    while (fgets(line, sizeof line, stdin)) {
        char *cmd = strtok(line, " \t\n");
        if (!cmd) continue;
        char *name = tok();
        int mt = !strncmp(name, "XMSSMT-", 7);
        uint32_t oid;
        xmss_params p;
        if ((mt ? xmssmt_str_to_oid(&oid, name) : xmss_str_to_oid(&oid, name))
            || (mt ? xmssmt_parse_oid(&p, oid) : xmss_parse_oid(&p, oid))) {
            printf("error params\n"); fflush(stdout); continue;
        }
        if (!strcmp(cmd, "verify")) {
            unsigned char vpk[4 + 2 * 64];
            unhex(tok(), vpk, sizeof vpk);
            size_t ml = unhex(tok(), msg, sizeof msg);
            size_t sl = unhex(tok(), sm, sizeof sm);
            if (sl + ml < p.sig_bytes) { printf("short\n"); fflush(stdout); continue; }  /* only inputs at least one signature long are passed on */
            memcpy(sm + sl, msg, ml);
            unsigned long long mlen = 0;
            int r = mt ? xmssmt_sign_open(m2, &mlen, sm, sl + ml, vpk) : xmss_sign_open(m2, &mlen, sm, sl + ml, vpk);
            printf("%d\n", r == 0 && mlen == ml && !memcmp(m2, msg, ml) ? 1 : 0);
            fflush(stdout);
            continue;
        }
        unhex(tok(), seed, sizeof seed);
        for (int i = 0; i < 4; i++) pk[i] = (unsigned char)(oid >> (24 - 8 * i));
        xmssmt_core_seed_keypair(&p, pk + 4, sk, seed);
        if (!strcmp(cmd, "keygen")) { puthex("pk", pk, 4 + 2 * p.n); fflush(stdout); continue; }
        unsigned long long idx = strtoull(tok(), NULL, 10);
        size_t ml = unhex(tok(), msg, sizeof msg);
        for (unsigned i = 0; i < p.index_bytes; i++) sk[i] = (unsigned char)(idx >> (8 * (p.index_bytes - 1 - i)));
        unsigned long long smlen = 0;
        if (xmssmt_core_sign(&p, sk, sm, &smlen, msg, ml)) printf("error sign\n");
        else puthex("sig", sm, smlen - ml);
        fflush(stdout);
    }
    return 0;
}
