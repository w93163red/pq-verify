/* Line-oriented driver for cisco/hash-sigs, built with its default SECRET_METHOD 2.
 *   keygen L lm_0 ots_0 ... lm_{L-1} ots_{L-1} SEED I        -> "pk <hex>"
 *   sign   L lm_0 ots_0 ... SEED I index msg                  -> "sig <hex>"   (msg "-" is empty)
 *   verify pk msg sig                                          -> "1" or "0"
 * Typecodes are decimal; SEED (32 bytes), I (16 bytes) and the rest are hex.
 * "index" is written into the 8-byte counter at the start of the private key before loading it. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hss.h"

static unsigned char rnd[48];
static bool fixed_random(void *out, size_t len) {
    if (len != sizeof rnd) return false;
    memcpy(out, rnd, len);
    return true;
}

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
    static unsigned char msg[1 << 20], sig[1 << 20], pk[HSS_MAX_PUBLIC_KEY_LEN];
    while (fgets(line, sizeof line, stdin)) {
        char *cmd = strtok(line, " \t\n");
        if (!cmd) continue;
        if (!strcmp(cmd, "verify")) {
            unsigned char vpk[1024];
            unhex(tok(), vpk, sizeof vpk);
            size_t ml = unhex(tok(), msg, sizeof msg);
            size_t sl = unhex(tok(), sig, sizeof sig);
            printf("%d\n", hss_validate_signature(vpk, msg, ml, sig, sl, NULL) ? 1 : 0);
            fflush(stdout);
            continue;
        }
        unsigned levels = atoi(tok());
        param_set_t lm[MAX_HSS_LEVELS], ots[MAX_HSS_LEVELS];
        for (unsigned i = 0; i < levels; i++) { lm[i] = atoi(tok()); ots[i] = atoi(tok()); }
        unhex(tok(), rnd, 32);
        unhex(tok(), rnd + 32, 16);
        unsigned char priv[64];
        if (!hss_generate_private_key(fixed_random, levels, lm, ots, NULL, priv, pk, sizeof pk, NULL, 0, NULL)) {
            printf("error keygen\n"); fflush(stdout); continue;
        }
        size_t pklen = hss_get_public_key_len(levels, lm, ots);
        if (!strcmp(cmd, "keygen")) { puthex("pk", pk, pklen); fflush(stdout); continue; }
        unsigned long long index = strtoull(tok(), NULL, 10);
        size_t ml = unhex(tok(), msg, sizeof msg);
        for (int i = 0; i < 8; i++) priv[i] = (unsigned char)(index >> (56 - 8 * i));
        struct hss_working_key *w = hss_load_private_key(NULL, priv, 0, NULL, 0, NULL);
        if (!w) { printf("error load\n"); fflush(stdout); continue; }
        size_t sl = hss_get_signature_len(levels, lm, ots);
        if (!hss_generate_signature(w, NULL, priv, msg, ml, sig, sl, NULL)) printf("error sign\n");
        else puthex("sig", sig, sl);
        hss_free_working_key(w);
        fflush(stdout);
    }
    return 0;
}
