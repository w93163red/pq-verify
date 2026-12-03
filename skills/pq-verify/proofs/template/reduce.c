/* Stand-in for your implementation: the Barrett reduction and a polynomial
 * wrapper as many ML-KEM implementations write them. Replace this file with
 * a harness that #includes your own source unchanged. */
#include <stdint.h>

#define Q 3329

int16_t barrett_reduce(int16_t a) {
    const int16_t v = ((1 << 26) + Q / 2) / Q;
    int16_t t = (int16_t)(((int32_t)v * a + (1 << 25)) >> 26);
    t = (int16_t)(t * Q);
    return (int16_t)(a - t);
}

void poly_reduce(int16_t r[256]) {
    for (unsigned i = 0; i < 256; i++)
        r[i] = barrett_reduce(r[i]);
}
