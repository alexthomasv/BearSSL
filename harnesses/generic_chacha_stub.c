/*
 * Minimal stub for generic_chacha — just casts the function pointer and calls it.
 * Avoids pulling in the full ssl/generic.c with all its TLS dependencies.
 */
#include <stdint.h>
#include <stddef.h>

typedef uint32_t (*br_chacha20_run_fn)(const void *key, const void *iv,
    uint32_t cc, void *data, size_t len);

uint32_t generic_chacha(void *fn_pointer, const void *key,
    const void *iv, uint32_t cc, void *data, size_t len)
{
    br_chacha20_run_fn fn = (br_chacha20_run_fn)fn_pointer;
    return fn(key, iv, cc, data, len);
}
