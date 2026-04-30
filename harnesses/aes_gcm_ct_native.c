/*
 * Native runner for BearSSL AES-GCM CT benchmark.
 */

#include "ct-verif.h"
#include "bearssl.h"
#include "native_runner.h"

#include <string.h>

#define KEY_LEN   16
#define NONCE_LEN 12
#define DATA_LEN  32
#define TAG_LEN   16

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <input.input>\n", argv[0]);
        return 1;
    }

    unsigned char key[KEY_LEN];
    unsigned char nonce[NONCE_LEN];
    unsigned char data[DATA_LEN];
    unsigned char tag[TAG_LEN];

    memset(key, 0, KEY_LEN);

    native_input_t *inp = native_parse_input(argv[1]);
    native_read_buffer(inp, "nonce", nonce, sizeof(nonce));
    native_read_buffer(inp, "data", data, sizeof(data));
    native_free_input(inp);

    br_aes_ct_ctr_keys bc;
    br_aes_ct_ctr_init(&bc, key, KEY_LEN);

    br_gcm_context ctx;
    br_gcm_init(&ctx, &bc.vtable, br_ghash_ctmul);

    br_gcm_reset(&ctx, nonce, NONCE_LEN);
    br_gcm_flip(&ctx);
    br_gcm_run(&ctx, 1, data, DATA_LEN);
    br_gcm_get_tag(&ctx, tag);

    native_hexdump("data", data, DATA_LEN);
    native_hexdump("tag", tag, TAG_LEN);
    return 0;
}
