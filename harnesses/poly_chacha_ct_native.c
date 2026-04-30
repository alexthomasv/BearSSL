/*
 * Native runner for BearSSL Poly1305-Chacha20 CT AEAD benchmark.
 */

#include "ct-verif.h"
#include "bearssl.h"
#include "native_runner.h"

#include <string.h>

#define KEY_LEN   32
#define NONCE_LEN 12
#define DATA_LEN  64
#define TAG_LEN   16
#define AAD_LEN   8

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <input.input>\n", argv[0]);
        return 1;
    }

    unsigned char key[KEY_LEN];
    unsigned char nonce[NONCE_LEN];
    unsigned char data[DATA_LEN];
    unsigned char aad[AAD_LEN];
    unsigned char tag[TAG_LEN];

    memset(key, 0, KEY_LEN);

    native_input_t *inp = native_parse_input(argv[1]);
    native_read_buffer(inp, "nonce", nonce, sizeof(nonce));
    native_read_buffer(inp, "data", data, sizeof(data));
    native_read_buffer(inp, "aad", aad, sizeof(aad));
    native_free_input(inp);

    br_poly1305_ctmul_run(key, nonce, data, DATA_LEN,
                           aad, AAD_LEN, tag, br_chacha20_ct_run, 1);

    native_hexdump("data", data, DATA_LEN);
    native_hexdump("tag", tag, TAG_LEN);
    return 0;
}
