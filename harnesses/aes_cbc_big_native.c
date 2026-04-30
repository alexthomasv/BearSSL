/*
 * Native runner for AES-CBC big (T-table) benchmark.
 */

#include "ct-verif.h"
#include "bearssl.h"
#include "native_runner.h"

#include <string.h>

#define KEY_LEN  16
#define DATA_LEN 32

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <input.input>\n", argv[0]);
        return 1;
    }

    unsigned char key[KEY_LEN];
    unsigned char iv[16];
    unsigned char data[DATA_LEN];

    memset(key, 0, KEY_LEN);

    native_input_t *inp = native_parse_input(argv[1]);
    native_read_buffer(inp, "iv", iv, sizeof(iv));
    native_read_buffer(inp, "data", data, sizeof(data));
    native_free_input(inp);

    br_aes_big_cbcenc_keys ctx;
    br_aes_big_cbcenc_init(&ctx, key, KEY_LEN);
    br_aes_big_cbcenc_run(&ctx, iv, data, DATA_LEN);

    native_hexdump("data", data, DATA_LEN);
    native_hexdump("iv", iv, 16);
    return 0;
}
