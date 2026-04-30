/*
 * Native runner for BearSSL Chacha20 CT benchmark.
 */

#include "ct-verif.h"
#include "bearssl.h"
#include "native_runner.h"

#include <string.h>

#define KEY_LEN  32
#define DATA_LEN 64

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <input.input>\n", argv[0]);
        return 1;
    }

    unsigned char key[KEY_LEN];
    unsigned char iv[12];
    unsigned char data[DATA_LEN];
    size_t counter = 0;

    memset(key, 0, KEY_LEN);

    native_input_t *inp = native_parse_input(argv[1]);
    native_read_buffer(inp, "iv", iv, sizeof(iv));
    native_read_buffer(inp, "data", data, sizeof(data));
    native_read_scalar(inp, "counter", &counter);
    native_free_input(inp);

    br_chacha20_ct_run(key, iv, (uint32_t)counter, data, DATA_LEN);

    native_hexdump("data", data, DATA_LEN);
    return 0;
}
