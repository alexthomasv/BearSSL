/*
 * ct-verif harness for BearSSL AES-CBC with big (T-table) backend.
 * The key is marked private; plaintext and IV are public.
 * Expected result: INSECURE (T-table AES uses key-dependent lookups).
 */
#include "../../ct-verif.h"
#include "bearssl.h"

#include <string.h>

#define KEY_LEN  16
#define DATA_LEN 32

void aes_cbc_big_encrypt_wrapper(void) {
    unsigned char key[KEY_LEN];
    unsigned char iv[16];
    unsigned char data[DATA_LEN];

    /* Key is secret (private — no annotation needed, default) */
    /* IV and data are public inputs */
    public_in(__SMACK_value(iv));
    public_in(__SMACK_values(iv, 16));
    public_in(__SMACK_value(data));
    public_in(__SMACK_values(data, DATA_LEN));

    br_aes_big_cbcenc_keys ctx;
    br_aes_big_cbcenc_init(&ctx, key, KEY_LEN);
    br_aes_big_cbcenc_run(&ctx, iv, data, DATA_LEN);

    /* Output ciphertext is public */
    public_out(__SMACK_value(data));
    public_out(__SMACK_values(data, DATA_LEN));
}
