/*
 * ct-verif harness for BearSSL AES-GCM with bitslice (ct) backend.
 * The key is marked private; nonce and plaintext are public.
 * Expected result: SECURE.
 */
#include "../../ct-verif.h"
#include "bearssl.h"

#include <string.h>

#define KEY_LEN   16
#define NONCE_LEN 12
#define DATA_LEN  32
#define TAG_LEN   16
#define AAD_LEN   0

void aes_gcm_ct_wrapper(void) {
    unsigned char key[KEY_LEN];
    unsigned char nonce[NONCE_LEN];
    unsigned char data[DATA_LEN];
    unsigned char tag[TAG_LEN];

    /* Key is secret */
    /* Nonce and data are public */
    public_in(__SMACK_value(nonce));
    public_in(__SMACK_values(nonce, NONCE_LEN));
    public_in(__SMACK_value(data));
    public_in(__SMACK_values(data, DATA_LEN));

    br_aes_ct_ctr_keys bc;
    br_aes_ct_ctr_init(&bc, key, KEY_LEN);

    br_gcm_context ctx;
    br_gcm_init(&ctx, &bc.vtable, br_ghash_ctmul);

    br_gcm_reset(&ctx, nonce, NONCE_LEN);
    br_gcm_flip(&ctx);
    br_gcm_run(&ctx, 1, data, DATA_LEN);
    br_gcm_get_tag(&ctx, tag);

    /* Output ciphertext and tag are public */
    public_out(__SMACK_value(data));
    public_out(__SMACK_values(data, DATA_LEN));
    public_out(__SMACK_value(tag));
    public_out(__SMACK_values(tag, TAG_LEN));
}
