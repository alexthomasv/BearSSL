/*
 * ct-verif harness for BearSSL Chacha20-Poly1305 AEAD (CT implementation).
 * The key is marked private; nonce, aad, and plaintext are public.
 * Expected result: SECURE.
 */
#include "../../ct-verif.h"
#include "bearssl.h"

#include <string.h>

#define KEY_LEN   32
#define NONCE_LEN 12
#define DATA_LEN  64
#define TAG_LEN   16
#define AAD_LEN   8

void poly_chacha_ct_wrapper(void) {
    unsigned char key[KEY_LEN];
    unsigned char nonce[NONCE_LEN];
    unsigned char data[DATA_LEN];
    unsigned char aad[AAD_LEN];
    unsigned char tag[TAG_LEN];

    /* Key is secret */
    /* Nonce, AAD, and data are public */
    public_in(__SMACK_value(nonce));
    public_in(__SMACK_values(nonce, NONCE_LEN));
    public_in(__SMACK_value(aad));
    public_in(__SMACK_values(aad, AAD_LEN));
    public_in(__SMACK_value(data));
    public_in(__SMACK_values(data, DATA_LEN));

    br_poly1305_ctmul_run(key, nonce, data, DATA_LEN,
                           aad, AAD_LEN, tag, br_chacha20_ct_run, 1);

    /* Output ciphertext and tag are public */
    public_out(__SMACK_value(data));
    public_out(__SMACK_values(data, DATA_LEN));
    public_out(__SMACK_value(tag));
    public_out(__SMACK_values(tag, TAG_LEN));
}
