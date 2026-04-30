/*
 * ct-verif harness for BearSSL Chacha20 (CT implementation).
 * The key is marked private; nonce and counter are public.
 * Expected result: SECURE.
 */
#include "../../ct-verif.h"
#include "bearssl.h"

#include <string.h>

#define KEY_LEN  32
#define DATA_LEN 64

void chacha20_ct_wrapper(void) {
    unsigned char key[KEY_LEN];
    unsigned char iv[12];
    unsigned char data[DATA_LEN];
    uint32_t counter = 0;

    /* Key is secret */
    /* IV, counter, data are public */
    public_in(__SMACK_value(iv));
    public_in(__SMACK_values(iv, 12));
    public_in(__SMACK_value(data));
    public_in(__SMACK_values(data, DATA_LEN));
    public_in(__SMACK_value(counter));

    br_chacha20_ct_run(key, iv, counter, data, DATA_LEN);

    /* Output is public */
    public_out(__SMACK_value(data));
    public_out(__SMACK_values(data, DATA_LEN));
}
