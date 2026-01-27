#include "../../ct-verif.h"
#include "inner.h"
#include "src/x509/x509_minimal.c"
#include <bearssl.h>
#include "bearssl_rand.h"

void xm_append_wrapper(unsigned char *ctx, unsigned char *buf, size_t len){

	public_in(__SMACK_value(ctx));
    public_in(__SMACK_value(buf));
    public_in(__SMACK_value(len));

	public_in(__SMACK_values(ctx, 1));
	public_in(__SMACK_values(buf, len));

	return xm_append(ctx, buf, len);
}

#ifdef TEST
#include <stddef.h>
#include <bearssl.h>

int
sock_read(void *ctx, unsigned char *buf, size_t len)
{
	return 0;
}

int
sock_write(void *ctx, const unsigned char *buf, size_t len)
{
	return 0;
}

/* INCLUDE THE REAL VALID INPUT */
#include "cert_data.h"

/* * We need global buffers to store the decoded Trust Anchor data.
 * These act as the "Trusted Store".
 */
static br_x509_trust_anchor ta;
static unsigned char dn_buf[128];
static size_t dn_len;
static br_x509_pkey ta_pkey;
static unsigned char key_buf[512]; // Buffer for the RSA-1024 key

/* Helper to capture the Distinguished Name (DN) during decoding */
static void ta_append_dn(void *ctx, const void *buf, size_t len) {
    if (dn_len + len <= sizeof(dn_buf)) {
        memcpy(dn_buf + dn_len, buf, len);
        dn_len += len;
    }
}

/* * DYNAMIC TRUST SETUP
 * This function uses the BearSSL Decoder to parse our 'cert_der'.
 * It extracts the Name and Public Key to create a valid Trust Anchor.
 */
void setup_self_trust() {
    br_x509_decoder_context dc;
    
    // Initialize decoder
    br_x509_decoder_init(&dc, ta_append_dn, NULL);
    
    // Push the valid cert data into the decoder
    br_x509_decoder_push(&dc, cert_der, cert_der_len);
    
    // Check if decoding worked
    if (br_x509_decoder_last_error(&dc) == 0) {
        br_x509_pkey *pk = br_x509_decoder_get_pkey(&dc);
        
        // Copy Public Key data to our persistent buffers
        ta_pkey.key_type = pk->key_type;
        ta_pkey.key.rsa.nlen = pk->key.rsa.nlen;
        ta_pkey.key.rsa.elen = pk->key.rsa.elen;
        ta_pkey.key.rsa.n = key_buf;
        ta_pkey.key.rsa.e = key_buf + pk->key.rsa.nlen;
        memcpy(ta_pkey.key.rsa.n, pk->key.rsa.n, pk->key.rsa.nlen);
        memcpy(ta_pkey.key.rsa.e, pk->key.rsa.e, pk->key.rsa.elen);
        
        // Finalize Trust Anchor
        ta.dn.data = dn_buf;
        ta.dn.len = dn_len;
        ta.flags = BR_X509_TA_CA; // Trust this as a CA
        ta.pkey = ta_pkey;
        
        printf("[Setup] Trust Anchor extracted successfully.\n");
    } else {
        printf("[Setup] Failed to decode cert! Error: %d\n", br_x509_decoder_last_error(&dc));
    }
}

void main() {
    br_x509_minimal_context ctx;
    
    // 1. PREPARE TRUST (Real Stuff)
    // We decode the cert to establish it as a trusted root.
    setup_self_trust();

    // 2. INITIALIZE ENGINE (Fresh, no snapshots)
    br_x509_minimal_init(&ctx, &br_sha256_vtable, &ta, 1);
    
    // 3. SET REAL ALGORITHMS (No Fakes)
    br_x509_minimal_set_hash(&ctx, br_sha1_ID, &br_sha1_vtable);
    br_x509_minimal_set_hash(&ctx, br_sha256_ID, &br_sha256_vtable);
    br_x509_minimal_set_rsa(&ctx, &br_rsa_i31_pkcs1_vrfy); // Real RSA Math

    // 4. SET TIME
    // Set validation time to roughly now (Days since Jan 1 1970)
    // 20000 days = Year 2024. Ensures we aren't "Expired".
    br_x509_minimal_set_time(&ctx, 741528, 0);

    // 5. START CHAIN
    ctx.vtable->start_chain(&ctx.vtable, NULL);
    
    // 6. START CERT
    // Use the exact length from the generated header file
    ctx.vtable->start_cert(&ctx.vtable, cert_der_len);

    printf("Running xm_append with %d bytes of valid data...\n", cert_der_len);

    // 7. RUN PARSING
    xm_append((const br_x509_class **)&ctx, cert_der, cert_der_len);
    
    // 8. VERIFY (Real Math)
    // This calculates the SHA256 hash, decrypts the RSA signature, and compares them.
    ctx.vtable->end_cert(&ctx.vtable);
    unsigned err = ctx.vtable->end_chain(&ctx.vtable);

    printf("Final Result: %d\n", err);
    if (err == 0) {
        printf("SUCCESS: Certificate verified with real crypto!\n");
    } else {
        printf("FAILURE: Error code %d\n", err);
    }
}
#endif


