#include "../ct-verif.h"
#include "inner.h"
#include "src/ssl/ssl_hs_client.c"
#include <bearssl.h>
#include "bearssl_rand.h"

int verify_ske_wrapper(unsigned char *ctx, int hash, int use_rsa, size_t sig_len, unsigned char *xc, unsigned char *pub_key){

	public_in(__SMACK_value(ctx));
    public_in(__SMACK_value(hash));
    public_in(__SMACK_value(use_rsa));
    public_in(__SMACK_value(sig_len));

	// The Client Context (Public memory layout)
    // We treat the bulk of the struct as public.
    public_in(__SMACK_values(ctx, 3720));

    // The Random Number Generator State (144+ bytes)
    // This is the source of the Ephemeral Private Key. 
    // Marked PRIVATE so SMACK treats the generated key as secret.
    private_in(__SMACK_values((char *)&((br_ssl_client_context *)ctx)->eng.rng, 1));

    // The Scratchpad (512 bytes)
    // This is where the calculated Pre-Master Secret (PMS) is stored.
    // Marked PRIVATE to track the secret result.
    private_in(__SMACK_values((char *)&((br_ssl_client_context *)ctx)->eng.pad, 1));


    ((br_ssl_client_context *)ctx)->eng.x509ctx = (const br_x509_class **)xc;
    ((br_x509_minimal_context *)xc)->pkey.key.ec.q = pub_key;
    ((br_x509_minimal_context *)xc)->pkey.key.ec.qlen = 65;

    ((br_x509_minimal_context *)xc)->vtable = &br_x509_minimal_vtable;
    ((br_ssl_client_context *)ctx)->eng.iec = &br_ec_all_m31;
    ((br_ssl_client_context *)ctx)->eng.iecdsa = &br_ecdsa_i31_vrfy_asn1;

    br_multihash_init(&((br_ssl_client_context *)ctx)->eng.mhash);
    br_multihash_setimpl(&((br_ssl_client_context *)ctx)->eng.mhash, br_sha256_ID, &br_sha256_vtable);


    return verify_SKE_sig((br_ssl_client_context *)ctx, hash, use_rsa, sig_len);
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

// -----------------------------------------------------------------------------
// HELPER: Hardcoded "Server" Private Key (scalar) for NIST P-256
// -----------------------------------------------------------------------------
static unsigned char SERVER_PRI_KEY_BYTES[32] = {
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x01
};

// -----------------------------------------------------------------------------
// HELPER: Mock X.509 Validator
// This tricks the engine into thinking it verified a certificate and found a key.
// -----------------------------------------------------------------------------
static br_x509_pkey MOCK_TARGET_PKEY; // We will fill this in main()

// The Engine calls this function to get the Peer Key
static const br_x509_pkey *
mock_get_pkey(const br_x509_class *const *ctx, unsigned *usages)
{
    // Tell the engine this key is good for Key Exchange and Signatures
    if (usages) { *usages = BR_KEYTYPE_KEYX | BR_KEYTYPE_SIGN; }
    return &MOCK_TARGET_PKEY;
}

// The V-Table (Method list) for our Mock Validator
// We only implement 'get_pkey' (the last one); others can be NULL for this test.
static const br_x509_class MOCK_X509_VTABLE = {
    0, // start_chain
    0, // start_cert
    0, // append
    0, // end_cert
    0, // end_chain
    mock_get_pkey
};

// The Context Pointer (what ctx.eng.mx509 actually points to)
static const br_x509_class *MOCK_X509_CONTEXT = &MOCK_X509_VTABLE;


// -----------------------------------------------------------------------------
// MAIN TEST HARNESS
// -----------------------------------------------------------------------------

int main(void) {
    br_ssl_client_context ctx;
    
    // 1. Init
    memset(&ctx, 0, sizeof(ctx));
    ctx.eng.session.version = BR_TLS12;
    br_hmac_drbg_init(&ctx.eng.rng, &br_sha256_vtable, "seed", 4);

    // CHANGE 1: Use the P-256 specific implementation (m15)
    // This is more robust for P-256 than the generic 'all_m31'
    ctx.eng.iec = &br_ec_p256_m15;               
    ctx.eng.iecdsa = &br_ecdsa_i15_vrfy_asn1;   
    
    br_multihash_init(&ctx.eng.mhash);
    br_multihash_setimpl(&ctx.eng.mhash, br_sha256_ID, &br_sha256_vtable);

    // 2. Handshake Setup
    memset(ctx.eng.client_random, 0xAA, 32);
    memset(ctx.eng.server_random, 0xBB, 32);
    ctx.eng.ecdhe_curve = BR_EC_secp256r1;
    
    size_t glen;
    const unsigned char *gen = ctx.eng.iec->generator(BR_EC_secp256r1, &glen);
    memcpy(ctx.eng.ecdhe_point, gen, glen);
    ctx.eng.ecdhe_point_len = glen;

    // 3. Validator Setup
    static br_x509_minimal_context xc;
    memset(&xc, 0, sizeof(xc));
    xc.vtable = &br_x509_minimal_vtable;

    // 4. Generate Key (Using the P-256 engine)
    static unsigned char server_pub_point[65]; 
    memcpy(server_pub_point, gen, glen);
    
    // Check return code strictly
    if (ctx.eng.iec->mul(server_pub_point, glen, SERVER_PRI_KEY_BYTES, 32, BR_EC_secp256r1) != 1) {
        printf("Error: Key generation failed.\n");
        return 1;
    }

    xc.err = 32;          
    xc.num_certs = 1;    
    xc.pkey.key_type = BR_KEYTYPE_EC;
    xc.pkey.key.ec.curve = BR_EC_secp256r1;
    xc.pkey.key.ec.q = server_pub_point;
    xc.pkey.key.ec.qlen = glen;
    ctx.eng.x509ctx = (const br_x509_class **)&xc;

    // 5. Sign (Using compatible i15 signer)
    br_ec_private_key sk;
    sk.curve = BR_EC_secp256r1;
    sk.x = SERVER_PRI_KEY_BYTES; 
    sk.xlen = 32;

    br_sha256_context sha;
    br_sha256_init(&sha);
    br_sha256_update(&sha, ctx.eng.client_random, 32);
    br_sha256_update(&sha, ctx.eng.server_random, 32);
    unsigned char params_head[4] = { 3, 0, 23, (unsigned char)ctx.eng.ecdhe_point_len };
    br_sha256_update(&sha, params_head, 4);
    br_sha256_update(&sha, ctx.eng.ecdhe_point, ctx.eng.ecdhe_point_len);
    
    unsigned char hash_out[32];
    br_sha256_out(&sha, hash_out);

    // Use i15 signer to match the m15 engine
    size_t sig_len = br_ecdsa_i15_sign_asn1(
        &br_ec_p256_m15, &br_sha256_vtable, hash_out, &sk, ctx.eng.pad);

    printf("[Setup] Generated signature (%zu bytes)\n", sig_len);

    // Save copy
    unsigned char sig_safe_copy[128];
    memcpy(sig_safe_copy, ctx.eng.pad, sig_len);

    // 6. DEBUG: Explicit Verification
    xc.key_usages = BR_KEYTYPE_KEYX | BR_KEYTYPE_SIGN;
    
    printf("[Debug] Verifying...\n");
    // Call the i15 verifier explicitly
    if (br_ecdsa_i15_vrfy_asn1(&br_ec_p256_m15, 
                               hash_out, 32, 
                               &xc.pkey.key.ec, 
                               sig_safe_copy, sig_len)) 
    {
        printf("[Debug] SUCCESS: Math is valid.\n");
    } else {
        printf("[Debug] FAILURE: Math mismatch.\n");
        return 1;
    }

    // 7. Run SKE Test
    // Restore pad
    memcpy(ctx.eng.pad, sig_safe_copy, sig_len);
    
    printf("[Action] Running verify_SKE_sig...\n");
    int ret = verify_SKE_sig(&ctx, br_sha256_ID, 0, sig_len);
    printf("[Done] Execution finished: %d\n", ret);
    
    return 0;
}

#endif


