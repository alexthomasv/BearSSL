#include "../../ct-verif.h"
#include "inner.h"
#include "../src/ssl/ssl_hs_client.c"
#include <bearssl.h>
#include "bearssl_rand.h"

int pms_ecdh_wrapper(unsigned char *ctx, unsigned ecdhe, int prf_id){

	public_in(__SMACK_value(ctx));
    public_in(__SMACK_value(ecdhe));
    public_in(__SMACK_value(prf_id));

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


    ((br_ssl_client_context *)ctx)->eng.iec = &br_ec_all_m31; 
    ((br_ssl_client_context *)ctx)->eng.ecdhe_curve = BR_EC_secp256r1;
    br_hmac_drbg_init(&((br_ssl_client_context *)ctx)->eng.rng, &br_sha256_vtable, "seed", 4);
    ((br_ssl_client_context *)ctx)->eng.session.version = BR_TLS12; 

	return make_pms_ecdh((br_ssl_client_context *)ctx, ecdhe, prf_id);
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

void main() {
    br_ssl_client_context ctx;
    unsigned ecdhe = 1;
    int prf_id = br_sha256_ID;

	size_t off_point = offsetof(br_ssl_client_context, eng.ecdhe_point);
    size_t off_len   = offsetof(br_ssl_client_context, eng.ecdhe_point_len);

	printf("ecdhe: %zu\n", ecdhe);
	printf("prf_id: %zu\n", prf_id);
	printf("sizeof(ctx): %zu\n", sizeof(ctx));
    printf("Offset of ctx.eng.ecdhe_point:     %zu (0x%X)\n", off_point, off_point);
    printf("Offset of ctx.eng.ecdhe_point_len: %zu (0x%X)\n", off_len, off_len);

    memset(&ctx, 0, sizeof(ctx));

    // 1. Set the Implementation
    ctx.eng.iec = &br_ec_all_m31; 

    // 2. Set Curve and Generator Point (THE FIX)
    ctx.eng.ecdhe_curve = BR_EC_secp256r1;
    
    // Get the standard Generator Point for P-256 from the library
    size_t glen;
    const unsigned char *gen_point = ctx.eng.iec->generator(BR_EC_secp256r1, &glen);
    
    // Copy it into the context (simulating a valid Server Public Key)
    if (glen <= sizeof(ctx.eng.ecdhe_point)) {
        memcpy(ctx.eng.ecdhe_point, gen_point, glen);
        ctx.eng.ecdhe_point_len = glen;
    } else {
        printf("Error: Point buffer too small\n");
        return;
    }

	printf("Generator Size: %zu bytes\n", glen);
    printf("Generator Point (Hex): ");
    for (size_t i = 0; i < glen; i++) {
        printf("%02X", gen_point[i]);
    }
    printf("\n");

    // 3. Initialize RNG
    br_hmac_drbg_init(&ctx.eng.rng, &br_sha256_vtable, "seed", 4);

    // 4. Set Version
    ctx.eng.session.version = BR_TLS12; 

    // This will now succeed (Result: 32)
    int res = make_pms_ecdh(&ctx, ecdhe, prf_id);
    
    if (res < 0) {
        printf("make_pms_ecdh FAILED with error: %d\n", -res);
    } else {
        printf("make_pms_ecdh SUCCESS. Result length: %d\n", res);
    }
}

#endif


