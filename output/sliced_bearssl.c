#include "../../ct-verif.h"

typedef long unsigned int size_t;
extern void *memcpy (void *__restrict __dest, const void *__restrict __src,
       size_t __n) __attribute__ ((__nothrow__ )) __attribute__ ((__nonnull__ (1, 2)));
extern void *memmove (void *__dest, const void *__src, size_t __n)
     __attribute__ ((__nothrow__ )) __attribute__ ((__nonnull__ (1, 2)));
extern void *memset (void *__s, int __c, size_t __n) __attribute__ ((__nothrow__ )) __attribute__ ((__nonnull__ (1)));
extern int memcmp (const void *__s1, const void *__s2, size_t __n)
     __attribute__ ((__nothrow__ )) __attribute__ ((__pure__)) __attribute__ ((__nonnull__ (1, 2)));
struct __locale_struct
{
  struct __locale_data *__locales[13];
  const unsigned short int *__ctype_b;
  const int *__ctype_tolower;
  const int *__ctype_toupper;
  const char *__names[13];
};
typedef struct __locale_struct *__locale_t;

typedef __locale_t locale_t;
extern size_t strlen (const char *__s)
     __attribute__ ((__nothrow__ )) __attribute__ ((__pure__)) __attribute__ ((__nonnull__ (1)));

typedef long int ptrdiff_t;
typedef int wchar_t;
typedef struct {
  long long __clang_max_align_nonce1
      __attribute__((__aligned__(__alignof__(long long))));
  long double __clang_max_align_nonce2
      __attribute__((__aligned__(__alignof__(long double))));
} max_align_t;
typedef unsigned char __u_char;
typedef unsigned short int __u_short;
typedef unsigned int __u_int;
typedef unsigned long int __u_long;
typedef signed char __int8_t;
typedef unsigned char __uint8_t;
typedef signed short int __int16_t;
typedef unsigned short int __uint16_t;
typedef signed int __int32_t;
typedef unsigned int __uint32_t;
typedef signed long int __int64_t;
typedef unsigned long int __uint64_t;
typedef __int8_t __int_least8_t;
typedef __uint8_t __uint_least8_t;
typedef __int16_t __int_least16_t;
typedef __uint16_t __uint_least16_t;
typedef __int32_t __int_least32_t;
typedef __uint32_t __uint_least32_t;
typedef __int64_t __int_least64_t;
typedef __uint64_t __uint_least64_t;
typedef long int __quad_t;
typedef unsigned long int __u_quad_t;
typedef long int __intmax_t;
typedef unsigned long int __uintmax_t;
typedef unsigned long int __dev_t;
typedef unsigned int __uid_t;
typedef unsigned int __gid_t;
typedef unsigned long int __ino_t;
typedef unsigned long int __ino64_t;
typedef unsigned int __mode_t;
typedef unsigned long int __nlink_t;
typedef long int __off_t;
typedef long int __off64_t;
typedef int __pid_t;
typedef struct { int __val[2]; } __fsid_t;
typedef long int __clock_t;
typedef unsigned long int __rlim_t;
typedef unsigned long int __rlim64_t;
typedef unsigned int __id_t;
typedef long int __time_t;
typedef unsigned int __useconds_t;
typedef long int __suseconds_t;
typedef long int __suseconds64_t;
typedef int __daddr_t;
typedef int __key_t;
typedef int __clockid_t;
typedef void * __timer_t;
typedef long int __blksize_t;
typedef long int __blkcnt_t;
typedef long int __blkcnt64_t;
typedef unsigned long int __fsblkcnt_t;
typedef unsigned long int __fsblkcnt64_t;
typedef unsigned long int __fsfilcnt_t;
typedef unsigned long int __fsfilcnt64_t;
typedef long int __fsword_t;
typedef long int __ssize_t;
typedef long int __syscall_slong_t;
typedef unsigned long int __syscall_ulong_t;
typedef __off64_t __loff_t;
typedef char *__caddr_t;
typedef long int __intptr_t;
typedef unsigned int __socklen_t;
typedef int __sig_atomic_t;
typedef __int8_t int8_t;
typedef __int16_t int16_t;
typedef __int32_t int32_t;
typedef __int64_t int64_t;
typedef __uint8_t uint8_t;
typedef __uint16_t uint16_t;
typedef __uint32_t uint32_t;
typedef __uint64_t uint64_t;
typedef __int_least8_t int_least8_t;
typedef __int_least16_t int_least16_t;
typedef __int_least32_t int_least32_t;
typedef __int_least64_t int_least64_t;
typedef __uint_least8_t uint_least8_t;
typedef __uint_least16_t uint_least16_t;
typedef __uint_least32_t uint_least32_t;
typedef __uint_least64_t uint_least64_t;
typedef signed char int_fast8_t;
typedef long int int_fast16_t;
typedef long int int_fast32_t;
typedef long int int_fast64_t;
typedef unsigned char uint_fast8_t;
typedef unsigned long int uint_fast16_t;
typedef unsigned long int uint_fast32_t;
typedef unsigned long int uint_fast64_t;
typedef long int intptr_t;
typedef unsigned long int uintptr_t;
typedef __intmax_t intmax_t;
typedef __uintmax_t uintmax_t;
typedef struct br_hash_class_ br_hash_class;
struct br_hash_class_ {
 size_t context_size;
 uint32_t desc;
 void (*init)(const br_hash_class **ctx);
 void (*update)(const br_hash_class **ctx, const void *data, size_t len);
 void (*out)(const br_hash_class *const *ctx, void *dst);
 uint64_t (*state)(const br_hash_class *const *ctx, void *dst);
 void (*set_state)(const br_hash_class **ctx,
  const void *stb, uint64_t count);
};
extern const br_hash_class br_md5_vtable;
typedef struct {
 const br_hash_class *vtable;
 unsigned char buf[64];
 uint64_t count;
 uint32_t val[4];
} br_md5_context;
void br_md5_init(br_md5_context *ctx);
void br_md5_update(br_md5_context *ctx, const void *data, size_t len);
void br_md5_out(const br_md5_context *ctx, void *out);
uint64_t br_md5_state(const br_md5_context *ctx, void *out);
void br_md5_set_state(br_md5_context *ctx, const void *stb, uint64_t count);
extern const br_hash_class br_sha1_vtable;
typedef struct {
 const br_hash_class *vtable;
 unsigned char buf[64];
 uint64_t count;
 uint32_t val[5];
} br_sha1_context;
void br_sha1_init(br_sha1_context *ctx);
void br_sha1_update(br_sha1_context *ctx, const void *data, size_t len);
void br_sha1_out(const br_sha1_context *ctx, void *out);
uint64_t br_sha1_state(const br_sha1_context *ctx, void *out);
void br_sha1_set_state(br_sha1_context *ctx, const void *stb, uint64_t count);
extern const br_hash_class br_sha224_vtable;
typedef struct {
 const br_hash_class *vtable;
 unsigned char buf[64];
 uint64_t count;
 uint32_t val[8];
} br_sha224_context;
void br_sha224_init(br_sha224_context *ctx);
void br_sha224_update(br_sha224_context *ctx, const void *data, size_t len);
void br_sha224_out(const br_sha224_context *ctx, void *out);
uint64_t br_sha224_state(const br_sha224_context *ctx, void *out);
void br_sha224_set_state(br_sha224_context *ctx,
 const void *stb, uint64_t count);
extern const br_hash_class br_sha256_vtable;
typedef br_sha224_context br_sha256_context;
void br_sha256_init(br_sha256_context *ctx);
void br_sha256_out(const br_sha256_context *ctx, void *out);
extern const br_hash_class br_sha384_vtable;
typedef struct {
 const br_hash_class *vtable;
 unsigned char buf[128];
 uint64_t count;
 uint64_t val[8];
} br_sha384_context;
void br_sha384_init(br_sha384_context *ctx);
void br_sha384_update(br_sha384_context *ctx, const void *data, size_t len);
void br_sha384_out(const br_sha384_context *ctx, void *out);
uint64_t br_sha384_state(const br_sha384_context *ctx, void *out);
void br_sha384_set_state(br_sha384_context *ctx,
 const void *stb, uint64_t count);
extern const br_hash_class br_sha512_vtable;
typedef br_sha384_context br_sha512_context;
void br_sha512_init(br_sha512_context *ctx);
extern const br_hash_class br_md5sha1_vtable;
typedef struct {
 const br_hash_class *vtable;
 unsigned char buf[64];
 uint64_t count;
 uint32_t val_md5[4];
 uint32_t val_sha1[5];
} br_md5sha1_context;
typedef union {
 const br_hash_class *vtable;
 br_md5_context md5;
 br_sha1_context sha1;
 br_sha224_context sha224;
 br_sha256_context sha256;
 br_sha384_context sha384;
 br_sha512_context sha512;
 br_md5sha1_context md5sha1;
} br_hash_compat_context;
typedef struct {
 unsigned char buf[128];
 uint64_t count;
 uint32_t val_32[25];
 uint64_t val_64[16];
 const br_hash_class *impl[6];
} br_multihash_context;
void br_multihash_zero(br_multihash_context *ctx);
static inline void
br_multihash_setimpl(br_multihash_context *ctx,
 int id, const br_hash_class *impl)
{
 ctx->impl[id - 1] = impl;
}
static inline const br_hash_class *
br_multihash_getimpl(const br_multihash_context *ctx, int id)
{
 return ctx->impl[id - 1];
}
void br_multihash_init(br_multihash_context *ctx);
void br_multihash_update(br_multihash_context *ctx,
 const void *data, size_t len);
size_t br_multihash_out(const br_multihash_context *ctx, int id, void *dst);
typedef void (*br_ghash)(void *y, const void *h, const void *data, size_t len);
void br_ghash_ctmul64(void *y, const void *h, const void *data, size_t len);
typedef struct {
 const br_hash_class *dig_vtable;
 unsigned char ksi[64], kso[64];
} br_hmac_key_context;
void br_hmac_key_init(br_hmac_key_context *kc,
 const br_hash_class *digest_vtable, const void *key, size_t key_len);
typedef struct {
 br_hash_compat_context dig;
 unsigned char kso[64];
 size_t out_len;
} br_hmac_context;
void br_hmac_init(br_hmac_context *ctx,
 const br_hmac_key_context *kc, size_t out_len);
void br_hmac_update(br_hmac_context *ctx, const void *data, size_t len);
size_t br_hmac_out(const br_hmac_context *ctx, void *out);
typedef struct {
 union {
  br_hmac_context hmac_ctx;
  br_hmac_key_context prk_ctx;
 } u;
 unsigned char buf[64];
 size_t ptr;
 size_t dig_len;
 unsigned chunk_num;
} br_hkdf_context;
extern const unsigned char br_hkdf_no_salt;
typedef struct {
 unsigned char dbuf[200];
 size_t dptr;
 size_t rate;
 uint64_t A[25];
} br_shake_context;
typedef struct br_block_cbcenc_class_ br_block_cbcenc_class;
struct br_block_cbcenc_class_ {
 size_t context_size;
 unsigned block_size;
 unsigned log_block_size;
 void (*init)(const br_block_cbcenc_class **ctx,
  const void *key, size_t key_len);
 void (*run)(const br_block_cbcenc_class *const *ctx,
  void *iv, void *data, size_t len);
};
typedef struct br_block_cbcdec_class_ br_block_cbcdec_class;
struct br_block_cbcdec_class_ {
 size_t context_size;
 unsigned block_size;
 unsigned log_block_size;
 void (*init)(const br_block_cbcdec_class **ctx,
  const void *key, size_t key_len);
 void (*run)(const br_block_cbcdec_class *const *ctx,
  void *iv, void *data, size_t len);
};
typedef struct br_block_ctr_class_ br_block_ctr_class;
struct br_block_ctr_class_ {
 size_t context_size;
 unsigned block_size;
 unsigned log_block_size;
 void (*init)(const br_block_ctr_class **ctx,
  const void *key, size_t key_len);
 uint32_t (*run)(const br_block_ctr_class *const *ctx,
  const void *iv, uint32_t cc, void *data, size_t len);
};
typedef struct br_block_ctrcbc_class_ br_block_ctrcbc_class;
struct br_block_ctrcbc_class_ {
 size_t context_size;
 unsigned block_size;
 unsigned log_block_size;
 void (*init)(const br_block_ctrcbc_class **ctx,
  const void *key, size_t key_len);
 void (*encrypt)(const br_block_ctrcbc_class *const *ctx,
  void *ctr, void *cbcmac, void *data, size_t len);
 void (*decrypt)(const br_block_ctrcbc_class *const *ctx,
  void *ctr, void *cbcmac, void *data, size_t len);
 void (*ctr)(const br_block_ctrcbc_class *const *ctx,
  void *ctr, void *data, size_t len);
 void (*mac)(const br_block_ctrcbc_class *const *ctx,
  void *cbcmac, const void *data, size_t len);
};
typedef struct {
 const br_block_cbcenc_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_big_cbcenc_keys;
typedef struct {
 const br_block_cbcdec_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_big_cbcdec_keys;
typedef struct {
 const br_block_ctr_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_big_ctr_keys;
typedef struct {
 const br_block_ctrcbc_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_big_ctrcbc_keys;
extern const br_block_cbcenc_class br_aes_big_cbcenc_vtable;
extern const br_block_cbcdec_class br_aes_big_cbcdec_vtable;
extern const br_block_ctr_class br_aes_big_ctr_vtable;
extern const br_block_ctrcbc_class br_aes_big_ctrcbc_vtable;
typedef struct {
 const br_block_cbcenc_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_small_cbcenc_keys;
typedef struct {
 const br_block_cbcdec_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_small_cbcdec_keys;
typedef struct {
 const br_block_ctr_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_small_ctr_keys;
typedef struct {
 const br_block_ctrcbc_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_small_ctrcbc_keys;
extern const br_block_cbcenc_class br_aes_small_cbcenc_vtable;
extern const br_block_cbcdec_class br_aes_small_cbcdec_vtable;
extern const br_block_ctr_class br_aes_small_ctr_vtable;
extern const br_block_ctrcbc_class br_aes_small_ctrcbc_vtable;
typedef struct {
 const br_block_cbcenc_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_ct_cbcenc_keys;
typedef struct {
 const br_block_cbcdec_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_ct_cbcdec_keys;
typedef struct {
 const br_block_ctr_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_ct_ctr_keys;
typedef struct {
 const br_block_ctrcbc_class *vtable;
 uint32_t skey[60];
 unsigned num_rounds;
} br_aes_ct_ctrcbc_keys;
extern const br_block_cbcenc_class br_aes_ct_cbcenc_vtable;
extern const br_block_cbcdec_class br_aes_ct_cbcdec_vtable;
extern const br_block_ctr_class br_aes_ct_ctr_vtable;
extern const br_block_ctrcbc_class br_aes_ct_ctrcbc_vtable;
typedef struct {
 const br_block_cbcenc_class *vtable;
 uint64_t skey[30];
 unsigned num_rounds;
} br_aes_ct64_cbcenc_keys;
typedef struct {
 const br_block_cbcdec_class *vtable;
 uint64_t skey[30];
 unsigned num_rounds;
} br_aes_ct64_cbcdec_keys;
typedef struct {
 const br_block_ctr_class *vtable;
 uint64_t skey[30];
 unsigned num_rounds;
} br_aes_ct64_ctr_keys;
typedef struct {
 const br_block_ctrcbc_class *vtable;
 uint64_t skey[30];
 unsigned num_rounds;
} br_aes_ct64_ctrcbc_keys;
extern const br_block_cbcenc_class br_aes_ct64_cbcenc_vtable;
extern const br_block_cbcdec_class br_aes_ct64_cbcdec_vtable;
extern const br_block_ctr_class br_aes_ct64_ctr_vtable;
extern const br_block_ctrcbc_class br_aes_ct64_ctrcbc_vtable;
void br_aes_ct64_cbcenc_init(br_aes_ct64_cbcenc_keys *ctx,
 const void *key, size_t len);
void br_aes_ct64_ctrcbc_init(br_aes_ct64_ctrcbc_keys *ctx,
 const void *key, size_t len);
uint32_t br_aes_ct64_ctr_run(const br_aes_ct64_ctr_keys *ctx,
 const void *iv, uint32_t cc, void *data, size_t len);
typedef struct {
 const br_block_cbcenc_class *vtable;
 union {
  unsigned char skni[16 * 15];
 } skey;
 unsigned num_rounds;
} br_aes_x86ni_cbcenc_keys;
typedef struct {
 const br_block_cbcdec_class *vtable;
 union {
  unsigned char skni[16 * 15];
 } skey;
 unsigned num_rounds;
} br_aes_x86ni_cbcdec_keys;
typedef struct {
 const br_block_ctr_class *vtable;
 union {
  unsigned char skni[16 * 15];
 } skey;
 unsigned num_rounds;
} br_aes_x86ni_ctr_keys;
typedef struct {
 const br_block_ctrcbc_class *vtable;
 union {
  unsigned char skni[16 * 15];
 } skey;
 unsigned num_rounds;
} br_aes_x86ni_ctrcbc_keys;
extern const br_block_cbcenc_class br_aes_x86ni_cbcenc_vtable;
extern const br_block_cbcdec_class br_aes_x86ni_cbcdec_vtable;
extern const br_block_ctr_class br_aes_x86ni_ctr_vtable;
extern const br_block_ctrcbc_class br_aes_x86ni_ctrcbc_vtable;
typedef struct {
 const br_block_cbcenc_class *vtable;
 union {
  unsigned char skni[16 * 15];
 } skey;
 unsigned num_rounds;
} br_aes_pwr8_cbcenc_keys;
typedef struct {
 const br_block_cbcdec_class *vtable;
 union {
  unsigned char skni[16 * 15];
 } skey;
 unsigned num_rounds;
} br_aes_pwr8_cbcdec_keys;
typedef struct {
 const br_block_ctr_class *vtable;
 union {
  unsigned char skni[16 * 15];
 } skey;
 unsigned num_rounds;
} br_aes_pwr8_ctr_keys;
typedef struct {
 const br_block_ctrcbc_class *vtable;
 union {
  unsigned char skni[16 * 15];
 } skey;
 unsigned num_rounds;
} br_aes_pwr8_ctrcbc_keys;
extern const br_block_cbcenc_class br_aes_pwr8_cbcenc_vtable;
extern const br_block_cbcdec_class br_aes_pwr8_cbcdec_vtable;
extern const br_block_ctr_class br_aes_pwr8_ctr_vtable;
extern const br_block_ctrcbc_class br_aes_pwr8_ctrcbc_vtable;
typedef union {
 const br_block_cbcenc_class *vtable;
 br_aes_big_cbcenc_keys c_big;
 br_aes_small_cbcenc_keys c_small;
 br_aes_ct_cbcenc_keys c_ct;
 br_aes_ct64_cbcenc_keys c_ct64;
 br_aes_x86ni_cbcenc_keys c_x86ni;
 br_aes_pwr8_cbcenc_keys c_pwr8;
} br_aes_gen_cbcenc_keys;
typedef union {
 const br_block_cbcdec_class *vtable;
 br_aes_big_cbcdec_keys c_big;
 br_aes_small_cbcdec_keys c_small;
 br_aes_ct_cbcdec_keys c_ct;
 br_aes_ct64_cbcdec_keys c_ct64;
 br_aes_x86ni_cbcdec_keys c_x86ni;
 br_aes_pwr8_cbcdec_keys c_pwr8;
} br_aes_gen_cbcdec_keys;
typedef union {
 const br_block_ctr_class *vtable;
 br_aes_big_ctr_keys c_big;
 br_aes_small_ctr_keys c_small;
 br_aes_ct_ctr_keys c_ct;
 br_aes_ct64_ctr_keys c_ct64;
 br_aes_x86ni_ctr_keys c_x86ni;
 br_aes_pwr8_ctr_keys c_pwr8;
} br_aes_gen_ctr_keys;
typedef union {
 const br_block_ctrcbc_class *vtable;
 br_aes_big_ctrcbc_keys c_big;
 br_aes_small_ctrcbc_keys c_small;
 br_aes_ct_ctrcbc_keys c_ct;
 br_aes_ct64_ctrcbc_keys c_ct64;
 br_aes_x86ni_ctrcbc_keys c_x86ni;
 br_aes_pwr8_ctrcbc_keys c_pwr8;
} br_aes_gen_ctrcbc_keys;
typedef struct {
 const br_block_cbcenc_class *vtable;
 uint32_t skey[96];
 unsigned num_rounds;
} br_des_tab_cbcenc_keys;
typedef struct {
 const br_block_cbcdec_class *vtable;
 uint32_t skey[96];
 unsigned num_rounds;
} br_des_tab_cbcdec_keys;
extern const br_block_cbcenc_class br_des_tab_cbcenc_vtable;
extern const br_block_cbcdec_class br_des_tab_cbcdec_vtable;
typedef struct {
 const br_block_cbcenc_class *vtable;
 uint32_t skey[96];
 unsigned num_rounds;
} br_des_ct_cbcenc_keys;
typedef struct {
 const br_block_cbcdec_class *vtable;
 uint32_t skey[96];
 unsigned num_rounds;
} br_des_ct_cbcdec_keys;
extern const br_block_cbcenc_class br_des_ct_cbcenc_vtable;
extern const br_block_cbcdec_class br_des_ct_cbcdec_vtable;
typedef union {
 const br_block_cbcenc_class *vtable;
 br_des_tab_cbcenc_keys tab;
 br_des_ct_cbcenc_keys ct;
} br_des_gen_cbcenc_keys;
typedef union {
 const br_block_cbcdec_class *vtable;
 br_des_tab_cbcdec_keys c_tab;
 br_des_ct_cbcdec_keys c_ct;
} br_des_gen_cbcdec_keys;
typedef uint32_t (*br_chacha20_run)(const void *key,
 const void *iv, uint32_t cc, void *data, size_t len);
uint32_t br_chacha20_ct_run(const void *key,
 const void *iv, uint32_t cc, void *data, size_t len);
typedef void (*br_poly1305_run)(const void *key, const void *iv,
 void *data, size_t len, const void *aad, size_t aad_len,
 void *tag, br_chacha20_run ichacha, int encrypt);
void br_poly1305_ctmul_run(const void *key, const void *iv,
 void *data, size_t len, const void *aad, size_t aad_len,
 void *tag, br_chacha20_run ichacha, int encrypt);
typedef struct br_prng_class_ br_prng_class;
struct br_prng_class_ {
 size_t context_size;
 void (*init)(const br_prng_class **ctx, const void *params,
  const void *seed, size_t seed_len);
 void (*generate)(const br_prng_class **ctx, void *out, size_t len);
 void (*update)(const br_prng_class **ctx,
  const void *seed, size_t seed_len);
};
typedef struct {
 const br_prng_class *vtable;
 unsigned char K[64];
 unsigned char V[64];
 const br_hash_class *digest_class;
} br_hmac_drbg_context;
extern const br_prng_class br_hmac_drbg_vtable;
void br_hmac_drbg_init(br_hmac_drbg_context *ctx,
 const br_hash_class *digest_class, const void *seed, size_t seed_len);
void br_hmac_drbg_generate(br_hmac_drbg_context *ctx, void *out, size_t len);
void br_hmac_drbg_update(br_hmac_drbg_context *ctx,
 const void *seed, size_t seed_len);
typedef int (*br_prng_seeder)(const br_prng_class **ctx);
br_prng_seeder br_prng_seeder_system(const char **name);
typedef struct {
 const br_prng_class *vtable;
 br_aes_gen_ctr_keys sk;
 uint32_t cc;
} br_aesctr_drbg_context;
extern const br_prng_class br_aesctr_drbg_vtable;
typedef struct {
 const void *data;
 size_t len;
} br_tls_prf_seed_chunk;
void br_tls10_prf(void *dst, size_t len,
 const void *secret, size_t secret_len, const char *label,
 size_t seed_num, const br_tls_prf_seed_chunk *seed);
void br_tls12_sha256_prf(void *dst, size_t len,
 const void *secret, size_t secret_len, const char *label,
 size_t seed_num, const br_tls_prf_seed_chunk *seed);
void br_tls12_sha384_prf(void *dst, size_t len,
 const void *secret, size_t secret_len, const char *label,
 size_t seed_num, const br_tls_prf_seed_chunk *seed);
typedef void (*br_tls_prf_impl)(void *dst, size_t len,
 const void *secret, size_t secret_len, const char *label,
 size_t seed_num, const br_tls_prf_seed_chunk *seed);

typedef struct br_aead_class_ br_aead_class;
struct br_aead_class_ {
 size_t tag_size;
 void (*reset)(const br_aead_class **cc, const void *iv, size_t len);
 void (*aad_inject)(const br_aead_class **cc,
  const void *data, size_t len);
 void (*flip)(const br_aead_class **cc);
 void (*run)(const br_aead_class **cc, int encrypt,
  void *data, size_t len);
 void (*get_tag)(const br_aead_class **cc, void *tag);
 uint32_t (*check_tag)(const br_aead_class **cc, const void *tag);
 void (*get_tag_trunc)(const br_aead_class **cc, void *tag, size_t len);
 uint32_t (*check_tag_trunc)(const br_aead_class **cc,
  const void *tag, size_t len);
};
typedef struct {
 const br_aead_class *vtable;
 const br_block_ctr_class **bctx;
 br_ghash gh;
 unsigned char h[16];
 unsigned char j0_1[12];
 unsigned char buf[16];
 unsigned char y[16];
 uint32_t j0_2, jc;
 uint64_t count_aad, count_ctr;
} br_gcm_context;
extern const br_aead_class br_gcm_vtable;
typedef struct {
 const br_aead_class *vtable;
 const br_block_ctrcbc_class **bctx;
 unsigned char L2[16];
 unsigned char L4[16];
 unsigned char nonce[16];
 unsigned char head[16];
 unsigned char ctr[16];
 unsigned char cbcmac[16];
 unsigned char buf[16];
 size_t ptr;
} br_eax_context;
typedef struct {
 unsigned char st[3][16];
} br_eax_state;
extern const br_aead_class br_eax_vtable;
typedef struct {
 const br_block_ctrcbc_class **bctx;
 unsigned char ctr[16];
 unsigned char cbcmac[16];
 unsigned char tagmask[16];
 unsigned char buf[16];
 size_t ptr;
 size_t tag_len;
} br_ccm_context;
typedef struct {
 unsigned char *n;
 size_t nlen;
 unsigned char *e;
 size_t elen;
} br_rsa_public_key;
typedef struct {
 uint32_t n_bitlen;
 unsigned char *p;
 size_t plen;
 unsigned char *q;
 size_t qlen;
 unsigned char *dp;
 size_t dplen;
 unsigned char *dq;
 size_t dqlen;
 unsigned char *iq;
 size_t iqlen;
} br_rsa_private_key;
typedef uint32_t (*br_rsa_public)(unsigned char *x, size_t xlen,
 const br_rsa_public_key *pk);
typedef uint32_t (*br_rsa_pkcs1_vrfy)(const unsigned char *x, size_t xlen,
 const unsigned char *hash_oid, size_t hash_len,
 const br_rsa_public_key *pk, unsigned char *hash_out);
typedef uint32_t (*br_rsa_pss_vrfy)(const unsigned char *x, size_t xlen,
 const br_hash_class *hf_data, const br_hash_class *hf_mgf1,
 const void *hash, size_t salt_len, const br_rsa_public_key *pk);
typedef size_t (*br_rsa_oaep_encrypt)(
 const br_prng_class **rnd, const br_hash_class *dig,
 const void *label, size_t label_len,
 const br_rsa_public_key *pk,
 void *dst, size_t dst_max_len,
 const void *src, size_t src_len);
typedef uint32_t (*br_rsa_private)(unsigned char *x,
 const br_rsa_private_key *sk);
typedef uint32_t (*br_rsa_pkcs1_sign)(const unsigned char *hash_oid,
 const unsigned char *hash, size_t hash_len,
 const br_rsa_private_key *sk, unsigned char *x);
typedef uint32_t (*br_rsa_pss_sign)(const br_prng_class **rng,
 const br_hash_class *hf_data, const br_hash_class *hf_mgf1,
 const unsigned char *hash_value, size_t salt_len,
 const br_rsa_private_key *sk, unsigned char *x);
typedef uint32_t (*br_rsa_oaep_decrypt)(
 const br_hash_class *dig, const void *label, size_t label_len,
 const br_rsa_private_key *sk, void *data, size_t *len);
uint32_t br_rsa_i31_public(unsigned char *x, size_t xlen,
 const br_rsa_public_key *pk);
uint32_t br_rsa_i31_pkcs1_vrfy(const unsigned char *x, size_t xlen,
 const unsigned char *hash_oid, size_t hash_len,
 const br_rsa_public_key *pk, unsigned char *hash_out);
br_rsa_public br_rsa_public_get_default(void);
br_rsa_pkcs1_vrfy br_rsa_pkcs1_vrfy_get_default(void);
typedef uint32_t (*br_rsa_keygen)(
 const br_prng_class **rng_ctx,
 br_rsa_private_key *sk, void *kbuf_priv,
 br_rsa_public_key *pk, void *kbuf_pub,
 unsigned size, uint32_t pubexp);
typedef size_t (*br_rsa_compute_modulus)(void *n, const br_rsa_private_key *sk);
typedef uint32_t (*br_rsa_compute_pubexp)(const br_rsa_private_key *sk);
typedef size_t (*br_rsa_compute_privexp)(void *d,
 const br_rsa_private_key *sk, uint32_t pubexp);
typedef struct {
 int curve;
 unsigned char *q;
 size_t qlen;
} br_ec_public_key;
typedef struct {
 int curve;
 unsigned char *x;
 size_t xlen;
} br_ec_private_key;
typedef struct {
 uint32_t supported_curves;
 const unsigned char *(*generator)(int curve, size_t *len);
 const unsigned char *(*order)(int curve, size_t *len);
 size_t (*xoff)(int curve, size_t *len);
 uint32_t (*mul)(unsigned char *G, size_t Glen,
  const unsigned char *x, size_t xlen, int curve);
 size_t (*mulgen)(unsigned char *R,
  const unsigned char *x, size_t xlen, int curve);
 uint32_t (*muladd)(unsigned char *A, const unsigned char *B, size_t len,
  const unsigned char *x, size_t xlen,
  const unsigned char *y, size_t ylen, int curve);
} br_ec_impl;
extern const br_ec_impl br_ec_prime_i31;
extern const br_ec_impl br_ec_prime_i15;
extern const br_ec_impl br_ec_p256_m15;
extern const br_ec_impl br_ec_p256_m31;
extern const br_ec_impl br_ec_p256_m62;
extern const br_ec_impl br_ec_p256_m64;
extern const br_ec_impl br_ec_c25519_i15;
extern const br_ec_impl br_ec_c25519_i31;
extern const br_ec_impl br_ec_c25519_m15;
extern const br_ec_impl br_ec_c25519_m31;
extern const br_ec_impl br_ec_c25519_m62;
extern const br_ec_impl br_ec_c25519_m64;
extern const br_ec_impl br_ec_all_m15;
extern const br_ec_impl br_ec_all_m31;
size_t br_ecdsa_asn1_to_raw(void *sig, size_t sig_len);
typedef size_t (*br_ecdsa_sign)(const br_ec_impl *impl,
 const br_hash_class *hf, const void *hash_value,
 const br_ec_private_key *sk, void *sig);
typedef uint32_t (*br_ecdsa_vrfy)(const br_ec_impl *impl,
 const void *hash, size_t hash_len,
 const br_ec_public_key *pk, const void *sig, size_t sig_len);
uint32_t br_ecdsa_i31_vrfy_asn1(const br_ec_impl *impl,
 const void *hash, size_t hash_len,
 const br_ec_public_key *pk, const void *sig, size_t sig_len);
uint32_t br_ecdsa_i31_vrfy_raw(const br_ec_impl *impl,
 const void *hash, size_t hash_len,
 const br_ec_public_key *pk, const void *sig, size_t sig_len);
typedef struct {
 unsigned char key_type;
 union {
  br_rsa_public_key rsa;
  br_ec_public_key ec;
 } key;
} br_x509_pkey;
typedef struct {
 unsigned char *data;
 size_t len;
} br_x500_name;
typedef struct {
 br_x500_name dn;
 unsigned flags;
 br_x509_pkey pkey;
} br_x509_trust_anchor;
typedef struct br_x509_class_ br_x509_class;
struct br_x509_class_ {
 size_t context_size;
 void (*start_chain)(const br_x509_class **ctx,
  const char *server_name);
 void (*start_cert)(const br_x509_class **ctx, uint32_t length);
 void (*append)(const br_x509_class **ctx,
  const unsigned char *buf, size_t len);
 void (*end_cert)(const br_x509_class **ctx);
 unsigned (*end_chain)(const br_x509_class **ctx);
 const br_x509_pkey *(*get_pkey)(
  const br_x509_class *const *ctx, unsigned *usages);
};
typedef struct {
 const br_x509_class *vtable;
 br_x509_pkey pkey;
 unsigned usages;
} br_x509_knownkey_context;
extern const br_x509_class br_x509_knownkey_vtable;
typedef struct {
 const unsigned char *oid;
 char *buf;
 size_t len;
 int status;
} br_name_element;
typedef int (*br_x509_time_check)(void *tctx,
 uint32_t not_before_days, uint32_t not_before_seconds,
 uint32_t not_after_days, uint32_t not_after_seconds);
typedef struct {
 const br_x509_class *vtable;
 br_x509_pkey pkey;
 struct {
  uint32_t *dp;
  uint32_t *rp;
  const unsigned char *ip;
 } cpu;
 uint32_t dp_stack[31];
 uint32_t rp_stack[31];
 int err;
 const char *server_name;
 unsigned char key_usages;
 uint32_t days, seconds;
 uint32_t cert_length;
 uint32_t num_certs;
 const unsigned char *hbuf;
 size_t hlen;
 unsigned char pad[256];
 unsigned char ee_pkey_data[520];
 unsigned char pkey_data[520];
 unsigned char cert_signer_key_type;
 uint16_t cert_sig_hash_oid;
 unsigned char cert_sig_hash_len;
 unsigned char cert_sig[512];
 uint16_t cert_sig_len;
 int16_t min_rsa_size;
 const br_x509_trust_anchor *trust_anchors;
 size_t trust_anchors_num;
 unsigned char do_mhash;
 br_multihash_context mhash;
 unsigned char tbs_hash[64];
 unsigned char do_dn_hash;
 const br_hash_class *dn_hash_impl;
 br_hash_compat_context dn_hash;
 unsigned char current_dn_hash[64];
 unsigned char next_dn_hash[64];
 unsigned char saved_dn_hash[64];
 br_name_element *name_elts;
 size_t num_name_elts;
 void *itime_ctx;
 br_x509_time_check itime;
 br_rsa_pkcs1_vrfy irsa;
 br_ecdsa_vrfy iecdsa;
 const br_ec_impl *iec;
} br_x509_minimal_context;
extern const br_x509_class br_x509_minimal_vtable;
void br_x509_minimal_init(br_x509_minimal_context *ctx,
 const br_hash_class *dn_hash_impl,
 const br_x509_trust_anchor *trust_anchors, size_t trust_anchors_num);
static inline void
br_x509_minimal_set_hash(br_x509_minimal_context *ctx,
 int id, const br_hash_class *impl)
{
 br_multihash_setimpl(&ctx->mhash, id, impl);
}
static inline void
br_x509_minimal_set_rsa(br_x509_minimal_context *ctx,
 br_rsa_pkcs1_vrfy irsa)
{
 ctx->irsa = irsa;
}
static inline void
br_x509_minimal_set_ecdsa(br_x509_minimal_context *ctx,
 const br_ec_impl *iec, br_ecdsa_vrfy iecdsa)
{
 ctx->iecdsa = iecdsa;
 ctx->iec = iec;
}
typedef struct {
 br_x509_pkey pkey;
 struct {
  uint32_t *dp;
  uint32_t *rp;
  const unsigned char *ip;
 } cpu;
 uint32_t dp_stack[32];
 uint32_t rp_stack[32];
 int err;
 unsigned char pad[256];
 unsigned char decoded;
 uint32_t notbefore_days, notbefore_seconds;
 uint32_t notafter_days, notafter_seconds;
 unsigned char isCA;
 unsigned char copy_dn;
 void *append_dn_ctx;
 void (*append_dn)(void *ctx, const void *buf, size_t len);
 const unsigned char *hbuf;
 size_t hlen;
 unsigned char pkey_data[520];
 unsigned char signer_key_type;
 unsigned char signer_hash_id;
} br_x509_decoder_context;
typedef struct {
 unsigned char *data;
 size_t data_len;
} br_x509_certificate;
typedef struct {
 union {
  br_rsa_private_key rsa;
  br_ec_private_key ec;
 } key;
 struct {
  uint32_t *dp;
  uint32_t *rp;
  const unsigned char *ip;
 } cpu;
 uint32_t dp_stack[32];
 uint32_t rp_stack[32];
 int err;
 const unsigned char *hbuf;
 size_t hlen;
 unsigned char pad[256];
 unsigned char key_type;
 unsigned char key_data[3 * 512];
} br_skey_decoder_context;
typedef struct br_sslrec_in_class_ br_sslrec_in_class;
struct br_sslrec_in_class_ {
 size_t context_size;
 int (*check_length)(const br_sslrec_in_class *const *ctx,
  size_t record_len);
 unsigned char *(*decrypt)(const br_sslrec_in_class **ctx,
  int record_type, unsigned version,
  void *payload, size_t *len);
};
typedef struct br_sslrec_out_class_ br_sslrec_out_class;
struct br_sslrec_out_class_ {
 size_t context_size;
 void (*max_plaintext)(const br_sslrec_out_class *const *ctx,
  size_t *start, size_t *end);
 unsigned char *(*encrypt)(const br_sslrec_out_class **ctx,
  int record_type, unsigned version,
  void *plaintext, size_t *len);
};
typedef struct {
 const br_sslrec_out_class *vtable;
} br_sslrec_out_clear_context;
extern const br_sslrec_out_class br_sslrec_out_clear_vtable;
typedef struct br_sslrec_in_cbc_class_ br_sslrec_in_cbc_class;
struct br_sslrec_in_cbc_class_ {
 br_sslrec_in_class inner;
 void (*init)(const br_sslrec_in_cbc_class **ctx,
  const br_block_cbcdec_class *bc_impl,
  const void *bc_key, size_t bc_key_len,
  const br_hash_class *dig_impl,
  const void *mac_key, size_t mac_key_len, size_t mac_out_len,
  const void *iv);
};
typedef struct br_sslrec_out_cbc_class_ br_sslrec_out_cbc_class;
struct br_sslrec_out_cbc_class_ {
 br_sslrec_out_class inner;
 void (*init)(const br_sslrec_out_cbc_class **ctx,
  const br_block_cbcenc_class *bc_impl,
  const void *bc_key, size_t bc_key_len,
  const br_hash_class *dig_impl,
  const void *mac_key, size_t mac_key_len, size_t mac_out_len,
  const void *iv);
};
typedef struct {
 const br_sslrec_in_cbc_class *vtable;
 uint64_t seq;
 union {
  const br_block_cbcdec_class *vtable;
  br_aes_gen_cbcdec_keys aes;
  br_des_gen_cbcdec_keys des;
 } bc;
 br_hmac_key_context mac;
 size_t mac_len;
 unsigned char iv[16];
 int explicit_IV;
} br_sslrec_in_cbc_context;
extern const br_sslrec_in_cbc_class br_sslrec_in_cbc_vtable;
typedef struct {
 const br_sslrec_out_cbc_class *vtable;
 uint64_t seq;
 union {
  const br_block_cbcenc_class *vtable;
  br_aes_gen_cbcenc_keys aes;
  br_des_gen_cbcenc_keys des;
 } bc;
 br_hmac_key_context mac;
 size_t mac_len;
 unsigned char iv[16];
 int explicit_IV;
} br_sslrec_out_cbc_context;
extern const br_sslrec_out_cbc_class br_sslrec_out_cbc_vtable;
typedef struct br_sslrec_in_gcm_class_ br_sslrec_in_gcm_class;
struct br_sslrec_in_gcm_class_ {
 br_sslrec_in_class inner;
 void (*init)(const br_sslrec_in_gcm_class **ctx,
  const br_block_ctr_class *bc_impl,
  const void *key, size_t key_len,
  br_ghash gh_impl,
  const void *iv);
};
typedef struct br_sslrec_out_gcm_class_ br_sslrec_out_gcm_class;
struct br_sslrec_out_gcm_class_ {
 br_sslrec_out_class inner;
 void (*init)(const br_sslrec_out_gcm_class **ctx,
  const br_block_ctr_class *bc_impl,
  const void *key, size_t key_len,
  br_ghash gh_impl,
  const void *iv);
};
typedef struct {
 union {
  const void *gen;
  const br_sslrec_in_gcm_class *in;
  const br_sslrec_out_gcm_class *out;
 } vtable;
 uint64_t seq;
 union {
  const br_block_ctr_class *vtable;
  br_aes_gen_ctr_keys aes;
 } bc;
 br_ghash gh;
 unsigned char iv[4];
 unsigned char h[16];
} br_sslrec_gcm_context;
extern const br_sslrec_in_gcm_class br_sslrec_in_gcm_vtable;
extern const br_sslrec_out_gcm_class br_sslrec_out_gcm_vtable;
typedef struct br_sslrec_in_chapol_class_ br_sslrec_in_chapol_class;
struct br_sslrec_in_chapol_class_ {
 br_sslrec_in_class inner;
 void (*init)(const br_sslrec_in_chapol_class **ctx,
  br_chacha20_run ichacha,
  br_poly1305_run ipoly,
  const void *key, const void *iv);
};
typedef struct br_sslrec_out_chapol_class_ br_sslrec_out_chapol_class;
struct br_sslrec_out_chapol_class_ {
 br_sslrec_out_class inner;
 void (*init)(const br_sslrec_out_chapol_class **ctx,
  br_chacha20_run ichacha,
  br_poly1305_run ipoly,
  const void *key, const void *iv);
};
typedef struct {
 union {
  const void *gen;
  const br_sslrec_in_chapol_class *in;
  const br_sslrec_out_chapol_class *out;
 } vtable;
 uint64_t seq;
 unsigned char key[32];
 unsigned char iv[12];
 br_chacha20_run ichacha;
 br_poly1305_run ipoly;
} br_sslrec_chapol_context;
extern const br_sslrec_in_chapol_class br_sslrec_in_chapol_vtable;
extern const br_sslrec_out_chapol_class br_sslrec_out_chapol_vtable;
typedef struct br_sslrec_in_ccm_class_ br_sslrec_in_ccm_class;
struct br_sslrec_in_ccm_class_ {
 br_sslrec_in_class inner;
 void (*init)(const br_sslrec_in_ccm_class **ctx,
  const br_block_ctrcbc_class *bc_impl,
  const void *key, size_t key_len,
  const void *iv, size_t tag_len);
};
typedef struct br_sslrec_out_ccm_class_ br_sslrec_out_ccm_class;
struct br_sslrec_out_ccm_class_ {
 br_sslrec_out_class inner;
 void (*init)(const br_sslrec_out_ccm_class **ctx,
  const br_block_ctrcbc_class *bc_impl,
  const void *key, size_t key_len,
  const void *iv, size_t tag_len);
};
typedef struct {
 union {
  const void *gen;
  const br_sslrec_in_ccm_class *in;
  const br_sslrec_out_ccm_class *out;
 } vtable;
 uint64_t seq;
 union {
  const br_block_ctrcbc_class *vtable;
  br_aes_gen_ctrcbc_keys aes;
 } bc;
 unsigned char iv[4];
 size_t tag_len;
} br_sslrec_ccm_context;
extern const br_sslrec_in_ccm_class br_sslrec_in_ccm_vtable;
extern const br_sslrec_out_ccm_class br_sslrec_out_ccm_vtable;
typedef struct {
 unsigned char session_id[32];
 unsigned char session_id_len;
 uint16_t version;
 uint16_t cipher_suite;
 unsigned char master_secret[48];
} br_ssl_session_parameters;
typedef struct {
 int err;
 unsigned char *ibuf, *obuf;
 size_t ibuf_len, obuf_len;
 uint16_t max_frag_len;
 unsigned char log_max_frag_len;
 unsigned char peer_log_max_frag_len;
 size_t ixa, ixb, ixc;
 size_t oxa, oxb, oxc;
 unsigned char iomode;
 unsigned char incrypt;
 unsigned char shutdown_recv;
 unsigned char record_type_in, record_type_out;
 uint16_t version_in;
 uint16_t version_out;
 union {
  const br_sslrec_in_class *vtable;
  br_sslrec_in_cbc_context cbc;
  br_sslrec_gcm_context gcm;
  br_sslrec_chapol_context chapol;
  br_sslrec_ccm_context ccm;
 } in;
 union {
  const br_sslrec_out_class *vtable;
  br_sslrec_out_clear_context clear;
  br_sslrec_out_cbc_context cbc;
  br_sslrec_gcm_context gcm;
  br_sslrec_chapol_context chapol;
  br_sslrec_ccm_context ccm;
 } out;
 unsigned char application_data;
 br_hmac_drbg_context rng;
 int rng_init_done;
 int rng_os_rand_done;
 uint16_t version_min;
 uint16_t version_max;
 uint16_t suites_buf[48];
 unsigned char suites_num;
 char server_name[256];
 unsigned char client_random[32];
 unsigned char server_random[32];
 br_ssl_session_parameters session;
 unsigned char ecdhe_curve;
 unsigned char ecdhe_point[133];
 unsigned char ecdhe_point_len;
 unsigned char reneg;
 unsigned char saved_finished[24];
 uint32_t flags;
 struct {
  uint32_t *dp;
  uint32_t *rp;
  const unsigned char *ip;
 } cpu;
 uint32_t dp_stack[32];
 uint32_t rp_stack[32];
 unsigned char pad[512];
 unsigned char *hbuf_in, *hbuf_out, *saved_hbuf_out;
 size_t hlen_in, hlen_out;
 void (*hsrun)(void *ctx);
 unsigned char action;
 unsigned char alert;
 unsigned char close_received;
 br_multihash_context mhash;
 const br_x509_class **x509ctx;
 const br_x509_certificate *chain;
 size_t chain_len;
 const unsigned char *cert_cur;
 size_t cert_len;
 const char **protocol_names;
 uint16_t protocol_names_num;
 uint16_t selected_protocol;
 br_tls_prf_impl prf10;
 br_tls_prf_impl prf_sha256;
 br_tls_prf_impl prf_sha384;
 const br_block_cbcenc_class *iaes_cbcenc;
 const br_block_cbcdec_class *iaes_cbcdec;
 const br_block_ctr_class *iaes_ctr;
 const br_block_ctrcbc_class *iaes_ctrcbc;
 const br_block_cbcenc_class *ides_cbcenc;
 const br_block_cbcdec_class *ides_cbcdec;
 br_ghash ighash;
 br_chacha20_run ichacha;
 br_poly1305_run ipoly;
 const br_sslrec_in_cbc_class *icbc_in;
 const br_sslrec_out_cbc_class *icbc_out;
 const br_sslrec_in_gcm_class *igcm_in;
 const br_sslrec_out_gcm_class *igcm_out;
 const br_sslrec_in_chapol_class *ichapol_in;
 const br_sslrec_out_chapol_class *ichapol_out;
 const br_sslrec_in_ccm_class *iccm_in;
 const br_sslrec_out_ccm_class *iccm_out;
 const br_ec_impl *iec;
 br_rsa_pkcs1_vrfy irsavrfy;
 br_ecdsa_vrfy iecdsa;
} br_ssl_engine_context;
static inline void
br_ssl_engine_set_versions(br_ssl_engine_context *cc,
 unsigned version_min, unsigned version_max)
{
 cc->version_min = (uint16_t)version_min;
 cc->version_max = (uint16_t)version_max;
}
void br_ssl_engine_set_suites(br_ssl_engine_context *cc,
 const uint16_t *suites, size_t suites_num);
static inline void
br_ssl_engine_set_x509(br_ssl_engine_context *cc, const br_x509_class **x509ctx)
{
 cc->x509ctx = x509ctx;
}
static inline void
br_ssl_engine_set_hash(br_ssl_engine_context *ctx,
 int id, const br_hash_class *impl)
{
 br_multihash_setimpl(&ctx->mhash, id, impl);
}
static inline const br_hash_class *
br_ssl_engine_get_hash(br_ssl_engine_context *ctx, int id)
{
 return br_multihash_getimpl(&ctx->mhash, id);
}
static inline void
br_ssl_engine_set_prf10(br_ssl_engine_context *cc, br_tls_prf_impl impl)
{
 cc->prf10 = impl;
}
static inline void
br_ssl_engine_set_prf_sha256(br_ssl_engine_context *cc, br_tls_prf_impl impl)
{
 cc->prf_sha256 = impl;
}
static inline void
br_ssl_engine_set_prf_sha384(br_ssl_engine_context *cc, br_tls_prf_impl impl)
{
 cc->prf_sha384 = impl;
}
static inline void
br_ssl_engine_set_aes_cbc(br_ssl_engine_context *cc,
 const br_block_cbcenc_class *impl_enc,
 const br_block_cbcdec_class *impl_dec)
{
 cc->iaes_cbcenc = impl_enc;
 cc->iaes_cbcdec = impl_dec;
}
void br_ssl_engine_set_default_aes_cbc(br_ssl_engine_context *cc);
static inline void
br_ssl_engine_set_aes_ctr(br_ssl_engine_context *cc,
 const br_block_ctr_class *impl)
{
 cc->iaes_ctr = impl;
}
void br_ssl_engine_set_default_aes_gcm(br_ssl_engine_context *cc);
static inline void
br_ssl_engine_set_des_cbc(br_ssl_engine_context *cc,
 const br_block_cbcenc_class *impl_enc,
 const br_block_cbcdec_class *impl_dec)
{
 cc->ides_cbcenc = impl_enc;
 cc->ides_cbcdec = impl_dec;
}
void br_ssl_engine_set_default_des_cbc(br_ssl_engine_context *cc);
static inline void
br_ssl_engine_set_ghash(br_ssl_engine_context *cc, br_ghash impl)
{
 cc->ighash = impl;
}
static inline void
br_ssl_engine_set_chacha20(br_ssl_engine_context *cc,
 br_chacha20_run ichacha)
{
 cc->ichacha = ichacha;
}
static inline void
br_ssl_engine_set_poly1305(br_ssl_engine_context *cc,
 br_poly1305_run ipoly)
{
 cc->ipoly = ipoly;
}
void br_ssl_engine_set_default_chapol(br_ssl_engine_context *cc);
static inline void
br_ssl_engine_set_aes_ctrcbc(br_ssl_engine_context *cc,
 const br_block_ctrcbc_class *impl)
{
 cc->iaes_ctrcbc = impl;
}
void br_ssl_engine_set_default_aes_ccm(br_ssl_engine_context *cc);
static inline void
br_ssl_engine_set_cbc(br_ssl_engine_context *cc,
 const br_sslrec_in_cbc_class *impl_in,
 const br_sslrec_out_cbc_class *impl_out)
{
 cc->icbc_in = impl_in;
 cc->icbc_out = impl_out;
}
static inline void
br_ssl_engine_set_gcm(br_ssl_engine_context *cc,
 const br_sslrec_in_gcm_class *impl_in,
 const br_sslrec_out_gcm_class *impl_out)
{
 cc->igcm_in = impl_in;
 cc->igcm_out = impl_out;
}
static inline void
br_ssl_engine_set_ccm(br_ssl_engine_context *cc,
 const br_sslrec_in_ccm_class *impl_in,
 const br_sslrec_out_ccm_class *impl_out)
{
 cc->iccm_in = impl_in;
 cc->iccm_out = impl_out;
}
static inline void
br_ssl_engine_set_chapol(br_ssl_engine_context *cc,
 const br_sslrec_in_chapol_class *impl_in,
 const br_sslrec_out_chapol_class *impl_out)
{
 cc->ichapol_in = impl_in;
 cc->ichapol_out = impl_out;
}
static inline void
br_ssl_engine_set_ec(br_ssl_engine_context *cc, const br_ec_impl *iec)
{
 cc->iec = iec;
}
static inline const br_ec_impl *
br_ssl_engine_get_ec(br_ssl_engine_context *cc)
{
 return cc->iec;
}
static inline void
br_ssl_engine_set_rsavrfy(br_ssl_engine_context *cc, br_rsa_pkcs1_vrfy irsavrfy)
{
 cc->irsavrfy = irsavrfy;
}
void br_ssl_engine_set_default_rsavrfy(br_ssl_engine_context *cc);
static inline br_rsa_pkcs1_vrfy
br_ssl_engine_get_rsavrfy(br_ssl_engine_context *cc)
{
 return cc->irsavrfy;
}
static inline void
br_ssl_engine_set_ecdsa(br_ssl_engine_context *cc, br_ecdsa_vrfy iecdsa)
{
 cc->iecdsa = iecdsa;
}
void br_ssl_engine_set_default_ecdsa(br_ssl_engine_context *cc);
static inline br_ecdsa_vrfy
br_ssl_engine_get_ecdsa(br_ssl_engine_context *cc)
{
 return cc->iecdsa;
}
void br_ssl_engine_set_buffer(br_ssl_engine_context *cc,
 void *iobuf, size_t iobuf_len, int bidi);
void br_ssl_engine_set_buffers_bidi(br_ssl_engine_context *cc,
 void *ibuf, size_t ibuf_len, void *obuf, size_t obuf_len);
unsigned br_ssl_engine_current_state(const br_ssl_engine_context *cc);
static inline int
br_ssl_engine_last_error(const br_ssl_engine_context *cc)
{
 return cc->err;
}
unsigned char *br_ssl_engine_sendapp_buf(
 const br_ssl_engine_context *cc, size_t *len);
void br_ssl_engine_sendapp_ack(br_ssl_engine_context *cc, size_t len);
unsigned char *br_ssl_engine_recvapp_buf(
 const br_ssl_engine_context *cc, size_t *len);
unsigned char *br_ssl_engine_sendrec_buf(
 const br_ssl_engine_context *cc, size_t *len);
void br_ssl_engine_sendrec_ack(br_ssl_engine_context *cc, size_t len);
unsigned char *br_ssl_engine_recvrec_buf(
 const br_ssl_engine_context *cc, size_t *len);
void br_ssl_engine_recvrec_ack(br_ssl_engine_context *cc, size_t len);
void br_ssl_engine_flush(br_ssl_engine_context *cc, int force);
typedef struct br_ssl_client_context_ br_ssl_client_context;
typedef struct {
 int auth_type;
 int hash_id;
 const br_x509_certificate *chain;
 size_t chain_len;
} br_ssl_client_certificate;
typedef struct br_ssl_client_certificate_class_ br_ssl_client_certificate_class;
struct br_ssl_client_certificate_class_ {
 size_t context_size;
 void (*start_name_list)(const br_ssl_client_certificate_class **pctx);
 void (*start_name)(const br_ssl_client_certificate_class **pctx,
  size_t len);
 void (*append_name)(const br_ssl_client_certificate_class **pctx,
  const unsigned char *data, size_t len);
 void (*end_name)(const br_ssl_client_certificate_class **pctx);
 void (*end_name_list)(const br_ssl_client_certificate_class **pctx);
 void (*choose)(const br_ssl_client_certificate_class **pctx,
  const br_ssl_client_context *cc, uint32_t auth_types,
  br_ssl_client_certificate *choices);
 uint32_t (*do_keyx)(const br_ssl_client_certificate_class **pctx,
  unsigned char *data, size_t *len);
 size_t (*do_sign)(const br_ssl_client_certificate_class **pctx,
  int hash_id, size_t hv_len, unsigned char *data, size_t len);
};
typedef struct {
 const br_ssl_client_certificate_class *vtable;
 const br_x509_certificate *chain;
 size_t chain_len;
 const br_rsa_private_key *sk;
 br_rsa_pkcs1_sign irsasign;
} br_ssl_client_certificate_rsa_context;
typedef struct {
 const br_ssl_client_certificate_class *vtable;
 const br_x509_certificate *chain;
 size_t chain_len;
 const br_ec_private_key *sk;
 unsigned allowed_usages;
 unsigned issuer_key_type;
 const br_multihash_context *mhash;
 const br_ec_impl *iec;
 br_ecdsa_sign iecdsa;
} br_ssl_client_certificate_ec_context;
struct br_ssl_client_context_ {
 br_ssl_engine_context eng;
 uint16_t min_clienthello_len;
 uint32_t hashes;
 int server_curve;
 const br_ssl_client_certificate_class **client_auth_vtable;
 unsigned char auth_type;
 unsigned char hash_id;
 union {
  const br_ssl_client_certificate_class *vtable;
  br_ssl_client_certificate_rsa_context single_rsa;
  br_ssl_client_certificate_ec_context single_ec;
 } client_auth;
 br_rsa_public irsapub;
};
void br_ssl_client_init_full(br_ssl_client_context *cc,
 br_x509_minimal_context *xc,
 const br_x509_trust_anchor *trust_anchors, size_t trust_anchors_num);
void br_ssl_client_zero(br_ssl_client_context *cc);
static inline void
br_ssl_client_set_rsapub(br_ssl_client_context *cc, br_rsa_public irsapub)
{
 cc->irsapub = irsapub;
}
void br_ssl_client_set_default_rsapub(br_ssl_client_context *cc);
int br_ssl_client_reset(br_ssl_client_context *cc,
 const char *server_name, int resume_session);
static inline void
br_ssl_client_forget_session(br_ssl_client_context *cc)
{
 cc->eng.session.session_id_len = 0;
}
typedef uint16_t br_suite_translated[2];
typedef struct br_ssl_server_context_ br_ssl_server_context;
typedef struct {
 uint16_t cipher_suite;
 unsigned algo_id;
 const br_x509_certificate *chain;
 size_t chain_len;
} br_ssl_server_choices;
typedef struct br_ssl_server_policy_class_ br_ssl_server_policy_class;
struct br_ssl_server_policy_class_ {
 size_t context_size;
 int (*choose)(const br_ssl_server_policy_class **pctx,
  const br_ssl_server_context *cc,
  br_ssl_server_choices *choices);
 uint32_t (*do_keyx)(const br_ssl_server_policy_class **pctx,
  unsigned char *data, size_t *len);
 size_t (*do_sign)(const br_ssl_server_policy_class **pctx,
  unsigned algo_id,
  unsigned char *data, size_t hv_len, size_t len);
};
typedef struct {
 const br_ssl_server_policy_class *vtable;
 const br_x509_certificate *chain;
 size_t chain_len;
 const br_rsa_private_key *sk;
 unsigned allowed_usages;
 br_rsa_private irsacore;
 br_rsa_pkcs1_sign irsasign;
} br_ssl_server_policy_rsa_context;
typedef struct {
 const br_ssl_server_policy_class *vtable;
 const br_x509_certificate *chain;
 size_t chain_len;
 const br_ec_private_key *sk;
 unsigned allowed_usages;
 unsigned cert_issuer_key_type;
 const br_multihash_context *mhash;
 const br_ec_impl *iec;
 br_ecdsa_sign iecdsa;
} br_ssl_server_policy_ec_context;
typedef struct br_ssl_session_cache_class_ br_ssl_session_cache_class;
struct br_ssl_session_cache_class_ {
 size_t context_size;
 void (*save)(const br_ssl_session_cache_class **ctx,
  br_ssl_server_context *server_ctx,
  const br_ssl_session_parameters *params);
 int (*load)(const br_ssl_session_cache_class **ctx,
  br_ssl_server_context *server_ctx,
  br_ssl_session_parameters *params);
};
typedef struct {
 const br_ssl_session_cache_class *vtable;
 unsigned char *store;
 size_t store_len, store_ptr;
 unsigned char index_key[32];
 const br_hash_class *hash;
 int init_done;
 uint32_t head, tail, root;
} br_ssl_session_cache_lru;
struct br_ssl_server_context_ {
 br_ssl_engine_context eng;
 uint16_t client_max_version;
 const br_ssl_session_cache_class **cache_vtable;
 br_suite_translated client_suites[48];
 unsigned char client_suites_num;
 uint32_t hashes;
 uint32_t curves;
 const br_ssl_server_policy_class **policy_vtable;
 uint16_t sign_hash_id;
 union {
  const br_ssl_server_policy_class *vtable;
  br_ssl_server_policy_rsa_context single_rsa;
  br_ssl_server_policy_ec_context single_ec;
 } chain_handler;
 unsigned char ecdhe_key[70];
 size_t ecdhe_key_len;
 const br_x500_name *ta_names;
 const br_x509_trust_anchor *tas;
 size_t num_tas;
 size_t cur_dn_index;
 const unsigned char *cur_dn;
 size_t cur_dn_len;
 unsigned char hash_CV[64];
 size_t hash_CV_len;
 int hash_CV_id;
};
typedef struct {
 br_ssl_engine_context *engine;
 int (*low_read)(void *read_context,
  unsigned char *data, size_t len);
 void *read_context;
 int (*low_write)(void *write_context,
  const unsigned char *data, size_t len);
 void *write_context;
} br_sslio_context;
void br_sslio_init(br_sslio_context *ctx,
 br_ssl_engine_context *engine,
 int (*low_read)(void *read_context,
  unsigned char *data, size_t len),
 void *read_context,
 int (*low_write)(void *write_context,
  const unsigned char *data, size_t len),
 void *write_context);
int br_sslio_write(br_sslio_context *cc, const void *src, size_t len);
int br_sslio_write_all(br_sslio_context *cc, const void *src, size_t len);

typedef struct {
 struct {
  uint32_t *dp;
  uint32_t *rp;
  const unsigned char *ip;
 } cpu;
 uint32_t dp_stack[32];
 uint32_t rp_stack[32];
 int err;
 const unsigned char *hbuf;
 size_t hlen;
 void (*dest)(void *dest_ctx, const void *src, size_t len);
 void *dest_ctx;
 unsigned char event;
 char name[128];
 unsigned char buf[255];
 size_t ptr;
} br_pem_decoder_context;
typedef struct {
 const char *name;
 long value;
} br_config_option;

// typedef float _Float32;
// typedef double _Float64;
// typedef double _Float32x;
// typedef long double _Float64x;
typedef struct
  {
    int quot;
    int rem;
  } div_t;
typedef struct
  {
    long int quot;
    long int rem;
  } ldiv_t;
__extension__ typedef struct
  {
    long long int quot;
    long long int rem;
  } lldiv_t;
__extension__
__extension__
__extension__
__extension__
typedef __u_char u_char;
typedef __u_short u_short;
typedef __u_int u_int;
typedef __u_long u_long;
typedef __quad_t quad_t;
typedef __u_quad_t u_quad_t;
typedef __fsid_t fsid_t;
typedef __loff_t loff_t;
typedef __ino_t ino_t;
typedef __dev_t dev_t;
typedef __gid_t gid_t;
typedef __mode_t mode_t;
typedef __nlink_t nlink_t;
typedef __uid_t uid_t;
typedef __off_t off_t;
typedef __pid_t pid_t;
typedef __id_t id_t;
typedef __ssize_t ssize_t;
typedef __daddr_t daddr_t;
typedef __caddr_t caddr_t;
typedef __key_t key_t;
typedef __clock_t clock_t;

typedef __clockid_t clockid_t;
typedef __time_t time_t;
typedef __timer_t timer_t;
typedef unsigned long int ulong;
typedef unsigned short int ushort;
typedef unsigned int uint;
typedef __uint8_t u_int8_t;
typedef __uint16_t u_int16_t;
typedef __uint32_t u_int32_t;
typedef __uint64_t u_int64_t;
typedef int register_t __attribute__ ((__mode__ (__word__)));
typedef struct
{
  unsigned long int __val[(1024 / (8 * sizeof (unsigned long int)))];
} __sigset_t;
typedef __sigset_t sigset_t;
struct timeval
{
  __time_t tv_sec;
  __suseconds_t tv_usec;
};

struct timespec
{
  __time_t tv_sec;
  __syscall_slong_t tv_nsec;
};
typedef __suseconds_t suseconds_t;
typedef long int __fd_mask;
typedef struct
  {
    __fd_mask __fds_bits[1024 / (8 * (int) sizeof (__fd_mask))];
  } fd_set;
typedef __fd_mask fd_mask;
typedef __blksize_t blksize_t;
typedef __blkcnt_t blkcnt_t;
typedef __fsblkcnt_t fsblkcnt_t;
typedef __fsfilcnt_t fsfilcnt_t;

typedef union
{
  __extension__ unsigned long long int __value64;
  struct
  {
    unsigned int __low;
    unsigned int __high;
  } __value32;
} __atomic_wide_counter;
typedef struct __pthread_internal_list
{
  struct __pthread_internal_list *__prev;
  struct __pthread_internal_list *__next;
} __pthread_list_t;
typedef struct __pthread_internal_slist
{
  struct __pthread_internal_slist *__next;
} __pthread_slist_t;
struct __pthread_mutex_s
{
  int __lock;
  unsigned int __count;
  int __owner;
  unsigned int __nusers;
  int __kind;
  short __spins;
  short __elision;
  __pthread_list_t __list;
};
struct __pthread_rwlock_arch_t
{
  unsigned int __readers;
  unsigned int __writers;
  unsigned int __wrphase_futex;
  unsigned int __writers_futex;
  unsigned int __pad3;
  unsigned int __pad4;
  int __cur_writer;
  int __shared;
  signed char __rwelision;
  unsigned char __pad1[7];
  unsigned long int __pad2;
  unsigned int __flags;
};
struct __pthread_cond_s
{
  __atomic_wide_counter __wseq;
  __atomic_wide_counter __g1_start;
  unsigned int __g_refs[2] ;
  unsigned int __g_size[2];
  unsigned int __g1_orig_size;
  unsigned int __wrefs;
  unsigned int __g_signals[2];
};
typedef unsigned int __tss_t;
typedef unsigned long int __thrd_t;
typedef struct
{
  int __data ;
} __once_flag;
typedef unsigned long int pthread_t;
typedef union
{
  char __size[4];
  int __align;
} pthread_mutexattr_t;
typedef union
{
  char __size[4];
  int __align;
} pthread_condattr_t;
typedef unsigned int pthread_key_t;
typedef int pthread_once_t;
union pthread_attr_t
{
  char __size[56];
  long int __align;
};
typedef union pthread_attr_t pthread_attr_t;
typedef union
{
  struct __pthread_mutex_s __data;
  char __size[40];
  long int __align;
} pthread_mutex_t;
typedef union
{
  struct __pthread_cond_s __data;
  char __size[48];
  __extension__ long long int __align;
} pthread_cond_t;
typedef union
{
  struct __pthread_rwlock_arch_t __data;
  char __size[56];
  long int __align;
} pthread_rwlock_t;
typedef union
{
  char __size[8];
  long int __align;
} pthread_rwlockattr_t;
typedef volatile int pthread_spinlock_t;
typedef union
{
  char __size[32];
  long int __align;
} pthread_barrier_t;
typedef union
{
  char __size[4];
  int __align;
} pthread_barrierattr_t;
struct random_data
  {
    int32_t *fptr;
    int32_t *rptr;
    int32_t *state;
    int rand_type;
    int rand_deg;
    int rand_sep;
    int32_t *end_ptr;
  };
struct drand48_data
  {
    unsigned short int __x[3];
    unsigned short int __old_x[3];
    unsigned short int __c;
    unsigned short int __init;
    __extension__ unsigned long long int __a;
  };
typedef int (*__compar_fn_t) (const void *, const void *);
typedef __builtin_va_list va_list;
typedef __builtin_va_list __gnuc_va_list;
typedef struct
{
  int __count;
  union
  {
    unsigned int __wch;
    char __wchb[4];
  } __value;
} __mbstate_t;
typedef struct _G_fpos_t
{
  __off_t __pos;
  __mbstate_t __state;
} __fpos_t;
typedef struct _G_fpos64_t
{
  __off64_t __pos;
  __mbstate_t __state;
} __fpos64_t;
struct _IO_FILE;
typedef struct _IO_FILE __FILE;
struct _IO_FILE;
typedef struct _IO_FILE FILE;
struct _IO_FILE;
struct _IO_marker;
struct _IO_codecvt;
struct _IO_wide_data;
typedef void _IO_lock_t;
struct _IO_FILE
{
  int _flags;
  char *_IO_read_ptr;
  char *_IO_read_end;
  char *_IO_read_base;
  char *_IO_write_base;
  char *_IO_write_ptr;
  char *_IO_write_end;
  char *_IO_buf_base;
  char *_IO_buf_end;
  char *_IO_save_base;
  char *_IO_backup_base;
  char *_IO_save_end;
  struct _IO_marker *_markers;
  struct _IO_FILE *_chain;
  int _fileno;
  int _flags2;
  __off_t _old_offset;
  unsigned short _cur_column;
  signed char _vtable_offset;
  char _shortbuf[1];
  _IO_lock_t *_lock;
  __off64_t _offset;
  struct _IO_codecvt *_codecvt;
  struct _IO_wide_data *_wide_data;
  struct _IO_FILE *_freeres_list;
  void *_freeres_buf;
  size_t __pad5;
  int _mode;
  char _unused2[15 * sizeof (int) - 4 * sizeof (void *) - sizeof (size_t)];
};
typedef __ssize_t cookie_read_function_t (void *__cookie, char *__buf,
                                          size_t __nbytes);
typedef __ssize_t cookie_write_function_t (void *__cookie, const char *__buf,
                                           size_t __nbytes);
typedef int cookie_seek_function_t (void *__cookie, __off64_t *__pos, int __w);
typedef int cookie_close_function_t (void *__cookie);
typedef struct _IO_cookie_io_functions_t
{
  cookie_read_function_t *read;
  cookie_write_function_t *write;
  cookie_seek_function_t *seek;
  cookie_close_function_t *close;
} cookie_io_functions_t;
typedef __gnuc_va_list va_list;
typedef __fpos_t fpos_t;
extern FILE *stdin;
extern FILE *stdout;
extern FILE *stderr;
extern int printf (const char *__restrict __format, ...);
// void __SMACK_code(const char *fmt, ...);
// typedef struct smack_value {
//   void *dummy;
// } * smack_value_t;
// smack_value_t __SMACK_value();
// smack_value_t __SMACK_values(void *ary, unsigned count);
// void __VERIFIER_assume(int);
// void public_in(smack_value_t);
// void declassified_out(smack_value_t);
void generic_max_plaintext(void *fn_ptr,
        const br_sslrec_out_class * const *ctx,
        size_t *start, size_t *end);
void generic_enc_init(void *fn_ptr,
        const br_block_cbcenc_class **ctx,
        const void *key, size_t key_len);
unsigned char *generic_encrypt(void *fn_ptr,
        const br_sslrec_out_class **ctx,
        int record_type, unsigned version,
        void *plaintext, size_t *len);
unsigned char *generic_decrypt(void *fn_ptr,
        const br_sslrec_in_class **ctx,
        int record_type, unsigned version,
        void *ciphertext, size_t *len);
int generic_check_length(void *fn_pointer, const br_sslrec_in_class **ctx, size_t len);
void generic_ipoly(void *fn_ptr,
        const void *key, const void *iv,
        void *data, size_t len,
        const void *aad, size_t aad_len,
        void *tag, br_chacha20_run ichacha,
        int encrypt);
uint32_t generic_chacha(void *fn_ptr,
        const void *key, const void *iv, uint32_t cc,
        void *data, size_t len);
void g_start_chain(void *fn_pointer, const br_x509_class **ctx,
  const char *server_name);
void g_start_cert(void *fn_pointer, const br_x509_class **ctx,
  uint32_t cert_type);
void g_append(void *fn_pointer, const br_x509_class **ctx,
  const void *data, size_t len);
void g_end_cert(void *fn_pointer, const br_x509_class **ctx);
unsigned g_end_chain(void *fn_pointer, const br_x509_class **ctx);
void g_prng_update(void *fn_pointer, const br_prng_class **ctx,
  const void *seed, size_t seed_len);
void br_hash_dn_init(void *fn_pointer, const br_hash_class *const *ctx);
void br_hash_dn_update(void *fn_pointer, const br_hash_class *const *ctx,
        const void *data, size_t len);
void br_hash_dn_out(void *fn_pointer, const br_hash_class *const *ctx,
        void *dst);
uint32_t g_iecdsa(void *fn_pointer, const br_ec_impl *impl,
 const void *hash, size_t hash_len,
 const br_ec_public_key *pk, const void *sig, size_t sig_len);
uint32_t g_irsa(void *fn_pointer,
  const void *x, size_t xlen,
  const unsigned char *hash_oid, size_t hash_len,
  const br_rsa_public_key *pk, unsigned char *hash_out);
void g_br_block_init(void *fn_ptr,
        const br_block_cbcenc_class * const *ctx,
        const void *key, size_t key_len);
uint32_t g_br_block_ctr_run(void *fn_pointer,
        const br_block_ctr_class *const *ctx,
        const void *iv, uint32_t cc,
        void *data, size_t len);
void generic_hash_init(void *fn_ptr,
        const br_hash_class **ctx);
void generic_hash_update(void *fn_ptr,
        const br_hash_class * const *ctx,
        const void *data, size_t len);
void generic_hash_out(void *fn_ptr,
        const br_hash_class * const *ctx,
        void *dst);
uint64_t generic_hash_state(void *fn_ptr,
        const br_hash_class * const *ctx,
        void *out);
void generic_hash_set_state(void *fn_ptr,
        const br_hash_class * const *ctx,
        void *stb, uint64_t count);
uint32_t generic_muladd(void *fn_ptr,
        unsigned char *A, const unsigned char *B, size_t len,
        const unsigned char *x, size_t xlen,
        const unsigned char *y, size_t ylen,
        int curve);
void generic_hs_run(void *fn_pointer, void *cc);
void g_prf(void *fn_pointer, void *dst, size_t len,
 const void *secret, size_t secret_len, const char *label,
 size_t seed_num, const br_tls_prf_seed_chunk *seed);
int g_read(void* fn_pointer, void *read_context,
  unsigned char *data, size_t len);
int g_write(void* fn_pointer, void *write_context,
  unsigned char *data, size_t len);
void g_choose(void *fn_pointer, const br_ssl_client_certificate_class **pctx,
  const br_ssl_client_context *cc, uint32_t auth_types,
  br_ssl_client_certificate *choices);
uint32_t g_do_keyx(void *fn_pointer, const br_ssl_client_certificate_class **pctx,
  unsigned char *data, size_t *len);
const unsigned char *g_order(void *fn_pointer, int curve, size_t *len);
size_t g_do_sign(void *fn_pointer, const br_ssl_client_certificate_class **pctx,
  int hash_id, size_t hv_len, unsigned char *data, size_t len);
void g_append_name(void *fn_pointer, const br_ssl_client_certificate_class **pctx,
  const unsigned char *data, size_t len);
void g_start_name_list(void *fn_pointer, const br_ssl_client_certificate_class **pctx);
void g_end_name_list(void *fn_pointer, const br_ssl_client_certificate_class **pctx);
void g_start_name(void *fn_pointer, const br_ssl_client_certificate_class **pctx, size_t len);
void g_end_name(void *fn_pointer, const br_ssl_client_certificate_class **pctx);
void g_generator(void *fn_pointer, int curve, size_t *len);
uint32_t g_mul(void *fn_pointer, unsigned char *G, size_t Glen,
  const unsigned char *x, size_t xlen, int curve);
size_t g_mulgen(void *fn_pointer, unsigned char *R,
  const unsigned char *x, size_t xlen, int curve);
size_t g_xoff(void *fn_pointer, int curve, size_t *len);
uint32_t g_irsavrfy(void *fn_pointer, const unsigned char *x, size_t xlen,
 const unsigned char *hash_oid, size_t hash_len,
 const br_rsa_public_key *pk, unsigned char *hash_out);
const br_x509_pkey *g_get_pkey(void *fn_pointer,
  const br_x509_class *const *ctx, unsigned *usages);
int g_time(void *fn_pointer, void *tctx,
 uint32_t not_before_days, uint32_t not_before_seconds,
 uint32_t not_after_days, uint32_t not_after_seconds);
extern void in_ccm_init(br_sslrec_ccm_context *cc,
 const br_block_ctrcbc_class *bc_impl,
 const void *key, size_t key_len,
 const void *iv, size_t tag_len);
extern void out_ccm_init(br_sslrec_ccm_context *cc,
 const br_block_ctrcbc_class *bc_impl,
 const void *key, size_t key_len,
 const void *iv, size_t tag_len);
extern void
in_gcm_init(br_sslrec_gcm_context *cc,
 const br_block_ctr_class *bc_impl,
 const void *key, size_t key_len,
 br_ghash gh_impl,
 const void *iv);
extern void
out_gcm_init(br_sslrec_gcm_context *cc,
 const br_block_ctr_class *bc_impl,
 const void *key, size_t key_len,
 br_ghash gh_impl,
 const void *iv);
extern void in_cbc_init(br_sslrec_in_cbc_context *cc,
 const br_block_cbcdec_class *bc_impl,
 const void *bc_key, size_t bc_key_len,
 const br_hash_class *dig_impl,
 const void *mac_key, size_t mac_key_len, size_t mac_out_len,
 const void *iv);
extern void out_cbc_init(br_sslrec_out_cbc_context *cc,
 const br_block_cbcenc_class *bc_impl,
 const void *bc_key, size_t bc_key_len,
 const br_hash_class *dig_impl,
 const void *mac_key, size_t mac_key_len, size_t mac_out_len,
 const void *iv);
extern void
in_chapol_init(br_sslrec_chapol_context *cc,
 br_chacha20_run ichacha, br_poly1305_run ipoly,
 const void *key, const void *iv);
extern void
out_chapol_init(br_sslrec_chapol_context *cc,
 br_chacha20_run ichacha, br_poly1305_run ipoly,
 const void *key, const void *iv);
extern const unsigned char *
ec_c_25519_m31_api_generator(int curve, size_t *len);
extern const unsigned char *
ec_c_25519_m31_api_order(int curve, size_t *len);
extern size_t
ec_c_25519_m31_api_xoff(int curve, size_t *len);
extern uint32_t
ec_c_25519_m31_api_mul(unsigned char *G, size_t Glen,
 const unsigned char *kb, size_t kblen, int curve);
extern size_t
ec_c_25519_m31_api_mulgen(unsigned char *R,
 const unsigned char *x, size_t xlen, int curve);
extern size_t
ec_p_256_m31_api_mulgen(unsigned char *R,
 const unsigned char *x, size_t xlen, int curve);
extern const unsigned char *
ec_p_256_m31_api_generator(int curve, size_t *len);
extern uint32_t
ec_p_256_m31_api_mul(unsigned char *G, size_t Glen,
 const unsigned char *x, size_t xlen, int curve);
extern const unsigned char *
ec_p_256_m31_api_order(int curve, size_t *len);
extern size_t
ec_p_256_m31_api_xoff(int curve, size_t *len);
extern const unsigned char *
ec_prime_i31_api_generator(int curve, size_t *len);
extern uint32_t
ec_prime_i31_api_mul(unsigned char *G, size_t Glen,
 const unsigned char *x, size_t xlen, int curve);
extern size_t
ec_prime_i31_api_mulgen(unsigned char *R,
 const unsigned char *x, size_t xlen, int curve);
extern const unsigned char *
ec_prime_i31_api_generator(int curve, size_t *len);
extern const unsigned char *
ec_prime_i31_api_order(int curve, size_t *len);
extern size_t
ec_prime_i31_api_xoff(int curve, size_t *len);
extern const unsigned char *
ec_p_256_m31_api_generator(int curve, size_t *len);
extern const unsigned char *
ec_all_m31_api_order(int curve, size_t *len);
extern const unsigned char *
ec_all_m31_api_generator(int curve, size_t *len);
extern uint32_t
ec_all_m31_api_mul(unsigned char *G, size_t Glen,
 const unsigned char *kb, size_t kblen, int curve);
extern size_t
ec_all_m31_api_mulgen(unsigned char *R,
 const unsigned char *x, size_t xlen, int curve);
extern size_t
ec_all_m31_api_xoff(int curve, size_t *len);
extern int
sock_read(void *ctx, unsigned char *buf, size_t len);
extern int
sock_write(void *ctx, const unsigned char *buf, size_t len);
extern void xm_start_chain(const br_x509_class **ctx, const char *server_name);
extern void xm_start_cert(const br_x509_class **ctx, uint32_t length);
extern void xm_append(const br_x509_class **ctx, const unsigned char *buf, size_t len);
extern const br_x509_pkey *
xm_get_pkey(const br_x509_class *const *ctx, unsigned *usages);
extern void xm_end_cert(const br_x509_class **ctx);
extern unsigned xm_end_chain(const br_x509_class **ctx);
extern uint32_t
br_rsa_i31_public(unsigned char *x, size_t xlen,
 const br_rsa_public_key *pk);
extern void
clear_max_plaintext(const br_sslrec_out_clear_context *cc,
 size_t *start, size_t *end);
extern void
chapol_max_plaintext(const br_sslrec_chapol_context *cc,
 size_t *start, size_t *end);
extern unsigned char *
clear_encrypt(br_sslrec_out_clear_context *cc,
 int record_type, unsigned version, void *data, size_t *data_len);
extern unsigned char *
chapol_encrypt(br_sslrec_chapol_context *cc,
 int record_type, unsigned version, void *data, size_t *data_len);
extern unsigned char *
chapol_decrypt(br_sslrec_chapol_context *cc,
 int record_type, unsigned version, void *data, size_t *data_len);
extern int chapol_check_length(const br_sslrec_chapol_context *cc, size_t rlen);
extern void br_poly1305_ctmul_run(const void *key, const void *iv,
 void *data, size_t len, const void *aad, size_t aad_len,
 void *tag, br_chacha20_run ichacha, int encrypt);
extern uint32_t
br_ecdsa_i31_vrfy_asn1(const br_ec_impl *impl,
 const void *hash, size_t hash_len,
 const br_ec_public_key *pk, const void *sig, size_t sig_len);
extern int
sock_read(void *ctx, unsigned char *buf, size_t len);
extern int
sock_write(void *ctx, const unsigned char *buf, size_t len);
inline __attribute__((always_inline))
size_t g_strlen(const char *str) {
  return strlen(str);
}
inline __attribute__((always_inline))
int g_memcmp(const void *str1, const void *str2, size_t n) {
  return memcmp(str1, str2, n);
}
inline __attribute__((always_inline))
void *g_memmove(void *dest, const void *src, size_t n)
{
    return memmove(dest, src, n);
}
static uint32_t
t0_parse7E_unsigned(const unsigned char **p)
{
 uint32_t x;
 x = 0;
 for (;;) {
  unsigned y;
  y = *(*p) ++;
  x = (x << 7) | (uint32_t)(y & 0x7F);
  if (y < 0x80) {
   return x;
  }
 }
}
static int32_t
t0_parse7E_signed(const unsigned char **p)
{
 int neg;
 uint32_t x;
 neg = ((**p) >> 6) & 1;
 x = (uint32_t)-neg;
 for (;;) {
  unsigned y;
  y = *(*p) ++;
  x = (x << 7) | (uint32_t)(y & 0x7F);
  if (y < 0x80) {
   if (neg) {
    return -(int32_t)~x - 1;
   } else {
    return (int32_t)x;
   }
  }
 }
}
typedef struct {
 uint32_t *dp;
 uint32_t *rp;
 const unsigned char *ip;
} t0_context;
static const unsigned char HASH_OID_SHA1[] = {
 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A
};
static const unsigned char HASH_OID_SHA224[] = {
 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04
};
static const unsigned char HASH_OID_SHA256[] = {
 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
};
static const unsigned char HASH_OID_SHA384[] = {
 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02
};
static const unsigned char HASH_OID_SHA512[] = {
 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03
};
static const unsigned char *HASH_OID[] = {
 HASH_OID_SHA1,
 HASH_OID_SHA224,
 HASH_OID_SHA256,
 HASH_OID_SHA384,
 HASH_OID_SHA512
};
static void
xorbuf(void *dst, const void *src, size_t len)
{
 unsigned char *d;
 const unsigned char *s;
 d = dst;
 s = src;
 while (len -- > 0) {
  *d ++ ^= *s ++;
 }
}
typedef union {
 uint16_t u;
 unsigned char b[sizeof(uint16_t)];
} br_union_u16;
typedef union {
 uint32_t u;
 unsigned char b[sizeof(uint32_t)];
} br_union_u32;
typedef union {
 uint64_t u;
 unsigned char b[sizeof(uint64_t)];
} br_union_u64;
static inline void
br_enc16be(void *dst, unsigned x)
{
 unsigned char *buf;
 buf = dst;
 buf[0] = (unsigned char)(x >> 8);
 buf[1] = (unsigned char)x;
}
static inline unsigned
br_dec16be(const void *src)
{
 const unsigned char *buf;
 buf = src;
 return ((unsigned)buf[0] << 8) | (unsigned)buf[1];
}
static inline void
br_enc32le(void *dst, uint32_t x)
{
 unsigned char *buf;
 buf = dst;
 buf[0] = (unsigned char)x;
 buf[1] = (unsigned char)(x >> 8);
 buf[2] = (unsigned char)(x >> 16);
 buf[3] = (unsigned char)(x >> 24);
}
static inline void
br_enc32be(void *dst, uint32_t x)
{
 unsigned char *buf;
 buf = dst;
 buf[0] = (unsigned char)(x >> 24);
 buf[1] = (unsigned char)(x >> 16);
 buf[2] = (unsigned char)(x >> 8);
 buf[3] = (unsigned char)x;
}
static inline uint32_t
br_dec32le(const void *src)
{
 const unsigned char *buf;
 buf = src;
 return (uint32_t)buf[0]
  | ((uint32_t)buf[1] << 8)
  | ((uint32_t)buf[2] << 16)
  | ((uint32_t)buf[3] << 24);
}
static inline uint32_t
br_dec32be(const void *src)
{
 const unsigned char *buf;
 buf = src;
 return ((uint32_t)buf[0] << 24)
  | ((uint32_t)buf[1] << 16)
  | ((uint32_t)buf[2] << 8)
  | (uint32_t)buf[3];
}
static inline void
br_enc64le(void *dst, uint64_t x)
{
 unsigned char *buf;
 buf = dst;
 br_enc32le(buf, (uint32_t)x);
 br_enc32le(buf + 4, (uint32_t)(x >> 32));
}
static inline void
br_enc64be(void *dst, uint64_t x)
{
 unsigned char *buf;
 buf = dst;
 br_enc32be(buf, (uint32_t)(x >> 32));
 br_enc32be(buf + 4, (uint32_t)x);
}
static inline uint64_t
br_dec64be(const void *src)
{
 const unsigned char *buf;
 buf = src;
 return ((uint64_t)br_dec32be(buf) << 32)
  | (uint64_t)br_dec32be(buf + 4);
}
void br_range_dec32le(uint32_t *v, size_t num, const void *src);
void br_range_dec32be(uint32_t *v, size_t num, const void *src);
void br_range_enc32le(void *dst, const uint32_t *v, size_t num);
void br_range_enc32be(void *dst, const uint32_t *v, size_t num);
void br_range_dec64be(uint64_t *v, size_t num, const void *src);
void br_range_enc64be(void *dst, const uint64_t *v, size_t num);
static inline uint32_t
br_swap32(uint32_t x)
{
 x = ((x & (uint32_t)0x00FF00FF) << 8)
  | ((x >> 8) & (uint32_t)0x00FF00FF);
 return (x << 16) | (x >> 16);
}
extern const uint32_t br_md5_IV[];
extern const uint32_t br_sha1_IV[];
extern const uint32_t br_sha224_IV[];
extern const uint32_t br_sha256_IV[];
void br_md5_round(const unsigned char *buf, uint32_t *val);
void br_sha1_round(const unsigned char *buf, uint32_t *val);
void br_sha2small_round(const unsigned char *buf, uint32_t *val);
void br_tls_phash(void *dst, size_t len,
 const br_hash_class *dig,
 const void *secret, size_t secret_len, const char *label,
 size_t seed_num, const br_tls_prf_seed_chunk *seed);
static inline void
br_multihash_copyimpl(br_multihash_context *dst,
 const br_multihash_context *src)
{
 memcpy((void *)dst->impl, src->impl, sizeof src->impl);
}
static inline uint32_t
NOT(uint32_t ctl)
{
 return ctl ^ 1;
}
static inline uint32_t
MUX(uint32_t ctl, uint32_t x, uint32_t y)
{
 return y ^ (-ctl & (x ^ y));
}
static inline uint32_t
EQ(uint32_t x, uint32_t y)
{
 uint32_t q;
 q = x ^ y;
 return NOT((q | -q) >> 31);
}
static inline uint32_t
NEQ(uint32_t x, uint32_t y)
{
 uint32_t q;
 q = x ^ y;
 return (q | -q) >> 31;
}
static inline uint32_t
GT(uint32_t x, uint32_t y)
{
 uint32_t z;
 z = y - x;
 return (z ^ ((x ^ y) & (x ^ z))) >> 31;
}
static inline int32_t
CMP(uint32_t x, uint32_t y)
{
 return (int32_t)GT(x, y) | -(int32_t)GT(y, x);
}
void br_ccopy(uint32_t ctl, void *dst, const void *src, size_t len);
static inline uint32_t
BIT_LENGTH(uint32_t x)
{
 uint32_t k, c;
 k = NEQ(x, 0);
 c = GT(x, 0xFFFF); x = MUX(c, x >> 16, x); k += c << 4;
 c = GT(x, 0x00FF); x = MUX(c, x >> 8, x); k += c << 3;
 c = GT(x, 0x000F); x = MUX(c, x >> 4, x); k += c << 2;
 c = GT(x, 0x0003); x = MUX(c, x >> 2, x); k += c << 1;
 k += GT(x, 0x0001);
 declassified_out(__SMACK_value(k));
 return k;
}
uint32_t br_divrem(uint32_t hi, uint32_t lo, uint32_t d, uint32_t *r);
static inline uint32_t
br_rem(uint32_t hi, uint32_t lo, uint32_t d)
{
 uint32_t r;
 br_divrem(hi, lo, d, &r);
 return r;
}
static inline uint32_t
br_div(uint32_t hi, uint32_t lo, uint32_t d)
{
 uint32_t r;
 return br_divrem(hi, lo, d, &r);
}
uint32_t br_i31_iszero(const uint32_t *x);
uint32_t br_i31_add(uint32_t *a, const uint32_t *b, uint32_t ctl);
uint32_t br_i31_sub(uint32_t *a, const uint32_t *b, uint32_t ctl);
uint32_t br_i31_bit_length(uint32_t *x, size_t xlen);
void br_i31_decode(uint32_t *x, const void *src, size_t len);
uint32_t br_i31_decode_mod(uint32_t *x,
 const void *src, size_t len, const uint32_t *m);
static inline void
br_i31_zero(uint32_t *x, uint32_t bit_len)
{
 *x ++ = bit_len;
 memset(x, 0, ((bit_len + 31) >> 5) * sizeof *x);
}
void br_i31_rshift(uint32_t *x, int count);
void br_i31_muladd_small(uint32_t *x, uint32_t z, const uint32_t *m);
void br_i31_encode(void *dst, size_t len, const uint32_t *x);
uint32_t br_i31_ninv31(uint32_t x);
void br_i31_montymul(uint32_t *d, const uint32_t *x, const uint32_t *y,
 const uint32_t *m, uint32_t m0i);
void br_i31_to_monty(uint32_t *x, const uint32_t *m);
void br_i31_from_monty(uint32_t *x, const uint32_t *m, uint32_t m0i);
void br_i31_modpow(uint32_t *x, const unsigned char *e, size_t elen,
 const uint32_t *m, uint32_t m0i, uint32_t *t1, uint32_t *t2);
uint32_t br_i31_modpow_opt(uint32_t *x, const unsigned char *e, size_t elen,
 const uint32_t *m, uint32_t m0i, uint32_t *tmp, size_t twlen);
typedef uint32_t (*br_i31_modpow_opt_type)(uint32_t *x,
 const unsigned char *e, size_t elen,
 const uint32_t *m, uint32_t m0i, uint32_t *tmp, size_t twlen);
static inline size_t
br_digest_size(const br_hash_class *digest_class)
{
 return (size_t)(digest_class->desc >> 8)
  & 0x7F;
}
extern const unsigned char br_aes_S[];
void br_aes_ct64_ortho(uint64_t *q);
void br_aes_ct64_interleave_in(uint64_t *q0, uint64_t *q1, const uint32_t *w);
void br_aes_ct64_interleave_out(uint32_t *w, uint64_t q0, uint64_t q1);
void br_aes_ct64_bitslice_Sbox(uint64_t *q);
void br_aes_ct64_bitslice_encrypt(unsigned num_rounds,
 const uint64_t *skey, uint64_t *q);
unsigned br_aes_ct64_keysched(uint64_t *comp_skey,
 const void *key, size_t key_len);
void br_aes_ct64_skey_expand(uint64_t *skey,
 unsigned num_rounds, const uint64_t *comp_skey);
uint32_t br_rsa_pkcs1_sig_unpad(const unsigned char *sig, size_t sig_len,
 const unsigned char *hash_oid, size_t hash_len,
 unsigned char *hash_out);
typedef struct {
 int curve;
 const unsigned char *order;
 size_t order_len;
 const unsigned char *generator;
 size_t generator_len;
} br_ec_curve_def;
extern const br_ec_curve_def br_secp256r1;
extern const br_ec_curve_def br_secp384r1;
extern const br_ec_curve_def br_secp521r1;
extern const br_ec_curve_def br_curve25519;
void br_ecdsa_i31_bits2int(uint32_t *x,
 const void *src, size_t len, uint32_t ebitlen);
typedef struct {
 const unsigned char *data;
 size_t len;
 size_t asn1len;
} br_asn1_uint;
void br_ssl_engine_fail(br_ssl_engine_context *cc, int err);
static inline int
br_ssl_engine_closed(const br_ssl_engine_context *cc)
{
 return cc->iomode == 0;
}
int br_ssl_engine_recvrec_finished(const br_ssl_engine_context *rc);
void br_ssl_engine_flush_record(br_ssl_engine_context *cc);
static inline int
br_ssl_engine_has_pld_to_send(const br_ssl_engine_context *rc)
{
 return rc->oxa != rc->oxb && rc->oxa != rc->oxc;
}
int br_ssl_engine_init_rand(br_ssl_engine_context *cc);
void br_ssl_engine_hs_reset(br_ssl_engine_context *cc,
 void (*hsinit)(void *), void (*hsrun)(void *));
br_tls_prf_impl br_ssl_engine_get_PRF(br_ssl_engine_context *cc, int prf_id);
void br_ssl_engine_compute_master(br_ssl_engine_context *cc,
 int prf_id, const void *pms, size_t len);
void br_ssl_engine_switch_cbc_in(br_ssl_engine_context *cc,
 int is_client, int prf_id, int mac_id,
 const br_block_cbcdec_class *bc_impl, size_t cipher_key_len);
void br_ssl_engine_switch_cbc_out(br_ssl_engine_context *cc,
 int is_client, int prf_id, int mac_id,
 const br_block_cbcenc_class *bc_impl, size_t cipher_key_len);
void br_ssl_engine_switch_gcm_in(br_ssl_engine_context *cc,
 int is_client, int prf_id,
 const br_block_ctr_class *bc_impl, size_t cipher_key_len);
void br_ssl_engine_switch_gcm_out(br_ssl_engine_context *cc,
 int is_client, int prf_id,
 const br_block_ctr_class *bc_impl, size_t cipher_key_len);
void br_ssl_engine_switch_chapol_in(br_ssl_engine_context *cc,
 int is_client, int prf_id);
void br_ssl_engine_switch_chapol_out(br_ssl_engine_context *cc,
 int is_client, int prf_id);
void br_ssl_engine_switch_ccm_in(br_ssl_engine_context *cc,
 int is_client, int prf_id,
 const br_block_ctrcbc_class *bc_impl,
 size_t cipher_key_len, size_t tag_len);
void br_ssl_engine_switch_ccm_out(br_ssl_engine_context *cc,
 int is_client, int prf_id,
 const br_block_ctrcbc_class *bc_impl,
 size_t cipher_key_len, size_t tag_len);
void br_ssl_hs_client_init_main(void *ctx);
void br_ssl_hs_client_run(void *ctx);
void
br_ccopy(uint32_t ctl, void *dst, const void *src, size_t len)
{
 unsigned char *d;
 const unsigned char *s;
    size_t len_init = len;
 size_t k = __VERIFIER_nondet_size_t();
 d = dst;
 s = src;
 while (len -- > 0) {
  __SMACK_code(
            "assume {:loop_invariant} {:custom \"br_ccopy_functional_correctness\"} "
            "{:free_var @} {:d @} {:dst @} {:s @} {:src @} "
            "{:k @} {:ctl @} "
            "$and.i1("
                "$and.i1("
                    "$eq.i64($sub.i64(@, @), $sub.i64(@, @)), "
                    "$eq.i64(@, $add.i64(@, $sub.i64(@, @))) "
                "),"
                "$or.i1("
                     "$not.i1("
                         "$and.i1("
                             "$eq.i32(@, 1), "
                             "$ult.i64(@, $sub.i64(@, @))"
                         ")"
                     "), "
                     "$eq.i8("
                         "$load.i8(MEM(@), $add.i64(@, @)), "
                         "$load.i8(MEM(@), $add.i64(@, @)) "
                     ")"
                ")"
            ") == 1;",
            k, d, dst, s, src, k, ctl,
            d, dst, s, src,
            d, dst, len_init, len,
            ctl,
            k, len_init, len,
            dst, dst, k,
            src, src, k
        );
  uint32_t x, y;
  x = *s ++;
  y = *d;
  *d = MUX(ctl, x, y);
  d ++;
 }
}
void
br_range_dec32be(uint32_t *v, size_t num, const void *src)
{
 const unsigned char *buf;
 buf = src;
 while (num -- > 0) {
  *v ++ = br_dec32be(buf);
  buf += 4;
 }
}
void
br_range_dec32le(uint32_t *v, size_t num, const void *src)
{
 const unsigned char *buf;
 buf = src;
 while (num -- > 0) {
  *v ++ = br_dec32le(buf);
  buf += 4;
 }
}
void
br_range_dec64be(uint64_t *v, size_t num, const void *src)
{
 const unsigned char *buf;
 buf = src;
 while (num -- > 0) {
  *v ++ = br_dec64be(buf);
  buf += 8;
 }
}
void
br_range_enc32be(void *dst, const uint32_t *v, size_t num)
{
 unsigned char *buf;
 buf = dst;
 while (num -- > 0) {
  br_enc32be(buf, *v ++);
  buf += 4;
 }
}
void
br_range_enc32le(void *dst, const uint32_t *v, size_t num)
{
 unsigned char *buf;
 buf = dst;
 while (num -- > 0) {
  br_enc32le(buf, *v ++);
  buf += 4;
 }
}
void
br_range_enc64be(void *dst, const uint64_t *v, size_t num)
{
 unsigned char *buf;
 buf = dst;
 while (num -- > 0) {
  br_enc64be(buf, *v ++);
  buf += 8;
 }
}
const unsigned char *
ec_all_m31_api_generator(int curve, size_t *len)
{
 switch (curve) {
 case 23:
  return ec_p_256_m31_api_generator(curve, len);
 case 29:
  return ec_c_25519_m31_api_generator(curve, len);
 default:
  return ec_prime_i31_api_generator(curve, len);
 }
}
const unsigned char *
ec_all_m31_api_order(int curve, size_t *len)
{
 switch (curve) {
 case 23:
  return ec_p_256_m31_api_order(curve, len);
 case 29:
  return ec_c_25519_m31_api_order(curve, len);
 default:
  return ec_prime_i31_api_order(curve, len);
 }
}
size_t
ec_all_m31_api_xoff(int curve, size_t *len)
{
 switch (curve) {
 case 23:
  return ec_p_256_m31_api_xoff(curve, len);
 case 29:
  return ec_c_25519_m31_api_xoff(curve, len);
 default:
  return ec_prime_i31_api_xoff(curve, len);
 }
}
uint32_t
ec_all_m31_api_mul(unsigned char *G, size_t Glen,
 const unsigned char *kb, size_t kblen, int curve)
{
 switch (curve) {
 case 23:
  return ec_p_256_m31_api_mul(G, Glen, kb, kblen, curve);
 case 29:
  return ec_c_25519_m31_api_mul(G, Glen, kb, kblen, curve);
 default:
  return ec_prime_i31_api_mul(G, Glen, kb, kblen, curve);
 }
}
size_t
ec_all_m31_api_mulgen(unsigned char *R,
 const unsigned char *x, size_t xlen, int curve)
{
 switch (curve) {
 case 23:
  return ec_p_256_m31_api_mulgen(R, x, xlen, curve);
 case 29:
  return ec_c_25519_m31_api_mulgen(R, x, xlen, curve);
 default:
  return ec_prime_i31_api_mulgen(R, x, xlen, curve);
 }
}
const br_ec_impl br_ec_all_m31 = {
 (uint32_t)0x23800000,
 &ec_all_m31_api_generator,
 &ec_all_m31_api_order,
 &ec_all_m31_api_xoff,
 &ec_all_m31_api_mul,
 &ec_all_m31_api_mulgen,
 0
};
static uint32_t
le8_to_le30(uint32_t *dst, const unsigned char *src, size_t len)
{
 uint32_t acc;
 int acc_len;
 acc = 0;
 acc_len = 0;
 while (len -- > 0) {
  uint32_t b;
  b = *src ++;
  if (acc_len < 22) {
   acc |= b << acc_len;
   acc_len += 8;
  } else {
   *dst ++ = (acc | (b << acc_len)) & 0x3FFFFFFF;
   acc = b >> (30 - acc_len);
   acc_len -= 22;
  }
 }
 return acc;
}
static void
le30_to_le8(unsigned char *dst, size_t len, const uint32_t *src)
{
 uint32_t acc;
 int acc_len;
 acc = 0;
 acc_len = 0;
 while (len -- > 0) {
  if (acc_len < 8) {
   uint32_t w;
   w = *src ++;
   *dst ++ = (unsigned char)(acc | (w << acc_len));
   acc = w >> (8 - acc_len);
   acc_len += 22;
  } else {
   *dst ++ = (unsigned char)acc;
   acc >>= 8;
   acc_len -= 8;
  }
 }
}
static void
mul9_ec_c25519_m31(uint32_t *d, const uint32_t *a, const uint32_t *b)
{
 uint64_t t[17];
 uint64_t cc;
 int i;
 t[ 0] = ((uint64_t)(a[0]) * (uint64_t)(b[0]));
 t[ 1] = ((uint64_t)(a[0]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[0]));
 t[ 2] = ((uint64_t)(a[0]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[0]));
 t[ 3] = ((uint64_t)(a[0]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[0]));
 t[ 4] = ((uint64_t)(a[0]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[0]));
 t[ 5] = ((uint64_t)(a[0]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[0]));
 t[ 6] = ((uint64_t)(a[0]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[0]));
 t[ 7] = ((uint64_t)(a[0]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[0]));
 t[ 8] = ((uint64_t)(a[0]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[0]));
 t[ 9] = ((uint64_t)(a[1]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[1]));
 t[10] = ((uint64_t)(a[2]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[2]));
 t[11] = ((uint64_t)(a[3]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[3]));
 t[12] = ((uint64_t)(a[4]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[4]));
 t[13] = ((uint64_t)(a[5]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[5]));
 t[14] = ((uint64_t)(a[6]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[6]));
 t[15] = ((uint64_t)(a[7]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[7]));
 t[16] = ((uint64_t)(a[8]) * (uint64_t)(b[8]));
 cc = 0;
 for (i = 0; i < 17; i ++) {
  uint64_t w;
  w = t[i] + cc;
  d[i] = (uint32_t)w & 0x3FFFFFFF;
  cc = w >> 30;
 }
 d[17] = (uint32_t)cc;
}
static void
square9_ec_c25519_m31(uint32_t *d, const uint32_t *a)
{
 uint64_t t[17];
 uint64_t cc;
 int i;
 t[ 0] = ((uint64_t)(a[0]) * (uint64_t)(a[0]));
 t[ 1] = ((((uint64_t)(a[0]) * (uint64_t)(a[1]))) << 1);
 t[ 2] = ((uint64_t)(a[1]) * (uint64_t)(a[1]))
  + ((((uint64_t)(a[0]) * (uint64_t)(a[2]))) << 1);
 t[ 3] = ((((uint64_t)(a[0]) * (uint64_t)(a[3]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[2]))) << 1);
 t[ 4] = ((uint64_t)(a[2]) * (uint64_t)(a[2]))
  + ((((uint64_t)(a[0]) * (uint64_t)(a[4]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[3]))) << 1);
 t[ 5] = ((((uint64_t)(a[0]) * (uint64_t)(a[5]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[4]))
  + ((uint64_t)(a[2]) * (uint64_t)(a[3]))) << 1);
 t[ 6] = ((uint64_t)(a[3]) * (uint64_t)(a[3]))
  + ((((uint64_t)(a[0]) * (uint64_t)(a[6]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[5]))
  + ((uint64_t)(a[2]) * (uint64_t)(a[4]))) << 1);
 t[ 7] = ((((uint64_t)(a[0]) * (uint64_t)(a[7]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[6]))
  + ((uint64_t)(a[2]) * (uint64_t)(a[5]))
  + ((uint64_t)(a[3]) * (uint64_t)(a[4]))) << 1);
 t[ 8] = ((uint64_t)(a[4]) * (uint64_t)(a[4]))
  + ((((uint64_t)(a[0]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[7]))
  + ((uint64_t)(a[2]) * (uint64_t)(a[6]))
  + ((uint64_t)(a[3]) * (uint64_t)(a[5]))) << 1);
 t[ 9] = ((((uint64_t)(a[1]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[2]) * (uint64_t)(a[7]))
  + ((uint64_t)(a[3]) * (uint64_t)(a[6]))
  + ((uint64_t)(a[4]) * (uint64_t)(a[5]))) << 1);
 t[10] = ((uint64_t)(a[5]) * (uint64_t)(a[5]))
  + ((((uint64_t)(a[2]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[3]) * (uint64_t)(a[7]))
  + ((uint64_t)(a[4]) * (uint64_t)(a[6]))) << 1);
 t[11] = ((((uint64_t)(a[3]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[4]) * (uint64_t)(a[7]))
  + ((uint64_t)(a[5]) * (uint64_t)(a[6]))) << 1);
 t[12] = ((uint64_t)(a[6]) * (uint64_t)(a[6]))
  + ((((uint64_t)(a[4]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[5]) * (uint64_t)(a[7]))) << 1);
 t[13] = ((((uint64_t)(a[5]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[6]) * (uint64_t)(a[7]))) << 1);
 t[14] = ((uint64_t)(a[7]) * (uint64_t)(a[7]))
  + ((((uint64_t)(a[6]) * (uint64_t)(a[8]))) << 1);
 t[15] = ((((uint64_t)(a[7]) * (uint64_t)(a[8]))) << 1);
 t[16] = ((uint64_t)(a[8]) * (uint64_t)(a[8]));
 cc = 0;
 for (i = 0; i < 17; i ++) {
  uint64_t w;
  w = t[i] + cc;
  d[i] = (uint32_t)w & 0x3FFFFFFF;
  cc = w >> 30;
 }
 d[17] = (uint32_t)cc;
}
static uint32_t
reduce_final_f255(uint32_t *d)
{
 uint32_t t[9];
 uint32_t cc;
 int i;
 memcpy(t, d, sizeof t);
 cc = 19;
 for (i = 0; i < 9; i ++) {
  uint32_t w;
  w = t[i] + cc;
  cc = w >> 30;
  t[i] = w & 0x3FFFFFFF;
 }
 cc = t[8] >> 15;
 t[8] &= 0x7FFF;
 br_ccopy(cc, d, t, sizeof t);
 return cc;
}
static void
f255_mul(uint32_t *d, const uint32_t *a, const uint32_t *b)
{
 uint32_t t[18], cc;
 int i;
 mul9_ec_c25519_m31(t, a, b);
 cc = ((uint32_t)(t[8] >> 15) * (uint32_t)(19));
 t[8] &= 0x7FFF;
 for (i = 0; i < 9; i ++) {
  uint64_t w;
  w = (uint64_t)t[i] + (uint64_t)cc + ((uint64_t)(t[i + 9]) * (uint64_t)(622592));
  t[i] = (uint32_t)w & 0x3FFFFFFF;
  cc = (uint32_t)(w >> 30);
 }
 cc = ((uint32_t)(t[8] >> 15) * (uint32_t)(19));
 t[8] &= 0x7FFF;
 for (i = 0; i < 9; i ++) {
  uint32_t z;
  z = t[i] + cc;
  d[i] = z & 0x3FFFFFFF;
  cc = z >> 30;
 }
}
static void
f255_square(uint32_t *d, const uint32_t *a)
{
 uint32_t t[18], cc;
 int i;
 square9_ec_c25519_m31(t, a);
 cc = ((uint32_t)(t[8] >> 15) * (uint32_t)(19));
 t[8] &= 0x7FFF;
 for (i = 0; i < 9; i ++) {
  uint64_t w;
  w = (uint64_t)t[i] + (uint64_t)cc + ((uint64_t)(t[i + 9]) * (uint64_t)(622592));
  t[i] = (uint32_t)w & 0x3FFFFFFF;
  cc = (uint32_t)(w >> 30);
 }
 cc = ((uint32_t)(t[8] >> 15) * (uint32_t)(19));
 t[8] &= 0x7FFF;
 for (i = 0; i < 9; i ++) {
  uint32_t z;
  z = t[i] + cc;
  d[i] = z & 0x3FFFFFFF;
  cc = z >> 30;
 }
}
static void
f255_add(uint32_t *d, const uint32_t *a, const uint32_t *b)
{
 int i;
 uint32_t cc, w;
 cc = 0;
 for (i = 0; i < 9; i ++) {
  w = a[i] + b[i] + cc;
  d[i] = w & 0x3FFFFFFF;
  cc = w >> 30;
 }
 cc = ((uint32_t)(w >> 15) * (uint32_t)(19));
 d[8] &= 0x7FFF;
 for (i = 0; i < 9; i ++) {
  w = d[i] + cc;
  d[i] = w & 0x3FFFFFFF;
  cc = w >> 30;
 }
}
static void
f255_sub(uint32_t *d, const uint32_t *a, const uint32_t *b)
{
 int i;
 uint32_t cc, w;
 cc = (uint32_t)-38;
 for (i = 0; i < 9; i ++) {
  w = a[i] - b[i] + cc;
  d[i] = w & 0x3FFFFFFF;
  cc = ((*(int32_t *)&(w)) >> (30));
 }
 cc = ((uint32_t)((w + 0x10000) >> 15) * (uint32_t)(19));
 d[8] &= 0x7FFF;
 for (i = 0; i < 9; i ++) {
  w = d[i] + cc;
  d[i] = w & 0x3FFFFFFF;
  cc = w >> 30;
 }
}
static void
f255_mul_a24(uint32_t *d, const uint32_t *a)
{
 int i;
 uint64_t w;
 uint32_t cc;
 cc = 0;
 for (i = 0; i < 8; i ++) {
  w = ((uint64_t)(a[i]) * (uint64_t)(121665)) + (uint64_t)cc;
  d[i] = (uint32_t)w & 0x3FFFFFFF;
  cc = (uint32_t)(w >> 30);
 }
 w = ((uint64_t)(a[8]) * (uint64_t)(121665)) + (uint64_t)cc;
 d[8] = (uint32_t)w & 0x7FFF;
 cc = ((uint32_t)((uint32_t)(w >> 15)) * (uint32_t)(19));
 for (i = 0; i < 9; i ++) {
  uint32_t z;
  z = d[i] + cc;
  d[i] = z & 0x3FFFFFFF;
  cc = z >> 30;
 }
}
static const unsigned char GEN_ec_c25519_m31[] = {
 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};
static const unsigned char ORDER_ec_c25519_m31[] = {
 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};
const unsigned char *
ec_c_25519_m31_api_generator(int curve, size_t *len)
{
 (void)curve;
 *len = 32;
 return GEN_ec_c25519_m31;
}
const unsigned char *
ec_c_25519_m31_api_order(int curve, size_t *len)
{
 (void)curve;
 *len = 32;
 return ORDER_ec_c25519_m31;
}
size_t
ec_c_25519_m31_api_xoff(int curve, size_t *len)
{
 (void)curve;
 *len = 32;
 return 0;
}
static void
cswap(uint32_t *a, uint32_t *b, uint32_t ctl)
{
 int i;
 ctl = -ctl;
 for (i = 0; i < 9; i ++) {
  uint32_t aw, bw, tw;
  aw = a[i];
  bw = b[i];
  tw = ctl & (aw ^ bw);
  a[i] = aw ^ tw;
  b[i] = bw ^ tw;
 }
}
uint32_t
ec_c_25519_m31_api_mul(unsigned char *G, size_t Glen,
 const unsigned char *kb, size_t kblen, int curve)
{
 uint32_t x1[9], x2[9], x3[9], z2[9], z3[9];
 uint32_t a[9], aa[9], b[9], bb[9];
 uint32_t c[9], d[9], e[9], da[9], cb[9];
 unsigned char k[32];
 uint32_t swap;
 int i;
 (void)curve;
 if (Glen != 32 || kblen > 32) {
  return 0;
 }
 G[31] &= 0x7F;
 x1[8] = le8_to_le30(x1, G, 32);
 memcpy(x3, x1, sizeof x1);
 memset(z2, 0, sizeof z2);
 memset(x2, 0, sizeof x2);
 x2[0] = 1;
 memset(z3, 0, sizeof z3);
 z3[0] = 1;
 memset(k, 0, (sizeof k) - kblen);
 memcpy(k + (sizeof k) - kblen, kb, kblen);
 k[31] &= 0xF8;
 k[0] &= 0x7F;
 k[0] |= 0x40;
 swap = 0;
 for (i = 254; i >= 0; i --) {
  uint32_t kt;
  kt = (k[31 - (i >> 3)] >> (i & 7)) & 1;
  swap ^= kt;
  cswap(x2, x3, swap);
  cswap(z2, z3, swap);
  swap = kt;
  f255_add(a, x2, z2);
  f255_square(aa, a);
  f255_sub(b, x2, z2);
  f255_square(bb, b);
  f255_sub(e, aa, bb);
  f255_add(c, x3, z3);
  f255_sub(d, x3, z3);
  f255_mul(da, d, a);
  f255_mul(cb, c, b);
  f255_add(x3, da, cb);
  f255_square(x3, x3);
  f255_sub(z3, da, cb);
  f255_square(z3, z3);
  f255_mul(z3, z3, x1);
  f255_mul(x2, aa, bb);
  f255_mul_a24(z2, e);
  f255_add(z2, z2, aa);
  f255_mul(z2, e, z2);
 }
 cswap(x2, x3, swap);
 cswap(z2, z3, swap);
 memcpy(a, z2, sizeof z2);
 for (i = 0; i < 15; i ++) {
  f255_square(a, a);
  f255_mul(a, a, z2);
 }
 memcpy(b, a, sizeof a);
 for (i = 0; i < 14; i ++) {
  int j;
  for (j = 0; j < 16; j ++) {
   f255_square(b, b);
  }
  f255_mul(b, b, a);
 }
 for (i = 14; i >= 0; i --) {
  f255_square(b, b);
  if ((0xFFEB >> i) & 1) {
   f255_mul(b, z2, b);
  }
 }
 f255_mul(x2, x2, b);
 reduce_final_f255(x2);
 le30_to_le8(G, 32, x2);
 return 1;
}
size_t
ec_c_25519_m31_api_mulgen(unsigned char *R,
 const unsigned char *x, size_t xlen, int curve)
{
 const unsigned char *G;
 size_t Glen;
 G = ec_c_25519_m31_api_generator(curve, &Glen);
 memcpy(R, G, Glen);
 ec_c_25519_m31_api_mul(R, Glen, x, xlen, curve);
 return Glen;
}
const br_ec_impl br_ec_c25519_m31 = {
 (uint32_t)0x20000000,
 &ec_c_25519_m31_api_generator,
 &ec_c_25519_m31_api_order,
 &ec_c_25519_m31_api_xoff,
 &ec_c_25519_m31_api_mul,
 &ec_c_25519_m31_api_mulgen,
 0
};
static uint32_t
be8_to_le30(uint32_t *dst, const unsigned char *src, size_t len)
{
 uint32_t acc;
 int acc_len;
 acc = 0;
 acc_len = 0;
 while (len -- > 0) {
  uint32_t b;
  b = src[len];
  if (acc_len < 22) {
   acc |= b << acc_len;
   acc_len += 8;
  } else {
   *dst ++ = (acc | (b << acc_len)) & 0x3FFFFFFF;
   acc = b >> (30 - acc_len);
   acc_len -= 22;
  }
 }
 return acc;
}
static void
le30_to_be8(unsigned char *dst, size_t len, const uint32_t *src)
{
 uint32_t acc;
 int acc_len;
 acc = 0;
 acc_len = 0;
 while (len -- > 0) {
  if (acc_len < 8) {
   uint32_t w;
   w = *src ++;
   dst[len] = (unsigned char)(acc | (w << acc_len));
   acc = w >> (8 - acc_len);
   acc_len += 22;
  } else {
   dst[len] = (unsigned char)acc;
   acc >>= 8;
   acc_len -= 8;
  }
 }
}
static void
mul9(uint32_t *d, const uint32_t *a, const uint32_t *b)
{
 uint64_t t[17];
 uint64_t cc;
 int i;
 t[ 0] = ((uint64_t)(a[0]) * (uint64_t)(b[0]));
 t[ 1] = ((uint64_t)(a[0]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[0]));
 t[ 2] = ((uint64_t)(a[0]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[0]));
 t[ 3] = ((uint64_t)(a[0]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[0]));
 t[ 4] = ((uint64_t)(a[0]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[0]));
 t[ 5] = ((uint64_t)(a[0]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[0]));
 t[ 6] = ((uint64_t)(a[0]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[0]));
 t[ 7] = ((uint64_t)(a[0]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[0]));
 t[ 8] = ((uint64_t)(a[0]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[1]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[1]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[0]));
 t[ 9] = ((uint64_t)(a[1]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[2]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[2]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[1]));
 t[10] = ((uint64_t)(a[2]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[3]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[3]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[2]));
 t[11] = ((uint64_t)(a[3]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[4]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[4]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[3]));
 t[12] = ((uint64_t)(a[4]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[5]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[5]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[4]));
 t[13] = ((uint64_t)(a[5]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[6]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[6]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[5]));
 t[14] = ((uint64_t)(a[6]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[7]) * (uint64_t)(b[7]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[6]));
 t[15] = ((uint64_t)(a[7]) * (uint64_t)(b[8]))
  + ((uint64_t)(a[8]) * (uint64_t)(b[7]));
 t[16] = ((uint64_t)(a[8]) * (uint64_t)(b[8]));
 cc = 0;
 for (i = 0; i < 17; i ++) {
  uint64_t w;
  w = t[i] + cc;
  d[i] = (uint32_t)w & 0x3FFFFFFF;
  cc = w >> 30;
 }
 d[17] = (uint32_t)cc;
}
static void
square9(uint32_t *d, const uint32_t *a)
{
 uint64_t t[17];
 uint64_t cc;
 int i;
 t[ 0] = ((uint64_t)(a[0]) * (uint64_t)(a[0]));
 t[ 1] = ((((uint64_t)(a[0]) * (uint64_t)(a[1]))) << 1);
 t[ 2] = ((uint64_t)(a[1]) * (uint64_t)(a[1]))
  + ((((uint64_t)(a[0]) * (uint64_t)(a[2]))) << 1);
 t[ 3] = ((((uint64_t)(a[0]) * (uint64_t)(a[3]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[2]))) << 1);
 t[ 4] = ((uint64_t)(a[2]) * (uint64_t)(a[2]))
  + ((((uint64_t)(a[0]) * (uint64_t)(a[4]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[3]))) << 1);
 t[ 5] = ((((uint64_t)(a[0]) * (uint64_t)(a[5]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[4]))
  + ((uint64_t)(a[2]) * (uint64_t)(a[3]))) << 1);
 t[ 6] = ((uint64_t)(a[3]) * (uint64_t)(a[3]))
  + ((((uint64_t)(a[0]) * (uint64_t)(a[6]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[5]))
  + ((uint64_t)(a[2]) * (uint64_t)(a[4]))) << 1);
 t[ 7] = ((((uint64_t)(a[0]) * (uint64_t)(a[7]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[6]))
  + ((uint64_t)(a[2]) * (uint64_t)(a[5]))
  + ((uint64_t)(a[3]) * (uint64_t)(a[4]))) << 1);
 t[ 8] = ((uint64_t)(a[4]) * (uint64_t)(a[4]))
  + ((((uint64_t)(a[0]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[1]) * (uint64_t)(a[7]))
  + ((uint64_t)(a[2]) * (uint64_t)(a[6]))
  + ((uint64_t)(a[3]) * (uint64_t)(a[5]))) << 1);
 t[ 9] = ((((uint64_t)(a[1]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[2]) * (uint64_t)(a[7]))
  + ((uint64_t)(a[3]) * (uint64_t)(a[6]))
  + ((uint64_t)(a[4]) * (uint64_t)(a[5]))) << 1);
 t[10] = ((uint64_t)(a[5]) * (uint64_t)(a[5]))
  + ((((uint64_t)(a[2]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[3]) * (uint64_t)(a[7]))
  + ((uint64_t)(a[4]) * (uint64_t)(a[6]))) << 1);
 t[11] = ((((uint64_t)(a[3]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[4]) * (uint64_t)(a[7]))
  + ((uint64_t)(a[5]) * (uint64_t)(a[6]))) << 1);
 t[12] = ((uint64_t)(a[6]) * (uint64_t)(a[6]))
  + ((((uint64_t)(a[4]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[5]) * (uint64_t)(a[7]))) << 1);
 t[13] = ((((uint64_t)(a[5]) * (uint64_t)(a[8]))
  + ((uint64_t)(a[6]) * (uint64_t)(a[7]))) << 1);
 t[14] = ((uint64_t)(a[7]) * (uint64_t)(a[7]))
  + ((((uint64_t)(a[6]) * (uint64_t)(a[8]))) << 1);
 t[15] = ((((uint64_t)(a[7]) * (uint64_t)(a[8]))) << 1);
 t[16] = ((uint64_t)(a[8]) * (uint64_t)(a[8]));
 cc = 0;
 for (i = 0; i < 17; i ++) {
  uint64_t w;
  w = t[i] + cc;
  d[i] = (uint32_t)w & 0x3FFFFFFF;
  cc = w >> 30;
 }
 d[17] = (uint32_t)cc;
}
static const uint32_t F256[] = {
 0x3FFFFFFF, 0x3FFFFFFF, 0x3FFFFFFF, 0x0000003F, 0x00000000,
 0x00000000, 0x00001000, 0x3FFFC000, 0x0000FFFF
};
static const uint32_t P256_B_ec_p256_m31[] = {
 0x27D2604B, 0x2F38F0F8, 0x053B0F63, 0x0741AC33, 0x1886BC65,
 0x2EF555DA, 0x293E7B3E, 0x0D762A8E, 0x00005AC6
};
static void
add_f256(uint32_t *d, const uint32_t *a, const uint32_t *b)
{
 uint32_t w, cc;
 int i;
 cc = 0;
 for (i = 0; i < 9; i ++) {
  w = a[i] + b[i] + cc;
  d[i] = w & 0x3FFFFFFF;
  cc = w >> 30;
 }
 w >>= 16;
 d[8] &= 0xFFFF;
 d[3] -= w << 6;
 d[6] -= w << 12;
 d[7] += w << 14;
 cc = w;
 for (i = 0; i < 9; i ++) {
  w = d[i] + cc;
  d[i] = w & 0x3FFFFFFF;
  cc = ((*(int32_t *)&(w)) >> (30));
 }
}
static void
sub_f256(uint32_t *d, const uint32_t *a, const uint32_t *b)
{
 uint32_t w, cc;
 int i;
 w = a[0] - b[0] - 0x00002;
 d[0] = w & 0x3FFFFFFF;
 w = a[1] - b[1] + ((*(int32_t *)&(w)) >> (30));
 d[1] = w & 0x3FFFFFFF;
 w = a[2] - b[2] + ((*(int32_t *)&(w)) >> (30));
 d[2] = w & 0x3FFFFFFF;
 w = a[3] - b[3] + ((*(int32_t *)&(w)) >> (30)) + 0x00080;
 d[3] = w & 0x3FFFFFFF;
 w = a[4] - b[4] + ((*(int32_t *)&(w)) >> (30));
 d[4] = w & 0x3FFFFFFF;
 w = a[5] - b[5] + ((*(int32_t *)&(w)) >> (30));
 d[5] = w & 0x3FFFFFFF;
 w = a[6] - b[6] + ((*(int32_t *)&(w)) >> (30)) + 0x02000;
 d[6] = w & 0x3FFFFFFF;
 w = a[7] - b[7] + ((*(int32_t *)&(w)) >> (30)) - 0x08000;
 d[7] = w & 0x3FFFFFFF;
 w = a[8] - b[8] + ((*(int32_t *)&(w)) >> (30)) + 0x20000;
 d[8] = w & 0xFFFF;
 w >>= 16;
 d[8] &= 0xFFFF;
 d[3] -= w << 6;
 d[6] -= w << 12;
 d[7] += w << 14;
 cc = w;
 for (i = 0; i < 9; i ++) {
  w = d[i] + cc;
  d[i] = w & 0x3FFFFFFF;
  cc = ((*(int32_t *)&(w)) >> (30));
 }
}
static void
mul_f256(uint32_t *d, const uint32_t *a, const uint32_t *b)
{
 uint32_t t[18];
 uint64_t s[18];
 uint64_t cc, x;
 uint32_t z, c;
 int i;
 mul9(t, a, b);
 for (i = 0; i < 18; i ++) {
  s[i] = t[i];
 }
 for (i = 17; i >= 9; i --) {
  uint64_t y;
  y = s[i];
  s[i - 1] += ((*(int64_t *)&(y)) >> (2));
  s[i - 2] += (y << 28) & 0x3FFFFFFF;
  s[i - 2] -= ((*(int64_t *)&(y)) >> (4));
  s[i - 3] -= (y << 26) & 0x3FFFFFFF;
  s[i - 5] -= ((*(int64_t *)&(y)) >> (10));
  s[i - 6] -= (y << 20) & 0x3FFFFFFF;
  s[i - 8] += ((*(int64_t *)&(y)) >> (16));
  s[i - 9] += (y << 14) & 0x3FFFFFFF;
 }
 cc = 0;
 for (i = 0; i < 9; i ++) {
  x = s[i] + cc;
  d[i] = (uint32_t)x & 0x3FFFFFFF;
  cc = ((*(int64_t *)&(x)) >> (30));
 }
 cc = ((*(int64_t *)&(x)) >> (16));
 d[8] &= 0xFFFF;
 z = (uint32_t)cc;
 d[3] -= z << 6;
 d[6] -= (z << 12) & 0x3FFFFFFF;
 d[7] -= ((*(int32_t *)&(z)) >> (18));
 d[7] += (z << 14) & 0x3FFFFFFF;
 d[8] += ((*(int32_t *)&(z)) >> (16));
 c = z >> 31;
 d[0] -= c;
 d[3] += c << 6;
 d[6] += c << 12;
 d[7] -= c << 14;
 d[8] += c << 16;
 for (i = 0; i < 9; i ++) {
  uint32_t w;
  w = d[i] + z;
  d[i] = w & 0x3FFFFFFF;
  z = ((*(int32_t *)&(w)) >> (30));
 }
}
static void
square_f256(uint32_t *d, const uint32_t *a)
{
 uint32_t t[18];
 uint64_t s[18];
 uint64_t cc, x;
 uint32_t z, c;
 int i;
 square9(t, a);
 for (i = 0; i < 18; i ++) {
  s[i] = t[i];
 }
 for (i = 17; i >= 9; i --) {
  uint64_t y;
  y = s[i];
  s[i - 1] += ((*(int64_t *)&(y)) >> (2));
  s[i - 2] += (y << 28) & 0x3FFFFFFF;
  s[i - 2] -= ((*(int64_t *)&(y)) >> (4));
  s[i - 3] -= (y << 26) & 0x3FFFFFFF;
  s[i - 5] -= ((*(int64_t *)&(y)) >> (10));
  s[i - 6] -= (y << 20) & 0x3FFFFFFF;
  s[i - 8] += ((*(int64_t *)&(y)) >> (16));
  s[i - 9] += (y << 14) & 0x3FFFFFFF;
 }
 cc = 0;
 for (i = 0; i < 9; i ++) {
  x = s[i] + cc;
  d[i] = (uint32_t)x & 0x3FFFFFFF;
  cc = ((*(int64_t *)&(x)) >> (30));
 }
 cc = ((*(int64_t *)&(x)) >> (16));
 d[8] &= 0xFFFF;
 z = (uint32_t)cc;
 d[3] -= z << 6;
 d[6] -= (z << 12) & 0x3FFFFFFF;
 d[7] -= ((*(int32_t *)&(z)) >> (18));
 d[7] += (z << 14) & 0x3FFFFFFF;
 d[8] += ((*(int32_t *)&(z)) >> (16));
 c = z >> 31;
 d[0] -= c;
 d[3] += c << 6;
 d[6] += c << 12;
 d[7] -= c << 14;
 d[8] += c << 16;
 for (i = 0; i < 9; i ++) {
  uint32_t w;
  w = d[i] + z;
  d[i] = w & 0x3FFFFFFF;
  z = ((*(int32_t *)&(w)) >> (30));
 }
}
static uint32_t
reduce_final_f256(uint32_t *d)
{
 uint32_t t[9];
 uint32_t cc;
 int i;
 cc = 0;
 for (i = 0; i < 9; i ++) {
  uint32_t w;
  w = d[i] - F256[i] - cc;
  cc = w >> 31;
  t[i] = w & 0x3FFFFFFF;
 }
 cc ^= 1;
 br_ccopy(cc, d, t, sizeof t);
 return cc;
}
typedef struct {
 uint32_t x[9];
 uint32_t y[9];
 uint32_t z[9];
} p256_jacobian;
static void
p256_to_affine(p256_jacobian *P)
{
 uint32_t t1[9], t2[9];
 int i;
 memcpy(t1, P->z, sizeof P->z);
 for (i = 0; i < 30; i ++) {
  square_f256(t1, t1);
  mul_f256(t1, t1, P->z);
 }
 memcpy(t2, P->z, sizeof P->z);
 for (i = 1; i < 256; i ++) {
  square_f256(t2, t2);
  switch (i) {
  case 31:
  case 190:
  case 221:
  case 252:
   mul_f256(t2, t2, t1);
   break;
  case 63:
  case 253:
  case 255:
   mul_f256(t2, t2, P->z);
   break;
  }
 }
 mul_f256(t1, t2, t2);
 mul_f256(P->x, t1, P->x);
 mul_f256(t1, t1, t2);
 mul_f256(P->y, t1, P->y);
 reduce_final_f256(P->x);
 reduce_final_f256(P->y);
 mul_f256(P->z, P->z, t2);
 reduce_final_f256(P->z);
}
static void
p256_double(p256_jacobian *Q)
{
 uint32_t t1[9], t2[9], t3[9], t4[9];
 square_f256(t1, Q->z);
 add_f256(t2, Q->x, t1);
 sub_f256(t1, Q->x, t1);
 mul_f256(t3, t1, t2);
 add_f256(t1, t3, t3);
 add_f256(t1, t3, t1);
 square_f256(t3, Q->y);
 add_f256(t3, t3, t3);
 mul_f256(t2, Q->x, t3);
 add_f256(t2, t2, t2);
 square_f256(Q->x, t1);
 sub_f256(Q->x, Q->x, t2);
 sub_f256(Q->x, Q->x, t2);
 mul_f256(t4, Q->y, Q->z);
 add_f256(Q->z, t4, t4);
 sub_f256(t2, t2, Q->x);
 mul_f256(Q->y, t1, t2);
 square_f256(t4, t3);
 add_f256(t4, t4, t4);
 sub_f256(Q->y, Q->y, t4);
}
static uint32_t
p256_add(p256_jacobian *P1, const p256_jacobian *P2)
{
 uint32_t t1[9], t2[9], t3[9], t4[9], t5[9], t6[9], t7[9];
 uint32_t ret;
 int i;
 square_f256(t3, P2->z);
 mul_f256(t1, P1->x, t3);
 mul_f256(t4, P2->z, t3);
 mul_f256(t3, P1->y, t4);
 square_f256(t4, P1->z);
 mul_f256(t2, P2->x, t4);
 mul_f256(t5, P1->z, t4);
 mul_f256(t4, P2->y, t5);
 sub_f256(t2, t2, t1);
 sub_f256(t4, t4, t3);
 reduce_final_f256(t4);
 ret = 0;
 for (i = 0; i < 9; i ++) {
  ret |= t4[i];
 }
 ret = (ret | -ret) >> 31;
 square_f256(t7, t2);
 mul_f256(t6, t1, t7);
 mul_f256(t5, t7, t2);
 square_f256(P1->x, t4);
 sub_f256(P1->x, P1->x, t5);
 sub_f256(P1->x, P1->x, t6);
 sub_f256(P1->x, P1->x, t6);
 sub_f256(t6, t6, P1->x);
 mul_f256(P1->y, t4, t6);
 mul_f256(t1, t5, t3);
 sub_f256(P1->y, P1->y, t1);
 mul_f256(t1, P1->z, P2->z);
 mul_f256(P1->z, t1, t2);
 return ret;
}
static uint32_t
p256_add_mixed(p256_jacobian *P1, const p256_jacobian *P2)
{
 uint32_t t1[9], t2[9], t3[9], t4[9], t5[9], t6[9], t7[9];
 uint32_t ret;
 int i;
 memcpy(t1, P1->x, sizeof t1);
 memcpy(t3, P1->y, sizeof t3);
 square_f256(t4, P1->z);
 mul_f256(t2, P2->x, t4);
 mul_f256(t5, P1->z, t4);
 mul_f256(t4, P2->y, t5);
 sub_f256(t2, t2, t1);
 sub_f256(t4, t4, t3);
 reduce_final_f256(t4);
 ret = 0;
 for (i = 0; i < 9; i ++) {
  ret |= t4[i];
 }
 ret = (ret | -ret) >> 31;
 square_f256(t7, t2);
 mul_f256(t6, t1, t7);
 mul_f256(t5, t7, t2);
 square_f256(P1->x, t4);
 sub_f256(P1->x, P1->x, t5);
 sub_f256(P1->x, P1->x, t6);
 sub_f256(P1->x, P1->x, t6);
 sub_f256(t6, t6, P1->x);
 mul_f256(P1->y, t4, t6);
 mul_f256(t1, t5, t3);
 sub_f256(P1->y, P1->y, t1);
 mul_f256(P1->z, P1->z, t2);
 return ret;
}
static uint32_t
p256_decode(p256_jacobian *P, const void *src, size_t len)
{
 const unsigned char *buf;
 uint32_t tx[9], ty[9], t1[9], t2[9];
 uint32_t bad;
 int i;
 if (len != 65) {
  return 0;
 }
 buf = src;
 bad = NEQ(buf[0], 0x04);
 tx[8] = be8_to_le30(tx, buf + 1, 32);
 ty[8] = be8_to_le30(ty, buf + 33, 32);
 bad |= reduce_final_f256(tx);
 bad |= reduce_final_f256(ty);
 square_f256(t1, tx);
 mul_f256(t1, tx, t1);
 square_f256(t2, ty);
 sub_f256(t1, t1, tx);
 sub_f256(t1, t1, tx);
 sub_f256(t1, t1, tx);
 add_f256(t1, t1, P256_B_ec_p256_m31);
 sub_f256(t1, t1, t2);
 reduce_final_f256(t1);
 for (i = 0; i < 9; i ++) {
  bad |= t1[i];
 }
 memcpy(P->x, tx, sizeof tx);
 memcpy(P->y, ty, sizeof ty);
 memset(P->z, 0, sizeof P->z);
 P->z[0] = 1;
 return EQ(bad, 0);
}
static void
p256_encode(void *dst, const p256_jacobian *P)
{
 unsigned char *buf;
 buf = dst;
 buf[0] = 0x04;
 le30_to_be8(buf + 1, 32, P->x);
 le30_to_be8(buf + 33, 32, P->y);
}
static void
p256_mul(p256_jacobian *P, const unsigned char *x, size_t xlen)
{
 uint32_t qz;
 p256_jacobian P2, P3, Q, T, U;
 P2 = *P;
 p256_double(&P2);
 P3 = *P;
 p256_add(&P3, &P2);
 memset(&Q, 0, sizeof Q);
 qz = 1;
 while (xlen -- > 0) {
  int k;
  for (k = 6; k >= 0; k -= 2) {
   uint32_t bits;
   uint32_t bnz;
   p256_double(&Q);
   p256_double(&Q);
   T = *P;
   U = Q;
   bits = (*x >> k) & (uint32_t)3;
   bnz = NEQ(bits, 0);
   br_ccopy(EQ(bits, 2), &T, &P2, sizeof T);
   br_ccopy(EQ(bits, 3), &T, &P3, sizeof T);
   p256_add(&U, &T);
   br_ccopy(bnz & qz, &Q, &T, sizeof Q);
   br_ccopy(bnz & ~qz, &Q, &U, sizeof Q);
   qz &= ~bnz;
  }
  x ++;
 }
 *P = Q;
}
static const uint32_t Gwin[15][18] = {
 { 0x1898C296, 0x1284E517, 0x1EB33A0F, 0x00DF604B,
   0x2440F277, 0x339B958E, 0x04247F8B, 0x347CB84B,
   0x00006B17, 0x37BF51F5, 0x2ED901A0, 0x3315ECEC,
   0x338CD5DA, 0x0F9E162B, 0x1FAD29F0, 0x27F9B8EE,
   0x10B8BF86, 0x00004FE3 },
 { 0x07669978, 0x182D23F1, 0x3F21B35A, 0x225A789D,
   0x351AC3C0, 0x08E00C12, 0x34F7E8A5, 0x1EC62340,
   0x00007CF2, 0x227873D1, 0x3812DE74, 0x0E982299,
   0x1F6B798F, 0x3430DBBA, 0x366B1A7D, 0x2D040293,
   0x154436E3, 0x00000777 },
 { 0x06E7FD6C, 0x2D05986F, 0x3ADA985F, 0x31ADC87B,
   0x0BF165E6, 0x1FBE5475, 0x30A44C8F, 0x3934698C,
   0x00005ECB, 0x227D5032, 0x29E6C49E, 0x04FB83D9,
   0x0AAC0D8E, 0x24A2ECD8, 0x2C1B3869, 0x0FF7E374,
   0x19031266, 0x00008734 },
 { 0x2B030852, 0x024C0911, 0x05596EF5, 0x07F8B6DE,
   0x262BD003, 0x3779967B, 0x08FBBA02, 0x128D4CB4,
   0x0000E253, 0x184ED8C6, 0x310B08FC, 0x30EE0055,
   0x3F25B0FC, 0x062D764E, 0x3FB97F6A, 0x33CC719D,
   0x15D69318, 0x0000E0F1 },
 { 0x03D033ED, 0x05552837, 0x35BE5242, 0x2320BF47,
   0x268FDFEF, 0x13215821, 0x140D2D78, 0x02DE9454,
   0x00005159, 0x3DA16DA4, 0x0742ED13, 0x0D80888D,
   0x004BC035, 0x0A79260D, 0x06FCDAFE, 0x2727D8AE,
   0x1F6A2412, 0x0000E0C1 },
 { 0x3C2291A9, 0x1AC2ABA4, 0x3B215B4C, 0x131D037A,
   0x17DDE302, 0x0C90B2E2, 0x0602C92D, 0x05CA9DA9,
   0x0000B01A, 0x0FC77FE2, 0x35F1214E, 0x07E16BDF,
   0x003DDC07, 0x2703791C, 0x3038B7EE, 0x3DAD56FE,
   0x041D0C8D, 0x0000E85C },
 { 0x3187B2A3, 0x0018A1C0, 0x00FEF5B3, 0x3E7E2E2A,
   0x01FB607E, 0x2CC199F0, 0x37B4625B, 0x0EDBE82F,
   0x00008E53, 0x01F400B4, 0x15786A1B, 0x3041B21C,
   0x31CD8CF2, 0x35900053, 0x1A7E0E9B, 0x318366D0,
   0x076F780C, 0x000073EB },
 { 0x1B6FB393, 0x13767707, 0x3CE97DBB, 0x348E2603,
   0x354CADC1, 0x09D0B4EA, 0x1B053404, 0x1DE76FBA,
   0x000062D9, 0x0F09957E, 0x295029A8, 0x3E76A78D,
   0x3B547DAE, 0x27CEE0A2, 0x0575DC45, 0x1D8244FF,
   0x332F647A, 0x0000AD5A },
 { 0x10949EE0, 0x1E7A292E, 0x06DF8B3D, 0x02B2E30B,
   0x31F8729E, 0x24E35475, 0x30B71878, 0x35EDBFB7,
   0x0000EA68, 0x0DD048FA, 0x21688929, 0x0DE823FE,
   0x1C53FAA9, 0x0EA0C84D, 0x052A592A, 0x1FCE7870,
   0x11325CB2, 0x00002A27 },
 { 0x04C5723F, 0x30D81A50, 0x048306E4, 0x329B11C7,
   0x223FB545, 0x085347A8, 0x2993E591, 0x1B5ACA8E,
   0x0000CEF6, 0x04AF0773, 0x28D2EEA9, 0x2751EEEC,
   0x037B4A7F, 0x3B4C1059, 0x08F37674, 0x2AE906E1,
   0x18A88A6A, 0x00008786 },
 { 0x34BC21D1, 0x0CCE474D, 0x15048BF4, 0x1D0BB409,
   0x021CDA16, 0x20DE76C3, 0x34C59063, 0x04EDE20E,
   0x00003ED1, 0x282A3740, 0x0BE3BBF3, 0x29889DAE,
   0x03413697, 0x34C68A09, 0x210EBE93, 0x0C8A224C,
   0x0826B331, 0x00009099 },
 { 0x0624E3C4, 0x140317BA, 0x2F82C99D, 0x260C0A2C,
   0x25D55179, 0x194DCC83, 0x3D95E462, 0x356F6A05,
   0x0000741D, 0x0D4481D3, 0x2657FC8B, 0x1BA5CA71,
   0x3AE44B0D, 0x07B1548E, 0x0E0D5522, 0x05FDC567,
   0x2D1AA70E, 0x00000770 },
 { 0x06072C01, 0x23857675, 0x1EAD58A9, 0x0B8A12D9,
   0x1EE2FC79, 0x0177CB61, 0x0495A618, 0x20DEB82B,
   0x0000177C, 0x2FC7BFD8, 0x310EEF8B, 0x1FB4DF39,
   0x3B8530E8, 0x0F4E7226, 0x0246B6D0, 0x2A558A24,
   0x163353AF, 0x000063BB },
 { 0x24D2920B, 0x1C249DCC, 0x2069C5E5, 0x09AB2F9E,
   0x36DF3CF1, 0x1991FD0C, 0x062B97A7, 0x1E80070E,
   0x000054E7, 0x20D0B375, 0x2E9F20BD, 0x35090081,
   0x1C7A9DDC, 0x22E7C371, 0x087E3016, 0x03175421,
   0x3C6ECA7D, 0x0000F599 },
 { 0x259B9D5F, 0x0D9A318F, 0x23A0EF16, 0x00EBE4B7,
   0x088265AE, 0x2CDE2666, 0x2BAE7ADF, 0x1371A5C6,
   0x0000F045, 0x0D034F36, 0x1F967378, 0x1B5FA3F4,
   0x0EC8739D, 0x1643E62A, 0x1653947E, 0x22D1F4E6,
   0x0FB8D64B, 0x0000B5B9 }
};
static void
lookup_Gwin(p256_jacobian *T, uint32_t idx)
{
 uint32_t xy[18];
 uint32_t k;
 size_t u;
 memset(xy, 0, sizeof xy);
 for (k = 0; k < 15; k ++) {
  uint32_t m;
  m = -EQ(idx, k + 1);
  for (u = 0; u < 18; u ++) {
   xy[u] |= m & Gwin[k][u];
  }
 }
 memcpy(T->x, &xy[0], sizeof T->x);
 memcpy(T->y, &xy[9], sizeof T->y);
 memset(T->z, 0, sizeof T->z);
 T->z[0] = 1;
}
static void
p256_mulgen(p256_jacobian *P, const unsigned char *x, size_t xlen)
{
 p256_jacobian Q;
 uint32_t qz;
 memset(&Q, 0, sizeof Q);
 qz = 1;
 while (xlen -- > 0) {
  int k;
  unsigned bx;
  bx = *x ++;
  for (k = 0; k < 2; k ++) {
   uint32_t bits;
   uint32_t bnz;
   p256_jacobian T, U;
   p256_double(&Q);
   p256_double(&Q);
   p256_double(&Q);
   p256_double(&Q);
   bits = (bx >> 4) & 0x0F;
   bnz = NEQ(bits, 0);
   lookup_Gwin(&T, bits);
   U = Q;
   p256_add_mixed(&U, &T);
   br_ccopy(bnz & qz, &Q, &T, sizeof Q);
   br_ccopy(bnz & ~qz, &Q, &U, sizeof Q);
   qz &= ~bnz;
   bx <<= 4;
  }
 }
 *P = Q;
}
static const unsigned char P256_G_ec_p256_m31[] = {
 0x04, 0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8,
 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2, 0x77, 0x03, 0x7D,
 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8,
 0x98, 0xC2, 0x96, 0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F,
 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16, 0x2B,
 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40,
 0x68, 0x37, 0xBF, 0x51, 0xF5
};
static const unsigned char P256_N_ec_p256_m31[] = {
 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF,
 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD,
 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
 0x25, 0x51
};
const unsigned char *
ec_p_256_m31_api_generator(int curve, size_t *len)
{
 (void)curve;
 *len = sizeof P256_G_ec_p256_m31;
 return P256_G_ec_p256_m31;
}
const unsigned char *
ec_p_256_m31_api_order(int curve, size_t *len)
{
 (void)curve;
 *len = sizeof P256_N_ec_p256_m31;
 return P256_N_ec_p256_m31;
}
size_t
ec_p_256_m31_api_xoff(int curve, size_t *len)
{
 (void)curve;
 *len = 32;
 return 1;
}
uint32_t
ec_p_256_m31_api_mul(unsigned char *G, size_t Glen,
 const unsigned char *x, size_t xlen, int curve)
{
 uint32_t r;
 p256_jacobian P;
 (void)curve;
 if (Glen != 65) {
  return 0;
 }
 r = p256_decode(&P, G, Glen);
 p256_mul(&P, x, xlen);
 p256_to_affine(&P);
 p256_encode(G, &P);
 return r;
}
size_t
ec_p_256_m31_api_mulgen(unsigned char *R,
 const unsigned char *x, size_t xlen, int curve)
{
 p256_jacobian P;
 (void)curve;
 p256_mulgen(&P, x, xlen);
 p256_to_affine(&P);
 p256_encode(R, &P);
 return 65;
}
const br_ec_impl br_ec_p256_m31 = {
 (uint32_t)0x00800000,
 &ec_p_256_m31_api_generator,
 &ec_p_256_m31_api_order,
 &ec_p_256_m31_api_xoff,
 &ec_p_256_m31_api_mul,
 &ec_p_256_m31_api_mulgen,
 0
};
static const uint32_t P256_P[] = {
 0x00000108,
 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x00000007,
 0x00000000, 0x00000000, 0x00000040, 0x7FFFFF80,
 0x000000FF
};
static const uint32_t P256_R2[] = {
 0x00000108,
 0x00014000, 0x00018000, 0x00000000, 0x7FF40000,
 0x7FEFFFFF, 0x7FF7FFFF, 0x7FAFFFFF, 0x005FFFFF,
 0x00000000
};
static const uint32_t P256_B_ec_prime_i31[] = {
 0x00000108,
 0x6FEE1803, 0x6229C4BD, 0x21B139BE, 0x327150AA,
 0x3567802E, 0x3F7212ED, 0x012E4355, 0x782DD38D,
 0x0000000E
};
static const uint32_t P384_P[] = {
 0x0000018C,
 0x7FFFFFFF, 0x00000001, 0x00000000, 0x7FFFFFF8,
 0x7FFFFFEF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF,
 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF,
 0x00000FFF
};
static const uint32_t P384_R2[] = {
 0x0000018C,
 0x00000000, 0x00000080, 0x7FFFFE00, 0x000001FF,
 0x00000800, 0x00000000, 0x7FFFE000, 0x00001FFF,
 0x00008000, 0x00008000, 0x00000000, 0x00000000,
 0x00000000
};
static const uint32_t P384_B[] = {
 0x0000018C,
 0x6E666840, 0x070D0392, 0x5D810231, 0x7651D50C,
 0x17E218D6, 0x1B192002, 0x44EFE441, 0x3A524E2B,
 0x2719BA5F, 0x41F02209, 0x36C5643E, 0x5813EFFE,
 0x000008A5
};
static const uint32_t P521_P[] = {
 0x00000219,
 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF,
 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF,
 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF,
 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF,
 0x01FFFFFF
};
static const uint32_t P521_R2[] = {
 0x00000219,
 0x00001000, 0x00000000, 0x00000000, 0x00000000,
 0x00000000, 0x00000000, 0x00000000, 0x00000000,
 0x00000000, 0x00000000, 0x00000000, 0x00000000,
 0x00000000, 0x00000000, 0x00000000, 0x00000000,
 0x00000000
};
static const uint32_t P521_B[] = {
 0x00000219,
 0x540FC00A, 0x228FEA35, 0x2C34F1EF, 0x67BF107A,
 0x46FC1CD5, 0x1605E9DD, 0x6937B165, 0x272A3D8F,
 0x42785586, 0x44C8C778, 0x15F3B8B4, 0x64B73366,
 0x03BA8B69, 0x0D05B42A, 0x21F929A2, 0x2C31C393,
 0x00654FAE
};
typedef struct {
 const uint32_t *p;
 const uint32_t *b;
 const uint32_t *R2;
 uint32_t p0i;
 size_t point_len;
} curve_params;
static inline const curve_params *
id_to_curve(int curve)
{
 static const curve_params pp[] = {
  { P256_P, P256_B_ec_prime_i31, P256_R2, 0x00000001, 65 },
  { P384_P, P384_B, P384_R2, 0x00000001, 97 },
  { P521_P, P521_B, P521_R2, 0x00000001, 133 }
 };
 return &pp[curve - 23];
}
typedef struct {
 uint32_t c[3][((528 + 61) / 31)];
} jacobian;
static const uint16_t code_double[] = {
 (0x3000 + ((6) << 8) + ((2) << 4) + (2)),
 (0x0000 + ((7) << 8) + ((0) << 4)),
 (0x2000 + ((7) << 8) + ((6) << 4)),
 (0x1000 + ((6) << 8) + ((0) << 4)),
 (0x3000 + ((8) << 8) + ((6) << 4) + (7)),
 (0x0000 + ((6) << 8) + ((8) << 4)),
 (0x1000 + ((6) << 8) + ((8) << 4)),
 (0x1000 + ((6) << 8) + ((8) << 4)),
 (0x3000 + ((8) << 8) + ((1) << 4) + (1)),
 (0x1000 + ((8) << 8) + ((8) << 4)),
 (0x3000 + ((7) << 8) + ((0) << 4) + (8)),
 (0x1000 + ((7) << 8) + ((7) << 4)),
 (0x3000 + ((0) << 8) + ((6) << 4) + (6)),
 (0x2000 + ((0) << 8) + ((7) << 4)),
 (0x2000 + ((0) << 8) + ((7) << 4)),
 (0x3000 + ((9) << 8) + ((1) << 4) + (2)),
 (0x0000 + ((2) << 8) + ((9) << 4)),
 (0x1000 + ((2) << 8) + ((9) << 4)),
 (0x2000 + ((7) << 8) + ((0) << 4)),
 (0x3000 + ((1) << 8) + ((6) << 4) + (7)),
 (0x3000 + ((9) << 8) + ((8) << 4) + (8)),
 (0x2000 + ((1) << 8) + ((9) << 4)),
 (0x2000 + ((1) << 8) + ((9) << 4)),
 0
};
static const uint16_t code_add[] = {
 (0x3000 + ((8) << 8) + ((5) << 4) + (5)),
 (0x3000 + ((6) << 8) + ((0) << 4) + (8)),
 (0x3000 + ((9) << 8) + ((5) << 4) + (8)),
 (0x3000 + ((8) << 8) + ((1) << 4) + (9)),
 (0x3000 + ((9) << 8) + ((2) << 4) + (2)),
 (0x3000 + ((7) << 8) + ((3) << 4) + (9)),
 (0x3000 + ((10) << 8) + ((2) << 4) + (9)),
 (0x3000 + ((9) << 8) + ((4) << 4) + (10)),
 (0x2000 + ((7) << 8) + ((6) << 4)),
 (0x2000 + ((9) << 8) + ((8) << 4)),
 (0x5000 + ((9) << 8)),
 (0x3000 + ((12) << 8) + ((7) << 4) + (7)),
 (0x3000 + ((11) << 8) + ((6) << 4) + (12)),
 (0x3000 + ((10) << 8) + ((12) << 4) + (7)),
 (0x3000 + ((0) << 8) + ((9) << 4) + (9)),
 (0x2000 + ((0) << 8) + ((10) << 4)),
 (0x2000 + ((0) << 8) + ((11) << 4)),
 (0x2000 + ((0) << 8) + ((11) << 4)),
 (0x2000 + ((11) << 8) + ((0) << 4)),
 (0x3000 + ((1) << 8) + ((9) << 4) + (11)),
 (0x3000 + ((6) << 8) + ((10) << 4) + (8)),
 (0x2000 + ((1) << 8) + ((6) << 4)),
 (0x3000 + ((6) << 8) + ((2) << 4) + (5)),
 (0x3000 + ((2) << 8) + ((6) << 4) + (7)),
 0
};
static const uint16_t code_check[] = {
 (0x3000 + ((6) << 8) + ((0) << 4) + (3)),
 (0x3000 + ((7) << 8) + ((1) << 4) + (3)),
 (0x0000 + ((0) << 8) + ((6) << 4)),
 (0x0000 + ((1) << 8) + ((7) << 4)),
 (0x3000 + ((7) << 8) + ((0) << 4) + (0)),
 (0x3000 + ((6) << 8) + ((0) << 4) + (7)),
 (0x2000 + ((6) << 8) + ((0) << 4)),
 (0x2000 + ((6) << 8) + ((0) << 4)),
 (0x2000 + ((6) << 8) + ((0) << 4)),
 (0x1000 + ((6) << 8) + ((4) << 4)),
 (0x3000 + ((7) << 8) + ((1) << 4) + (1)),
 (0x2000 + ((6) << 8) + ((7) << 4)),
 (0x5000 + ((6) << 8)),
 (0x3000 + ((2) << 8) + ((3) << 4) + (5)),
 0
};
static const uint16_t code_affine[] = {
 (0x0000 + ((6) << 8) + ((2) << 4)),
 (0x3000 + ((7) << 8) + ((2) << 4) + (2)),
 (0x3000 + ((8) << 8) + ((2) << 4) + (7)),
 (0x3000 + ((7) << 8) + ((8) << 4) + (5)),
 (0x4000 + ((7) << 8) + ((8) << 4) + (9)),
 (0x0000 + ((8) << 8) + ((1) << 4)),
 (0x3000 + ((1) << 8) + ((7) << 4) + (8)),
 (0x3000 + ((8) << 8) + ((7) << 4) + (6)),
 (0x0000 + ((7) << 8) + ((0) << 4)),
 (0x3000 + ((0) << 8) + ((7) << 4) + (8)),
 0
};
static uint32_t
run_code(jacobian *P1, const jacobian *P2,
 const curve_params *cc, const uint16_t *code)
{
 uint32_t r;
 uint32_t t[13][((528 + 61) / 31)];
 size_t u;
 r = 1;
 memcpy(t[0], P1->c, 3 * ((528 + 61) / 31) * sizeof(uint32_t));
 memcpy(t[3], P2->c, 3 * ((528 + 61) / 31) * sizeof(uint32_t));
 for (u = 0;; u ++) {
  unsigned op, d, a, b;
  op = code[u];
  if (op == 0) {
   break;
  }
  d = (op >> 8) & 0x0F;
  a = (op >> 4) & 0x0F;
  b = op & 0x0F;
  op >>= 12;
  switch (op) {
   uint32_t ctl;
   size_t plen;
   unsigned char tp[(528 + 7) >> 3];
  case 0:
   memcpy(t[d], t[a], ((528 + 61) / 31) * sizeof(uint32_t));
   break;
  case 1:
   ctl = br_i31_add(t[d], t[a], 1);
   ctl |= NOT(br_i31_sub(t[d], cc->p, 0));
   br_i31_sub(t[d], cc->p, ctl);
   break;
  case 2:
   br_i31_add(t[d], cc->p, br_i31_sub(t[d], t[a], 1));
   break;
  case 3:
   br_i31_montymul(t[d], t[a], t[b], cc->p, cc->p0i);
   break;
  case 4:
   plen = (cc->p[0] - (cc->p[0] >> 5) + 7) >> 3;
   br_i31_encode(tp, plen, cc->p);
   tp[plen - 1] -= 2;
   br_i31_modpow(t[d], tp, plen,
    cc->p, cc->p0i, t[a], t[b]);
   break;
  default:
   r &= ~br_i31_iszero(t[d]);
   break;
  }
 }
 memcpy(P1->c, t[0], 3 * ((528 + 61) / 31) * sizeof(uint32_t));
 return r;
}
static void
set_one(uint32_t *x, const uint32_t *p)
{
 size_t plen;
 plen = (p[0] + 63) >> 5;
 memset(x, 0, plen * sizeof *x);
 x[0] = p[0];
 x[1] = 0x00000001;
}
static void
point_zero(jacobian *P, const curve_params *cc)
{
 memset(P, 0, sizeof *P);
 P->c[0][0] = P->c[1][0] = P->c[2][0] = cc->p[0];
}
static inline void
point_double(jacobian *P, const curve_params *cc)
{
 run_code(P, P, cc, code_double);
}
static inline uint32_t
point_add(jacobian *P1, const jacobian *P2, const curve_params *cc)
{
 return run_code(P1, P2, cc, code_add);
}
static void
point_mul(jacobian *P, const unsigned char *x, size_t xlen,
 const curve_params *cc)
{
 uint32_t qz;
 jacobian P2, P3, Q, T, U;
 memcpy(&P2, P, sizeof P2);
 point_double(&P2, cc);
 memcpy(&P3, P, sizeof P3);
 point_add(&P3, &P2, cc);
 point_zero(&Q, cc);
 qz = 1;
 while (xlen -- > 0) {
  int k;
  for (k = 6; k >= 0; k -= 2) {
   uint32_t bits;
   uint32_t bnz;
   point_double(&Q, cc);
   point_double(&Q, cc);
   memcpy(&T, P, sizeof T);
   memcpy(&U, &Q, sizeof U);
   bits = (*x >> k) & (uint32_t)3;
   bnz = NEQ(bits, 0);
   br_ccopy(EQ(bits, 2), &T, &P2, sizeof T);
   br_ccopy(EQ(bits, 3), &T, &P3, sizeof T);
   point_add(&U, &T, cc);
   br_ccopy(bnz & qz, &Q, &T, sizeof Q);
   br_ccopy(bnz & ~qz, &Q, &U, sizeof Q);
   qz &= ~bnz;
  }
  x ++;
 }
 memcpy(P, &Q, sizeof Q);
}
static uint32_t
point_decode(jacobian *P, const void *src, size_t len, const curve_params *cc)
{
 const unsigned char *buf;
 size_t plen, zlen;
 uint32_t r;
 jacobian Q;
 buf = src;
 point_zero(P, cc);
 plen = (cc->p[0] - (cc->p[0] >> 5) + 7) >> 3;
 if (len != 1 + (plen << 1)) {
  return 0;
 }
 r = br_i31_decode_mod(P->c[0], buf + 1, plen, cc->p);
 r &= br_i31_decode_mod(P->c[1], buf + 1 + plen, plen, cc->p);
 r &= EQ(buf[0], 0x04);
 zlen = ((cc->p[0] + 63) >> 5) * sizeof(uint32_t);
 memcpy(Q.c[0], cc->R2, zlen);
 memcpy(Q.c[1], cc->b, zlen);
 set_one(Q.c[2], cc->p);
 r &= ~run_code(P, &Q, cc, code_check);
 return r;
}
static void
point_encode(void *dst, const jacobian *P, const curve_params *cc)
{
 unsigned char *buf;
 uint32_t xbl;
 size_t plen;
 jacobian Q, T;
 buf = dst;
 xbl = cc->p[0];
 xbl -= (xbl >> 5);
 plen = (xbl + 7) >> 3;
 buf[0] = 0x04;
 memcpy(&Q, P, sizeof *P);
 set_one(T.c[2], cc->p);
 run_code(&Q, &T, cc, code_affine);
 br_i31_encode(buf + 1, plen, Q.c[0]);
 br_i31_encode(buf + 1 + plen, plen, Q.c[1]);
}
static const br_ec_curve_def *
id_to_curve_def(int curve)
{
 switch (curve) {
 case 23:
  return &br_secp256r1;
 case 24:
  return &br_secp384r1;
 case 25:
  return &br_secp521r1;
 }
 return ((void*)0);
}
const unsigned char *
ec_prime_i31_api_generator(int curve, size_t *len)
{
 const br_ec_curve_def *cd;
 cd = id_to_curve_def(curve);
 *len = cd->generator_len;
 return cd->generator;
}
const unsigned char *
ec_prime_i31_api_order(int curve, size_t *len)
{
 const br_ec_curve_def *cd;
 cd = id_to_curve_def(curve);
 *len = cd->order_len;
 return cd->order;
}
size_t
ec_prime_i31_api_xoff(int curve, size_t *len)
{
 ec_prime_i31_api_generator(curve, len);
 *len >>= 1;
 return 1;
}
uint32_t
ec_prime_i31_api_mul(unsigned char *G, size_t Glen,
 const unsigned char *x, size_t xlen, int curve)
{
 uint32_t r;
 const curve_params *cc;
 jacobian P;
 cc = id_to_curve(curve);
 if (Glen != cc->point_len) {
  return 0;
 }
 r = point_decode(&P, G, Glen, cc);
 point_mul(&P, x, xlen, cc);
 point_encode(G, &P, cc);
 return r;
}
size_t
ec_prime_i31_api_mulgen(unsigned char *R,
 const unsigned char *x, size_t xlen, int curve)
{
 const unsigned char *G;
 size_t Glen;
 G = ec_prime_i31_api_generator(curve, &Glen);
 memcpy(R, G, Glen);
 ec_prime_i31_api_mul(R, Glen, x, xlen, curve);
 return Glen;
}
const br_ec_impl br_ec_prime_i31 = {
 (uint32_t)0x03800000,
 &ec_prime_i31_api_generator,
 &ec_prime_i31_api_order,
 &ec_prime_i31_api_xoff,
 &ec_prime_i31_api_mul,
 &ec_prime_i31_api_mulgen,
 0
};
static const unsigned char P256_N[] = {
 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
};
static const unsigned char P256_G[] = {
 0x04, 0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42,
 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40,
 0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33,
 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2,
 0x96, 0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F,
 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E,
 0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E,
 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51,
 0xF5
};
const br_ec_curve_def br_secp256r1 = {
 23,
 P256_N, sizeof P256_N,
 P256_G, sizeof P256_G
};
static const unsigned char P384_N[] = {
 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
 0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A,
 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73
};
static const unsigned char P384_G[] = {
 0x04, 0xAA, 0x87, 0xCA, 0x22, 0xBE, 0x8B, 0x05,
 0x37, 0x8E, 0xB1, 0xC7, 0x1E, 0xF3, 0x20, 0xAD,
 0x74, 0x6E, 0x1D, 0x3B, 0x62, 0x8B, 0xA7, 0x9B,
 0x98, 0x59, 0xF7, 0x41, 0xE0, 0x82, 0x54, 0x2A,
 0x38, 0x55, 0x02, 0xF2, 0x5D, 0xBF, 0x55, 0x29,
 0x6C, 0x3A, 0x54, 0x5E, 0x38, 0x72, 0x76, 0x0A,
 0xB7, 0x36, 0x17, 0xDE, 0x4A, 0x96, 0x26, 0x2C,
 0x6F, 0x5D, 0x9E, 0x98, 0xBF, 0x92, 0x92, 0xDC,
 0x29, 0xF8, 0xF4, 0x1D, 0xBD, 0x28, 0x9A, 0x14,
 0x7C, 0xE9, 0xDA, 0x31, 0x13, 0xB5, 0xF0, 0xB8,
 0xC0, 0x0A, 0x60, 0xB1, 0xCE, 0x1D, 0x7E, 0x81,
 0x9D, 0x7A, 0x43, 0x1D, 0x7C, 0x90, 0xEA, 0x0E,
 0x5F
};
const br_ec_curve_def br_secp384r1 = {
 24,
 P384_N, sizeof P384_N,
 P384_G, sizeof P384_G
};
static const unsigned char P521_N[] = {
 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
 0xFF, 0xFA, 0x51, 0x86, 0x87, 0x83, 0xBF, 0x2F,
 0x96, 0x6B, 0x7F, 0xCC, 0x01, 0x48, 0xF7, 0x09,
 0xA5, 0xD0, 0x3B, 0xB5, 0xC9, 0xB8, 0x89, 0x9C,
 0x47, 0xAE, 0xBB, 0x6F, 0xB7, 0x1E, 0x91, 0x38,
 0x64, 0x09
};
static const unsigned char P521_G[] = {
 0x04, 0x00, 0xC6, 0x85, 0x8E, 0x06, 0xB7, 0x04,
 0x04, 0xE9, 0xCD, 0x9E, 0x3E, 0xCB, 0x66, 0x23,
 0x95, 0xB4, 0x42, 0x9C, 0x64, 0x81, 0x39, 0x05,
 0x3F, 0xB5, 0x21, 0xF8, 0x28, 0xAF, 0x60, 0x6B,
 0x4D, 0x3D, 0xBA, 0xA1, 0x4B, 0x5E, 0x77, 0xEF,
 0xE7, 0x59, 0x28, 0xFE, 0x1D, 0xC1, 0x27, 0xA2,
 0xFF, 0xA8, 0xDE, 0x33, 0x48, 0xB3, 0xC1, 0x85,
 0x6A, 0x42, 0x9B, 0xF9, 0x7E, 0x7E, 0x31, 0xC2,
 0xE5, 0xBD, 0x66, 0x01, 0x18, 0x39, 0x29, 0x6A,
 0x78, 0x9A, 0x3B, 0xC0, 0x04, 0x5C, 0x8A, 0x5F,
 0xB4, 0x2C, 0x7D, 0x1B, 0xD9, 0x98, 0xF5, 0x44,
 0x49, 0x57, 0x9B, 0x44, 0x68, 0x17, 0xAF, 0xBD,
 0x17, 0x27, 0x3E, 0x66, 0x2C, 0x97, 0xEE, 0x72,
 0x99, 0x5E, 0xF4, 0x26, 0x40, 0xC5, 0x50, 0xB9,
 0x01, 0x3F, 0xAD, 0x07, 0x61, 0x35, 0x3C, 0x70,
 0x86, 0xA2, 0x72, 0xC2, 0x40, 0x88, 0xBE, 0x94,
 0x76, 0x9F, 0xD1, 0x66, 0x50
};
const br_ec_curve_def br_secp521r1 = {
 25,
 P521_N, sizeof P521_N,
 P521_G, sizeof P521_G
};
size_t
br_ecdsa_asn1_to_raw(void *sig, size_t sig_len)
{
 unsigned char *buf, *r, *s;
 size_t zlen, rlen, slen, off;
 unsigned char tmp[254];
 buf = sig;
 if (sig_len < 8) {
  return 0;
 }
 if (buf[0] != 0x30) {
  return 0;
 }
 zlen = buf[1];
 if (zlen > 0x80) {
  if (zlen != 0x81) {
   return 0;
  }
  zlen = buf[2];
  if (zlen != sig_len - 3) {
   return 0;
  }
  off = 3;
 } else {
  if (zlen != sig_len - 2) {
   return 0;
  }
  off = 2;
 }
 if (buf[off ++] != 0x02) {
  return 0;
 }
 rlen = buf[off ++];
 if (rlen >= 0x80) {
  return 0;
 }
 r = buf + off;
 off += rlen;
 if (off + 2 > sig_len) {
  return 0;
 }
 if (buf[off ++] != 0x02) {
  return 0;
 }
 slen = buf[off ++];
 if (slen >= 0x80 || slen != sig_len - off) {
  return 0;
 }
 s = buf + off;
 while (rlen > 0 && *r == 0) {
  rlen --;
  r ++;
 }
 while (slen > 0 && *s == 0) {
  slen --;
  s ++;
 }
 zlen = rlen > slen ? rlen : slen;
 sig_len = zlen << 1;
 memset(tmp, 0, sig_len);
 memcpy(tmp + zlen - rlen, r, rlen);
 memcpy(tmp + sig_len - slen, s, slen);
 memcpy(sig, tmp, sig_len);
 return sig_len;
}
void
br_ecdsa_i31_bits2int(uint32_t *x,
 const void *src, size_t len, uint32_t ebitlen)
{
 uint32_t bitlen, hbitlen;
 int sc;
 bitlen = ebitlen - (ebitlen >> 5);
 hbitlen = (uint32_t)len << 3;
 if (hbitlen > bitlen) {
  len = (bitlen + 7) >> 3;
  sc = (int)((hbitlen - bitlen) & 7);
 } else {
  sc = 0;
 }
 br_i31_zero(x, ebitlen);
 br_i31_decode(x, src, len);
 br_i31_rshift(x, sc);
 x[0] = ebitlen;
}
uint32_t
br_ecdsa_i31_vrfy_asn1(const br_ec_impl *impl,
 const void *hash, size_t hash_len,
 const br_ec_public_key *pk,
 const void *sig, size_t sig_len)
{
 unsigned char rsig[(((528 + 7) >> 3) << 2) + 24];
 if (sig_len > ((sizeof rsig) >> 1)) {
  return 0;
 }
 memcpy(rsig, sig, sig_len);
 sig_len = br_ecdsa_asn1_to_raw(rsig, sig_len);
 return br_ecdsa_i31_vrfy_raw(impl, hash, hash_len, pk, rsig, sig_len);
}
uint32_t
br_ecdsa_i31_vrfy_raw(const br_ec_impl *impl,
 const void *hash, size_t hash_len,
 const br_ec_public_key *pk,
 const void *sig, size_t sig_len)
{
 const br_ec_curve_def *cd;
 uint32_t n[((528 + 61) / 31)], r[((528 + 61) / 31)], s[((528 + 61) / 31)], t1[((528 + 61) / 31)], t2[((528 + 61) / 31)];
 unsigned char tx[(528 + 7) >> 3];
 unsigned char ty[(528 + 7) >> 3];
 unsigned char eU[(1 + (((528 + 7) >> 3) << 1))];
 size_t nlen, rlen, ulen;
 uint32_t n0i, res;
 if (((impl->supported_curves >> pk->curve) & 1) == 0) {
  return 0;
 }
 switch (pk->curve) {
 case 23:
  cd = &br_secp256r1;
  break;
 case 24:
  cd = &br_secp384r1;
  break;
 case 25:
  cd = &br_secp521r1;
  break;
 default:
  return 0;
 }
 if (sig_len & 1) {
  return 0;
 }
 rlen = sig_len >> 1;
 if (pk->qlen != cd->generator_len) {
  return 0;
 }
 nlen = cd->order_len;
 br_i31_decode(n, cd->order, nlen);
 n0i = br_i31_ninv31(n[1]);
 if (!br_i31_decode_mod(r, sig, rlen, n)) {
  return 0;
 }
 if (!br_i31_decode_mod(s, (const unsigned char *)sig + rlen, rlen, n)) {
  return 0;
 }
 if (br_i31_iszero(s)) {
  return 0;
 }
 br_i31_from_monty(s, n, n0i);
 memcpy(tx, cd->order, nlen);
 tx[nlen - 1] -= 2;
 br_i31_modpow(s, tx, nlen, n, n0i, t1, t2);
 br_ecdsa_i31_bits2int(t1, hash, hash_len, n[0]);
 br_i31_sub(t1, n, br_i31_sub(t1, n, 0) ^ 1);
 br_i31_montymul(t2, t1, s, n, n0i);
 br_i31_encode(ty, nlen, t2);
 br_i31_montymul(t1, r, s, n, n0i);
 br_i31_encode(tx, nlen, t1);
 ulen = cd->generator_len;
 memcpy(eU, pk->q, ulen);
 res = generic_muladd(impl->muladd, eU, ((void*)0), ulen,
  tx, nlen, ty, nlen, cd->curve);
 br_i31_zero(t1, n[0]);
 br_i31_decode(t1, &eU[1], ulen >> 1);
 t1[0] = n[0];
 br_i31_sub(t1, n, br_i31_sub(t1, n, 0) ^ 1);
 res &= ~br_i31_sub(t1, r, 1);
 res &= br_i31_iszero(t1);
 return res;
}
static inline uint64_t
bmul64(uint64_t x, uint64_t y)
{
 uint64_t x0, x1, x2, x3;
 uint64_t y0, y1, y2, y3;
 uint64_t z0, z1, z2, z3;
 x0 = x & (uint64_t)0x1111111111111111;
 x1 = x & (uint64_t)0x2222222222222222;
 x2 = x & (uint64_t)0x4444444444444444;
 x3 = x & (uint64_t)0x8888888888888888;
 y0 = y & (uint64_t)0x1111111111111111;
 y1 = y & (uint64_t)0x2222222222222222;
 y2 = y & (uint64_t)0x4444444444444444;
 y3 = y & (uint64_t)0x8888888888888888;
 z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
 z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
 z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
 z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
 z0 &= (uint64_t)0x1111111111111111;
 z1 &= (uint64_t)0x2222222222222222;
 z2 &= (uint64_t)0x4444444444444444;
 z3 &= (uint64_t)0x8888888888888888;
 return z0 | z1 | z2 | z3;
}
static uint64_t
rev64(uint64_t x)
{
 do { x = ((x & (uint64_t)(0x5555555555555555)) << (1)) | ((x >> (1)) & (uint64_t)(0x5555555555555555)); } while (0);
 do { x = ((x & (uint64_t)(0x3333333333333333)) << (2)) | ((x >> (2)) & (uint64_t)(0x3333333333333333)); } while (0);
 do { x = ((x & (uint64_t)(0x0F0F0F0F0F0F0F0F)) << (4)) | ((x >> (4)) & (uint64_t)(0x0F0F0F0F0F0F0F0F)); } while (0);
 do { x = ((x & (uint64_t)(0x00FF00FF00FF00FF)) << (8)) | ((x >> (8)) & (uint64_t)(0x00FF00FF00FF00FF)); } while (0);
 do { x = ((x & (uint64_t)(0x0000FFFF0000FFFF)) << (16)) | ((x >> (16)) & (uint64_t)(0x0000FFFF0000FFFF)); } while (0);
 return (x << 32) | (x >> 32);
}
void
br_ghash_ctmul64(void *y, const void *h, const void *data, size_t len)
{
 const unsigned char *buf, *hb;
 unsigned char *yb;
 uint64_t y0, y1;
 uint64_t h0, h1, h2, h0r, h1r, h2r;
 buf = data;
 yb = y;
 hb = h;
 y1 = br_dec64be(yb);
 y0 = br_dec64be(yb + 8);
 h1 = br_dec64be(hb);
 h0 = br_dec64be(hb + 8);
 h0r = rev64(h0);
 h1r = rev64(h1);
 h2 = h0 ^ h1;
 h2r = h0r ^ h1r;
 while (len > 0) {
  const unsigned char *src;
  unsigned char tmp[16];
  uint64_t y0r, y1r, y2, y2r;
  uint64_t z0, z1, z2, z0h, z1h, z2h;
  uint64_t v0, v1, v2, v3;
  if (len >= 16) {
   src = buf;
   buf += 16;
   len -= 16;
  } else {
   memcpy(tmp, buf, len);
   memset(tmp + len, 0, (sizeof tmp) - len);
   src = tmp;
   len = 0;
  }
  y1 ^= br_dec64be(src);
  y0 ^= br_dec64be(src + 8);
  y0r = rev64(y0);
  y1r = rev64(y1);
  y2 = y0 ^ y1;
  y2r = y0r ^ y1r;
  z0 = bmul64(y0, h0);
  z1 = bmul64(y1, h1);
  z2 = bmul64(y2, h2);
  z0h = bmul64(y0r, h0r);
  z1h = bmul64(y1r, h1r);
  z2h = bmul64(y2r, h2r);
  z2 ^= z0 ^ z1;
  z2h ^= z0h ^ z1h;
  z0h = rev64(z0h) >> 1;
  z1h = rev64(z1h) >> 1;
  z2h = rev64(z2h) >> 1;
  v0 = z0;
  v1 = z0h ^ z2;
  v2 = z1 ^ z2h;
  v3 = z1h;
  v3 = (v3 << 1) | (v2 >> 63);
  v2 = (v2 << 1) | (v1 >> 63);
  v1 = (v1 << 1) | (v0 >> 63);
  v0 = (v0 << 1);
  v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
  v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
  v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
  v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
  y0 = v2;
  y1 = v3;
 }
 br_enc64be(yb, y1);
 br_enc64be(yb + 8, y0);
}
const uint32_t br_md5_IV[4] = {
 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
};
static const uint32_t K_md5[64] = {
 0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE,
 0xF57C0FAF, 0x4787C62A, 0xA8304613, 0xFD469501,
 0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE,
 0x6B901122, 0xFD987193, 0xA679438E, 0x49B40821,
 0xF61E2562, 0xC040B340, 0x265E5A51, 0xE9B6C7AA,
 0xD62F105D, 0x02441453, 0xD8A1E681, 0xE7D3FBC8,
 0x21E1CDE6, 0xC33707D6, 0xF4D50D87, 0x455A14ED,
 0xA9E3E905, 0xFCEFA3F8, 0x676F02D9, 0x8D2A4C8A,
 0xFFFA3942, 0x8771F681, 0x6D9D6122, 0xFDE5380C,
 0xA4BEEA44, 0x4BDECFA9, 0xF6BB4B60, 0xBEBFBC70,
 0x289B7EC6, 0xEAA127FA, 0xD4EF3085, 0x04881D05,
 0xD9D4D039, 0xE6DB99E5, 0x1FA27CF8, 0xC4AC5665,
 0xF4292244, 0x432AFF97, 0xAB9423A7, 0xFC93A039,
 0x655B59C3, 0x8F0CCC92, 0xFFEFF47D, 0x85845DD1,
 0x6FA87E4F, 0xFE2CE6E0, 0xA3014314, 0x4E0811A1,
 0xF7537E82, 0xBD3AF235, 0x2AD7D2BB, 0xEB86D391
};
static const unsigned char MP[48] = {
 1, 6, 11, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12,
 5, 8, 11, 14, 1, 4, 7, 10, 13, 0, 3, 6, 9, 12, 15, 2,
 0, 7, 14, 5, 12, 3, 10, 1, 8, 15, 6, 13, 4, 11, 2, 9
};
void
br_md5_round(const unsigned char *buf, uint32_t *val)
{
 uint32_t m[16];
 uint32_t a, b, c, d;
 int i;
 a = val[0];
 b = val[1];
 c = val[2];
 d = val[3];
 br_range_dec32le(m, 16, buf);
 for (i = 0; i < 16; i += 4) {
  a = b + (((a + ((((c) ^ (d)) & (b)) ^ (d)) + m[i + 0] + K_md5[i + 0]) << (7)) | ((a + ((((c) ^ (d)) & (b)) ^ (d)) + m[i + 0] + K_md5[i + 0]) >> (32 - (7))));
  d = a + (((d + ((((b) ^ (c)) & (a)) ^ (c)) + m[i + 1] + K_md5[i + 1]) << (12)) | ((d + ((((b) ^ (c)) & (a)) ^ (c)) + m[i + 1] + K_md5[i + 1]) >> (32 - (12))));
  c = d + (((c + ((((a) ^ (b)) & (d)) ^ (b)) + m[i + 2] + K_md5[i + 2]) << (17)) | ((c + ((((a) ^ (b)) & (d)) ^ (b)) + m[i + 2] + K_md5[i + 2]) >> (32 - (17))));
  b = c + (((b + ((((d) ^ (a)) & (c)) ^ (a)) + m[i + 3] + K_md5[i + 3]) << (22)) | ((b + ((((d) ^ (a)) & (c)) ^ (a)) + m[i + 3] + K_md5[i + 3]) >> (32 - (22))));
 }
 for (i = 16; i < 32; i += 4) {
  a = b + (((a + ((((c) ^ (b)) & (d)) ^ (c)) + m[MP[i - 16]] + K_md5[i + 0]) << (5)) | ((a + ((((c) ^ (b)) & (d)) ^ (c)) + m[MP[i - 16]] + K_md5[i + 0]) >> (32 - (5))));
  d = a + (((d + ((((b) ^ (a)) & (c)) ^ (b)) + m[MP[i - 15]] + K_md5[i + 1]) << (9)) | ((d + ((((b) ^ (a)) & (c)) ^ (b)) + m[MP[i - 15]] + K_md5[i + 1]) >> (32 - (9))));
  c = d + (((c + ((((a) ^ (d)) & (b)) ^ (a)) + m[MP[i - 14]] + K_md5[i + 2]) << (14)) | ((c + ((((a) ^ (d)) & (b)) ^ (a)) + m[MP[i - 14]] + K_md5[i + 2]) >> (32 - (14))));
  b = c + (((b + ((((d) ^ (c)) & (a)) ^ (d)) + m[MP[i - 13]] + K_md5[i + 3]) << (20)) | ((b + ((((d) ^ (c)) & (a)) ^ (d)) + m[MP[i - 13]] + K_md5[i + 3]) >> (32 - (20))));
 }
 for (i = 32; i < 48; i += 4) {
  a = b + (((a + ((b) ^ (c) ^ (d)) + m[MP[i - 16]] + K_md5[i + 0]) << (4)) | ((a + ((b) ^ (c) ^ (d)) + m[MP[i - 16]] + K_md5[i + 0]) >> (32 - (4))));
  d = a + (((d + ((a) ^ (b) ^ (c)) + m[MP[i - 15]] + K_md5[i + 1]) << (11)) | ((d + ((a) ^ (b) ^ (c)) + m[MP[i - 15]] + K_md5[i + 1]) >> (32 - (11))));
  c = d + (((c + ((d) ^ (a) ^ (b)) + m[MP[i - 14]] + K_md5[i + 2]) << (16)) | ((c + ((d) ^ (a) ^ (b)) + m[MP[i - 14]] + K_md5[i + 2]) >> (32 - (16))));
  b = c + (((b + ((c) ^ (d) ^ (a)) + m[MP[i - 13]] + K_md5[i + 3]) << (23)) | ((b + ((c) ^ (d) ^ (a)) + m[MP[i - 13]] + K_md5[i + 3]) >> (32 - (23))));
 }
 for (i = 48; i < 64; i += 4) {
  a = b + (((a + ((c) ^ ((b) | ~(d))) + m[MP[i - 16]] + K_md5[i + 0]) << (6)) | ((a + ((c) ^ ((b) | ~(d))) + m[MP[i - 16]] + K_md5[i + 0]) >> (32 - (6))));
  d = a + (((d + ((b) ^ ((a) | ~(c))) + m[MP[i - 15]] + K_md5[i + 1]) << (10)) | ((d + ((b) ^ ((a) | ~(c))) + m[MP[i - 15]] + K_md5[i + 1]) >> (32 - (10))));
  c = d + (((c + ((a) ^ ((d) | ~(b))) + m[MP[i - 14]] + K_md5[i + 2]) << (15)) | ((c + ((a) ^ ((d) | ~(b))) + m[MP[i - 14]] + K_md5[i + 2]) >> (32 - (15))));
  b = c + (((b + ((d) ^ ((c) | ~(a))) + m[MP[i - 13]] + K_md5[i + 3]) << (21)) | ((b + ((d) ^ ((c) | ~(a))) + m[MP[i - 13]] + K_md5[i + 3]) >> (32 - (21))));
 }
 val[0] += a;
 val[1] += b;
 val[2] += c;
 val[3] += d;
}
void
br_md5_init(br_md5_context *cc)
{
 cc->vtable = &br_md5_vtable;
 memcpy(cc->val, br_md5_IV, sizeof cc->val);
 cc->count = 0;
}
void
br_md5_update(br_md5_context *cc, const void *data, size_t len)
{
 const unsigned char *buf;
 size_t ptr;
 buf = data;
 ptr = (size_t)cc->count & 63;
 while (len > 0) {
  size_t clen;
  clen = 64 - ptr;
  if (clen > len) {
   clen = len;
  }
  memcpy(cc->buf + ptr, buf, clen);
  ptr += clen;
  buf += clen;
  len -= clen;
  cc->count += (uint64_t)clen;
  if (ptr == 64) {
   br_md5_round(cc->buf, cc->val);
   ptr = 0;
  }
 }
}
void
br_md5_out(const br_md5_context *cc, void *dst)
{
 unsigned char buf[64];
 uint32_t val[4];
 size_t ptr;
 ptr = (size_t)cc->count & 63;
 memcpy(buf, cc->buf, ptr);
 memcpy(val, cc->val, sizeof val);
 buf[ptr ++] = 0x80;
 if (ptr > 56) {
  memset(buf + ptr, 0, 64 - ptr);
  br_md5_round(buf, val);
  memset(buf, 0, 56);
 } else {
  memset(buf + ptr, 0, 56 - ptr);
 }
 br_enc64le(buf + 56, cc->count << 3);
 br_md5_round(buf, val);
 br_range_enc32le(dst, val, 4);
}
uint64_t
br_md5_state(const br_md5_context *cc, void *dst)
{
 br_range_enc32le(dst, cc->val, 4);
 return cc->count;
}
void
br_md5_set_state(br_md5_context *cc, const void *stb, uint64_t count)
{
 br_range_dec32le(cc->val, 4, stb);
 cc->count = count;
}
const br_hash_class br_md5_vtable = {
 sizeof(br_md5_context),
 ((uint32_t)(1) << 0)
  | ((uint32_t)(16) << 8)
  | ((uint32_t)(16) << 15)
  | ((uint32_t)(6) << 23)
  | ((uint32_t)1 << 28),
 (void (*)(const br_hash_class **))&br_md5_init,
 (void (*)(const br_hash_class **, const void *, size_t))&br_md5_update,
 (void (*)(const br_hash_class *const *, void *))&br_md5_out,
 (uint64_t (*)(const br_hash_class *const *, void *))&br_md5_state,
 (void (*)(const br_hash_class **, const void *, uint64_t))
  &br_md5_set_state
};
typedef union {
 const br_hash_class *vtable;
 br_md5_context md5;
 br_sha1_context sha1;
 br_sha224_context sha224;
 br_sha256_context sha256;
 br_sha384_context sha384;
 br_sha512_context sha512;
} gen_hash_context;
static size_t
get_state_offset(int id)
{
 if (id >= 5) {
  return __builtin_offsetof(br_multihash_context, val_64)
   + ((size_t)(id - 5) * (8 * sizeof(uint64_t)));
 } else {
  unsigned x;
  x = id - 1;
  x = ((x + (x & (x >> 1))) << 2) + (x >> 1);
  return __builtin_offsetof(br_multihash_context, val_32)
   + x * sizeof(uint32_t);
 }
}
void
br_multihash_zero(br_multihash_context *ctx)
{
 memset(ctx, 0, sizeof *ctx);
}
void
br_multihash_init(br_multihash_context *ctx)
{
 int i;
 ctx->count = 0;
 for (i = 1; i <= 6; i ++) {
  const br_hash_class *hc;
  hc = ctx->impl[i - 1];
  if (hc != ((void*)0)) {
   gen_hash_context g;
   generic_hash_init(hc->init, &g.vtable);
   generic_hash_state(hc->state, &g.vtable,
    (unsigned char *)ctx + get_state_offset(i));
  }
 }
}
void
br_multihash_update(br_multihash_context *ctx, const void *data, size_t len)
{
 const unsigned char *buf;
 size_t ptr;
 buf = data;
 ptr = (size_t)ctx->count & 127;
 while (len > 0) {
  size_t clen;
  clen = 128 - ptr;
  if (clen > len) {
   clen = len;
  }
  memcpy(ctx->buf + ptr, buf, clen);
  ptr += clen;
  buf += clen;
  len -= clen;
  ctx->count += (uint64_t)clen;
  if (ptr == 128) {
   int i;
   for (i = 1; i <= 6; i ++) {
    const br_hash_class *hc;
    hc = ctx->impl[i - 1];
    if (hc != ((void*)0)) {
     gen_hash_context g;
     unsigned char *state;
     state = (unsigned char *)ctx
      + get_state_offset(i);
     generic_hash_set_state(hc->set_state, &g.vtable, state, ctx->count - 128);
     generic_hash_update(hc->update, &g.vtable, ctx->buf, 128);
     generic_hash_state(hc->state, &g.vtable, state);
    }
   }
   ptr = 0;
  }
 }
}
size_t
br_multihash_out(const br_multihash_context *ctx, int id, void *dst)
{
 const br_hash_class *hc;
 gen_hash_context g;
 const unsigned char *state;
 hc = ctx->impl[id - 1];
 if (hc == ((void*)0)) {
  return 0;
 }
 state = (const unsigned char *)ctx + get_state_offset(id);
 generic_hash_set_state(hc->set_state, &g.vtable, state, ctx->count & ~(uint64_t)127);
 generic_hash_update(hc->update, &g.vtable, ctx->buf, ctx->count & (uint64_t)127);
 generic_hash_out(hc->out, &g.vtable, dst);
 return (hc->desc >> 8) & 0x7F;
}
const uint32_t br_sha1_IV[5] = {
 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
};
void
br_sha1_round(const unsigned char *buf, uint32_t *val)
{
 uint32_t m[80];
 uint32_t a, b, c, d, e;
 int i;
 a = val[0];
 b = val[1];
 c = val[2];
 d = val[3];
 e = val[4];
 br_range_dec32be(m, 16, buf);
 for (i = 16; i < 80; i ++) {
  uint32_t x = m[i - 3] ^ m[i - 8] ^ m[i - 14] ^ m[i - 16];
  m[i] = (((x) << (1)) | ((x) >> (32 - (1))));
 }
 for (i = 0; i < 20; i += 5) {
  e += (((a) << (5)) | ((a) >> (32 - (5)))) + ((((c) ^ (d)) & (b)) ^ (d)) + ((uint32_t)0x5A827999) + m[i + 0]; b = (((b) << (30)) | ((b) >> (32 - (30))));
  d += (((e) << (5)) | ((e) >> (32 - (5)))) + ((((b) ^ (c)) & (a)) ^ (c)) + ((uint32_t)0x5A827999) + m[i + 1]; a = (((a) << (30)) | ((a) >> (32 - (30))));
  c += (((d) << (5)) | ((d) >> (32 - (5)))) + ((((a) ^ (b)) & (e)) ^ (b)) + ((uint32_t)0x5A827999) + m[i + 2]; e = (((e) << (30)) | ((e) >> (32 - (30))));
  b += (((c) << (5)) | ((c) >> (32 - (5)))) + ((((e) ^ (a)) & (d)) ^ (a)) + ((uint32_t)0x5A827999) + m[i + 3]; d = (((d) << (30)) | ((d) >> (32 - (30))));
  a += (((b) << (5)) | ((b) >> (32 - (5)))) + ((((d) ^ (e)) & (c)) ^ (e)) + ((uint32_t)0x5A827999) + m[i + 4]; c = (((c) << (30)) | ((c) >> (32 - (30))));
 }
 for (i = 20; i < 40; i += 5) {
  e += (((a) << (5)) | ((a) >> (32 - (5)))) + ((b) ^ (c) ^ (d)) + ((uint32_t)0x6ED9EBA1) + m[i + 0]; b = (((b) << (30)) | ((b) >> (32 - (30))));
  d += (((e) << (5)) | ((e) >> (32 - (5)))) + ((a) ^ (b) ^ (c)) + ((uint32_t)0x6ED9EBA1) + m[i + 1]; a = (((a) << (30)) | ((a) >> (32 - (30))));
  c += (((d) << (5)) | ((d) >> (32 - (5)))) + ((e) ^ (a) ^ (b)) + ((uint32_t)0x6ED9EBA1) + m[i + 2]; e = (((e) << (30)) | ((e) >> (32 - (30))));
  b += (((c) << (5)) | ((c) >> (32 - (5)))) + ((d) ^ (e) ^ (a)) + ((uint32_t)0x6ED9EBA1) + m[i + 3]; d = (((d) << (30)) | ((d) >> (32 - (30))));
  a += (((b) << (5)) | ((b) >> (32 - (5)))) + ((c) ^ (d) ^ (e)) + ((uint32_t)0x6ED9EBA1) + m[i + 4]; c = (((c) << (30)) | ((c) >> (32 - (30))));
 }
 for (i = 40; i < 60; i += 5) {
  e += (((a) << (5)) | ((a) >> (32 - (5)))) + (((d) & (c)) | (((d) | (c)) & (b))) + ((uint32_t)0x8F1BBCDC) + m[i + 0]; b = (((b) << (30)) | ((b) >> (32 - (30))));
  d += (((e) << (5)) | ((e) >> (32 - (5)))) + (((c) & (b)) | (((c) | (b)) & (a))) + ((uint32_t)0x8F1BBCDC) + m[i + 1]; a = (((a) << (30)) | ((a) >> (32 - (30))));
  c += (((d) << (5)) | ((d) >> (32 - (5)))) + (((b) & (a)) | (((b) | (a)) & (e))) + ((uint32_t)0x8F1BBCDC) + m[i + 2]; e = (((e) << (30)) | ((e) >> (32 - (30))));
  b += (((c) << (5)) | ((c) >> (32 - (5)))) + (((a) & (e)) | (((a) | (e)) & (d))) + ((uint32_t)0x8F1BBCDC) + m[i + 3]; d = (((d) << (30)) | ((d) >> (32 - (30))));
  a += (((b) << (5)) | ((b) >> (32 - (5)))) + (((e) & (d)) | (((e) | (d)) & (c))) + ((uint32_t)0x8F1BBCDC) + m[i + 4]; c = (((c) << (30)) | ((c) >> (32 - (30))));
 }
 for (i = 60; i < 80; i += 5) {
  e += (((a) << (5)) | ((a) >> (32 - (5)))) + ((b) ^ (c) ^ (d)) + ((uint32_t)0xCA62C1D6) + m[i + 0]; b = (((b) << (30)) | ((b) >> (32 - (30))));
  d += (((e) << (5)) | ((e) >> (32 - (5)))) + ((a) ^ (b) ^ (c)) + ((uint32_t)0xCA62C1D6) + m[i + 1]; a = (((a) << (30)) | ((a) >> (32 - (30))));
  c += (((d) << (5)) | ((d) >> (32 - (5)))) + ((e) ^ (a) ^ (b)) + ((uint32_t)0xCA62C1D6) + m[i + 2]; e = (((e) << (30)) | ((e) >> (32 - (30))));
  b += (((c) << (5)) | ((c) >> (32 - (5)))) + ((d) ^ (e) ^ (a)) + ((uint32_t)0xCA62C1D6) + m[i + 3]; d = (((d) << (30)) | ((d) >> (32 - (30))));
  a += (((b) << (5)) | ((b) >> (32 - (5)))) + ((c) ^ (d) ^ (e)) + ((uint32_t)0xCA62C1D6) + m[i + 4]; c = (((c) << (30)) | ((c) >> (32 - (30))));
 }
 val[0] += a;
 val[1] += b;
 val[2] += c;
 val[3] += d;
 val[4] += e;
}
void
br_sha1_init(br_sha1_context *cc)
{
 cc->vtable = &br_sha1_vtable;
 memcpy(cc->val, br_sha1_IV, sizeof cc->val);
 cc->count = 0;
}
void
br_sha1_update(br_sha1_context *cc, const void *data, size_t len)
{
 const unsigned char *buf;
 size_t ptr;
 buf = data;
 ptr = (size_t)cc->count & 63;
 while (len > 0) {
  size_t clen;
  clen = 64 - ptr;
  if (clen > len) {
   clen = len;
  }
  memcpy(cc->buf + ptr, buf, clen);
  ptr += clen;
  buf += clen;
  len -= clen;
  cc->count += (uint64_t)clen;
  if (ptr == 64) {
   br_sha1_round(cc->buf, cc->val);
   ptr = 0;
  }
 }
}
void
br_sha1_out(const br_sha1_context *cc, void *dst)
{
 unsigned char buf[64];
 uint32_t val[5];
 size_t ptr;
 ptr = (size_t)cc->count & 63;
 memcpy(buf, cc->buf, ptr);
 memcpy(val, cc->val, sizeof val);
 buf[ptr ++] = 0x80;
 if (ptr > 56) {
  memset(buf + ptr, 0, 64 - ptr);
  br_sha1_round(buf, val);
  memset(buf, 0, 56);
 } else {
  memset(buf + ptr, 0, 56 - ptr);
 }
 br_enc64be(buf + 56, cc->count << 3);
 br_sha1_round(buf, val);
 br_range_enc32be(dst, val, 5);
}
uint64_t
br_sha1_state(const br_sha1_context *cc, void *dst)
{
 br_range_enc32be(dst, cc->val, 5);
 return cc->count;
}
void
br_sha1_set_state(br_sha1_context *cc, const void *stb, uint64_t count)
{
 br_range_dec32be(cc->val, 5, stb);
 cc->count = count;
}
const br_hash_class br_sha1_vtable = {
 sizeof(br_sha1_context),
 ((uint32_t)(2) << 0)
  | ((uint32_t)(20) << 8)
  | ((uint32_t)(20) << 15)
  | ((uint32_t)(6) << 23)
  | ((uint32_t)1 << 28)
  | ((uint32_t)1 << 30),
 (void (*)(const br_hash_class **))&br_sha1_init,
 (void (*)(const br_hash_class **, const void *, size_t))&br_sha1_update,
 (void (*)(const br_hash_class *const *, void *))&br_sha1_out,
 (uint64_t (*)(const br_hash_class *const *, void *))&br_sha1_state,
 (void (*)(const br_hash_class **, const void *, uint64_t))
  &br_sha1_set_state
};
static const uint64_t IV384[8] = {
 0xCBBB9D5DC1059ED8, 0x629A292A367CD507,
 0x9159015A3070DD17, 0x152FECD8F70E5939,
 0x67332667FFC00B31, 0x8EB44A8768581511,
 0xDB0C2E0D64F98FA7, 0x47B5481DBEFA4FA4
};
static const uint64_t IV512[8] = {
 0x6A09E667F3BCC908, 0xBB67AE8584CAA73B,
 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
 0x510E527FADE682D1, 0x9B05688C2B3E6C1F,
 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179
};
static const uint64_t K_sha2big[80] = {
 0x428A2F98D728AE22, 0x7137449123EF65CD,
 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
 0x3956C25BF348B538, 0x59F111F1B605D019,
 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
 0xD807AA98A3030242, 0x12835B0145706FBE,
 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
 0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1,
 0x9BDC06A725C71235, 0xC19BF174CF692694,
 0xE49B69C19EF14AD2, 0xEFBE4786384F25E3,
 0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65,
 0x2DE92C6F592B0275, 0x4A7484AA6EA6E483,
 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5,
 0x983E5152EE66DFAB, 0xA831C66D2DB43210,
 0xB00327C898FB213F, 0xBF597FC7BEEF0EE4,
 0xC6E00BF33DA88FC2, 0xD5A79147930AA725,
 0x06CA6351E003826F, 0x142929670A0E6E70,
 0x27B70A8546D22FFC, 0x2E1B21385C26C926,
 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF,
 0x650A73548BAF63DE, 0x766A0ABB3C77B2A8,
 0x81C2C92E47EDAEE6, 0x92722C851482353B,
 0xA2BFE8A14CF10364, 0xA81A664BBC423001,
 0xC24B8B70D0F89791, 0xC76C51A30654BE30,
 0xD192E819D6EF5218, 0xD69906245565A910,
 0xF40E35855771202A, 0x106AA07032BBD1B8,
 0x19A4C116B8D2D0C8, 0x1E376C085141AB53,
 0x2748774CDF8EEB99, 0x34B0BCB5E19B48A8,
 0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB,
 0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3,
 0x748F82EE5DEFB2FC, 0x78A5636F43172F60,
 0x84C87814A1F0AB72, 0x8CC702081A6439EC,
 0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9,
 0xBEF9A3F7B2C67915, 0xC67178F2E372532B,
 0xCA273ECEEA26619C, 0xD186B8C721C0C207,
 0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178,
 0x06F067AA72176FBA, 0x0A637DC5A2C898A6,
 0x113F9804BEF90DAE, 0x1B710B35131C471B,
 0x28DB77F523047D84, 0x32CAAB7B40C72493,
 0x3C9EBE0A15C9BEBC, 0x431D67C49C100D4C,
 0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A,
 0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817
};
static void
sha2big_round(const unsigned char *buf, uint64_t *val)
{
 int i;
 uint64_t a, b, c, d, e, f, g, h;
 uint64_t w[80];
 br_range_dec64be(w, 16, buf);
 for (i = 16; i < 80; i ++) {
  w[i] = ((((uint64_t)(w[i - 2]) << (64 - (19))) | ((uint64_t)(w[i - 2]) >> (19))) ^ (((uint64_t)(w[i - 2]) << (64 - (61))) | ((uint64_t)(w[i - 2]) >> (61))) ^ (uint64_t)((w[i - 2]) >> 6)) + w[i - 7]
   + ((((uint64_t)(w[i - 15]) << (64 - (1))) | ((uint64_t)(w[i - 15]) >> (1))) ^ (((uint64_t)(w[i - 15]) << (64 - (8))) | ((uint64_t)(w[i - 15]) >> (8))) ^ (uint64_t)((w[i - 15]) >> 7)) + w[i - 16];
 }
 a = val[0];
 b = val[1];
 c = val[2];
 d = val[3];
 e = val[4];
 f = val[5];
 g = val[6];
 h = val[7];
 for (i = 0; i < 80; i += 8) {
  do { uint64_t T1, T2; T1 = h + ((((uint64_t)(e) << (64 - (14))) | ((uint64_t)(e) >> (14))) ^ (((uint64_t)(e) << (64 - (18))) | ((uint64_t)(e) >> (18))) ^ (((uint64_t)(e) << (64 - (41))) | ((uint64_t)(e) >> (41)))) + ((((f) ^ (g)) & (e)) ^ (g)) + K_sha2big[i + 0] + w[i + 0]; T2 = ((((uint64_t)(a) << (64 - (28))) | ((uint64_t)(a) >> (28))) ^ (((uint64_t)(a) << (64 - (34))) | ((uint64_t)(a) >> (34))) ^ (((uint64_t)(a) << (64 - (39))) | ((uint64_t)(a) >> (39)))) + (((b) & (c)) | (((b) | (c)) & (a))); d += T1; h = T1 + T2; } while (0);
  do { uint64_t T1, T2; T1 = g + ((((uint64_t)(d) << (64 - (14))) | ((uint64_t)(d) >> (14))) ^ (((uint64_t)(d) << (64 - (18))) | ((uint64_t)(d) >> (18))) ^ (((uint64_t)(d) << (64 - (41))) | ((uint64_t)(d) >> (41)))) + ((((e) ^ (f)) & (d)) ^ (f)) + K_sha2big[i + 1] + w[i + 1]; T2 = ((((uint64_t)(h) << (64 - (28))) | ((uint64_t)(h) >> (28))) ^ (((uint64_t)(h) << (64 - (34))) | ((uint64_t)(h) >> (34))) ^ (((uint64_t)(h) << (64 - (39))) | ((uint64_t)(h) >> (39)))) + (((a) & (b)) | (((a) | (b)) & (h))); c += T1; g = T1 + T2; } while (0);
  do { uint64_t T1, T2; T1 = f + ((((uint64_t)(c) << (64 - (14))) | ((uint64_t)(c) >> (14))) ^ (((uint64_t)(c) << (64 - (18))) | ((uint64_t)(c) >> (18))) ^ (((uint64_t)(c) << (64 - (41))) | ((uint64_t)(c) >> (41)))) + ((((d) ^ (e)) & (c)) ^ (e)) + K_sha2big[i + 2] + w[i + 2]; T2 = ((((uint64_t)(g) << (64 - (28))) | ((uint64_t)(g) >> (28))) ^ (((uint64_t)(g) << (64 - (34))) | ((uint64_t)(g) >> (34))) ^ (((uint64_t)(g) << (64 - (39))) | ((uint64_t)(g) >> (39)))) + (((h) & (a)) | (((h) | (a)) & (g))); b += T1; f = T1 + T2; } while (0);
  do { uint64_t T1, T2; T1 = e + ((((uint64_t)(b) << (64 - (14))) | ((uint64_t)(b) >> (14))) ^ (((uint64_t)(b) << (64 - (18))) | ((uint64_t)(b) >> (18))) ^ (((uint64_t)(b) << (64 - (41))) | ((uint64_t)(b) >> (41)))) + ((((c) ^ (d)) & (b)) ^ (d)) + K_sha2big[i + 3] + w[i + 3]; T2 = ((((uint64_t)(f) << (64 - (28))) | ((uint64_t)(f) >> (28))) ^ (((uint64_t)(f) << (64 - (34))) | ((uint64_t)(f) >> (34))) ^ (((uint64_t)(f) << (64 - (39))) | ((uint64_t)(f) >> (39)))) + (((g) & (h)) | (((g) | (h)) & (f))); a += T1; e = T1 + T2; } while (0);
  do { uint64_t T1, T2; T1 = d + ((((uint64_t)(a) << (64 - (14))) | ((uint64_t)(a) >> (14))) ^ (((uint64_t)(a) << (64 - (18))) | ((uint64_t)(a) >> (18))) ^ (((uint64_t)(a) << (64 - (41))) | ((uint64_t)(a) >> (41)))) + ((((b) ^ (c)) & (a)) ^ (c)) + K_sha2big[i + 4] + w[i + 4]; T2 = ((((uint64_t)(e) << (64 - (28))) | ((uint64_t)(e) >> (28))) ^ (((uint64_t)(e) << (64 - (34))) | ((uint64_t)(e) >> (34))) ^ (((uint64_t)(e) << (64 - (39))) | ((uint64_t)(e) >> (39)))) + (((f) & (g)) | (((f) | (g)) & (e))); h += T1; d = T1 + T2; } while (0);
  do { uint64_t T1, T2; T1 = c + ((((uint64_t)(h) << (64 - (14))) | ((uint64_t)(h) >> (14))) ^ (((uint64_t)(h) << (64 - (18))) | ((uint64_t)(h) >> (18))) ^ (((uint64_t)(h) << (64 - (41))) | ((uint64_t)(h) >> (41)))) + ((((a) ^ (b)) & (h)) ^ (b)) + K_sha2big[i + 5] + w[i + 5]; T2 = ((((uint64_t)(d) << (64 - (28))) | ((uint64_t)(d) >> (28))) ^ (((uint64_t)(d) << (64 - (34))) | ((uint64_t)(d) >> (34))) ^ (((uint64_t)(d) << (64 - (39))) | ((uint64_t)(d) >> (39)))) + (((e) & (f)) | (((e) | (f)) & (d))); g += T1; c = T1 + T2; } while (0);
  do { uint64_t T1, T2; T1 = b + ((((uint64_t)(g) << (64 - (14))) | ((uint64_t)(g) >> (14))) ^ (((uint64_t)(g) << (64 - (18))) | ((uint64_t)(g) >> (18))) ^ (((uint64_t)(g) << (64 - (41))) | ((uint64_t)(g) >> (41)))) + ((((h) ^ (a)) & (g)) ^ (a)) + K_sha2big[i + 6] + w[i + 6]; T2 = ((((uint64_t)(c) << (64 - (28))) | ((uint64_t)(c) >> (28))) ^ (((uint64_t)(c) << (64 - (34))) | ((uint64_t)(c) >> (34))) ^ (((uint64_t)(c) << (64 - (39))) | ((uint64_t)(c) >> (39)))) + (((d) & (e)) | (((d) | (e)) & (c))); f += T1; b = T1 + T2; } while (0);
  do { uint64_t T1, T2; T1 = a + ((((uint64_t)(f) << (64 - (14))) | ((uint64_t)(f) >> (14))) ^ (((uint64_t)(f) << (64 - (18))) | ((uint64_t)(f) >> (18))) ^ (((uint64_t)(f) << (64 - (41))) | ((uint64_t)(f) >> (41)))) + ((((g) ^ (h)) & (f)) ^ (h)) + K_sha2big[i + 7] + w[i + 7]; T2 = ((((uint64_t)(b) << (64 - (28))) | ((uint64_t)(b) >> (28))) ^ (((uint64_t)(b) << (64 - (34))) | ((uint64_t)(b) >> (34))) ^ (((uint64_t)(b) << (64 - (39))) | ((uint64_t)(b) >> (39)))) + (((c) & (d)) | (((c) | (d)) & (b))); e += T1; a = T1 + T2; } while (0);
 }
 val[0] += a;
 val[1] += b;
 val[2] += c;
 val[3] += d;
 val[4] += e;
 val[5] += f;
 val[6] += g;
 val[7] += h;
}
static void
sha2big_update(br_sha384_context *cc, const void *data, size_t len)
{
 const unsigned char *buf;
 size_t ptr;
 buf = data;
 ptr = (size_t)cc->count & 127;
 cc->count += (uint64_t)len;
 while (len > 0) {
  size_t clen;
  clen = 128 - ptr;
  if (clen > len) {
   clen = len;
  }
  memcpy(cc->buf + ptr, buf, clen);
  ptr += clen;
  buf += clen;
  len -= clen;
  if (ptr == 128) {
   sha2big_round(cc->buf, cc->val);
   ptr = 0;
  }
 }
}
static void
sha2big_out(const br_sha384_context *cc, void *dst, int num)
{
 unsigned char buf[128];
 uint64_t val[8];
 size_t ptr;
 ptr = (size_t)cc->count & 127;
 memcpy(buf, cc->buf, ptr);
 memcpy(val, cc->val, sizeof val);
 buf[ptr ++] = 0x80;
 if (ptr > 112) {
  memset(buf + ptr, 0, 128 - ptr);
  sha2big_round(buf, val);
  memset(buf, 0, 112);
 } else {
  memset(buf + ptr, 0, 112 - ptr);
 }
 br_enc64be(buf + 112, cc->count >> 61);
 br_enc64be(buf + 120, cc->count << 3);
 sha2big_round(buf, val);
 br_range_enc64be(dst, val, num);
}
void
br_sha384_init(br_sha384_context *cc)
{
 cc->vtable = &br_sha384_vtable;
 memcpy(cc->val, IV384, sizeof IV384);
 cc->count = 0;
}
void
br_sha384_update(br_sha384_context *cc, const void *data, size_t len)
{
 sha2big_update(cc, data, len);
}
void
br_sha384_out(const br_sha384_context *cc, void *dst)
{
 sha2big_out(cc, dst, 6);
}
uint64_t
br_sha384_state(const br_sha384_context *cc, void *dst)
{
 br_range_enc64be(dst, cc->val, 8);
 return cc->count;
}
void
br_sha384_set_state(br_sha384_context *cc, const void *stb, uint64_t count)
{
 br_range_dec64be(cc->val, 8, stb);
 cc->count = count;
}
void
br_sha512_init(br_sha512_context *cc)
{
 cc->vtable = &br_sha512_vtable;
 memcpy(cc->val, IV512, sizeof IV512);
 cc->count = 0;
}
const br_hash_class br_sha384_vtable = {
 sizeof(br_sha384_context),
 ((uint32_t)(5) << 0)
  | ((uint32_t)(48) << 8)
  | ((uint32_t)(64) << 15)
  | ((uint32_t)(7) << 23)
  | ((uint32_t)1 << 28)
  | ((uint32_t)1 << 30)
  | ((uint32_t)1 << 29),
 (void (*)(const br_hash_class **))&br_sha384_init,
 (void (*)(const br_hash_class **, const void *, size_t))
  &br_sha384_update,
 (void (*)(const br_hash_class *const *, void *))&br_sha384_out,
 (uint64_t (*)(const br_hash_class *const *, void *))&br_sha384_state,
 (void (*)(const br_hash_class **, const void *, uint64_t))
  &br_sha384_set_state
};
const br_hash_class br_sha512_vtable = {
 sizeof(br_sha512_context),
 ((uint32_t)(6) << 0)
  | ((uint32_t)(64) << 8)
  | ((uint32_t)(64) << 15)
  | ((uint32_t)(7) << 23)
  | ((uint32_t)1 << 28)
  | ((uint32_t)1 << 30)
  | ((uint32_t)1 << 29),
 (void (*)(const br_hash_class **))&br_sha512_init,
 (void (*)(const br_hash_class **, const void *, size_t))
  &br_sha384_update,
 (void (*)(const br_hash_class *const *, void *))0,
 (uint64_t (*)(const br_hash_class *const *, void *))&br_sha384_state,
 (void (*)(const br_hash_class **, const void *, uint64_t))
  &br_sha384_set_state
};
const uint32_t br_sha224_IV[8] = {
 0xC1059ED8, 0x367CD507, 0x3070DD17, 0xF70E5939,
 0xFFC00B31, 0x68581511, 0x64F98FA7, 0xBEFA4FA4
};
const uint32_t br_sha256_IV[8] = {
 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
};
static const uint32_t K[64] = {
 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
 0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
 0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
 0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
 0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2
};
void
br_sha2small_round(const unsigned char *buf, uint32_t *val)
{
 int i;
 uint32_t a, b, c, d, e, f, g, h;
 uint32_t w[64];
 br_range_dec32be(w, 16, buf);
 for (i = 16; i < 64; i ++) {
  w[i] = ((((uint32_t)(w[i - 2]) << (32 - (17))) | ((uint32_t)(w[i - 2]) >> (17))) ^ (((uint32_t)(w[i - 2]) << (32 - (19))) | ((uint32_t)(w[i - 2]) >> (19))) ^ (uint32_t)((w[i - 2]) >> 10)) + w[i - 7]
   + ((((uint32_t)(w[i - 15]) << (32 - (7))) | ((uint32_t)(w[i - 15]) >> (7))) ^ (((uint32_t)(w[i - 15]) << (32 - (18))) | ((uint32_t)(w[i - 15]) >> (18))) ^ (uint32_t)((w[i - 15]) >> 3)) + w[i - 16];
 }
 a = val[0];
 b = val[1];
 c = val[2];
 d = val[3];
 e = val[4];
 f = val[5];
 g = val[6];
 h = val[7];
 for (i = 0; i < 64; i += 8) {
  do { uint32_t T1, T2; T1 = h + ((((uint32_t)(e) << (32 - (6))) | ((uint32_t)(e) >> (6))) ^ (((uint32_t)(e) << (32 - (11))) | ((uint32_t)(e) >> (11))) ^ (((uint32_t)(e) << (32 - (25))) | ((uint32_t)(e) >> (25)))) + ((((f) ^ (g)) & (e)) ^ (g)) + K[i + 0] + w[i + 0]; T2 = ((((uint32_t)(a) << (32 - (2))) | ((uint32_t)(a) >> (2))) ^ (((uint32_t)(a) << (32 - (13))) | ((uint32_t)(a) >> (13))) ^ (((uint32_t)(a) << (32 - (22))) | ((uint32_t)(a) >> (22)))) + (((b) & (c)) | (((b) | (c)) & (a))); d += T1; h = T1 + T2; } while (0);
  do { uint32_t T1, T2; T1 = g + ((((uint32_t)(d) << (32 - (6))) | ((uint32_t)(d) >> (6))) ^ (((uint32_t)(d) << (32 - (11))) | ((uint32_t)(d) >> (11))) ^ (((uint32_t)(d) << (32 - (25))) | ((uint32_t)(d) >> (25)))) + ((((e) ^ (f)) & (d)) ^ (f)) + K[i + 1] + w[i + 1]; T2 = ((((uint32_t)(h) << (32 - (2))) | ((uint32_t)(h) >> (2))) ^ (((uint32_t)(h) << (32 - (13))) | ((uint32_t)(h) >> (13))) ^ (((uint32_t)(h) << (32 - (22))) | ((uint32_t)(h) >> (22)))) + (((a) & (b)) | (((a) | (b)) & (h))); c += T1; g = T1 + T2; } while (0);
  do { uint32_t T1, T2; T1 = f + ((((uint32_t)(c) << (32 - (6))) | ((uint32_t)(c) >> (6))) ^ (((uint32_t)(c) << (32 - (11))) | ((uint32_t)(c) >> (11))) ^ (((uint32_t)(c) << (32 - (25))) | ((uint32_t)(c) >> (25)))) + ((((d) ^ (e)) & (c)) ^ (e)) + K[i + 2] + w[i + 2]; T2 = ((((uint32_t)(g) << (32 - (2))) | ((uint32_t)(g) >> (2))) ^ (((uint32_t)(g) << (32 - (13))) | ((uint32_t)(g) >> (13))) ^ (((uint32_t)(g) << (32 - (22))) | ((uint32_t)(g) >> (22)))) + (((h) & (a)) | (((h) | (a)) & (g))); b += T1; f = T1 + T2; } while (0);
  do { uint32_t T1, T2; T1 = e + ((((uint32_t)(b) << (32 - (6))) | ((uint32_t)(b) >> (6))) ^ (((uint32_t)(b) << (32 - (11))) | ((uint32_t)(b) >> (11))) ^ (((uint32_t)(b) << (32 - (25))) | ((uint32_t)(b) >> (25)))) + ((((c) ^ (d)) & (b)) ^ (d)) + K[i + 3] + w[i + 3]; T2 = ((((uint32_t)(f) << (32 - (2))) | ((uint32_t)(f) >> (2))) ^ (((uint32_t)(f) << (32 - (13))) | ((uint32_t)(f) >> (13))) ^ (((uint32_t)(f) << (32 - (22))) | ((uint32_t)(f) >> (22)))) + (((g) & (h)) | (((g) | (h)) & (f))); a += T1; e = T1 + T2; } while (0);
  do { uint32_t T1, T2; T1 = d + ((((uint32_t)(a) << (32 - (6))) | ((uint32_t)(a) >> (6))) ^ (((uint32_t)(a) << (32 - (11))) | ((uint32_t)(a) >> (11))) ^ (((uint32_t)(a) << (32 - (25))) | ((uint32_t)(a) >> (25)))) + ((((b) ^ (c)) & (a)) ^ (c)) + K[i + 4] + w[i + 4]; T2 = ((((uint32_t)(e) << (32 - (2))) | ((uint32_t)(e) >> (2))) ^ (((uint32_t)(e) << (32 - (13))) | ((uint32_t)(e) >> (13))) ^ (((uint32_t)(e) << (32 - (22))) | ((uint32_t)(e) >> (22)))) + (((f) & (g)) | (((f) | (g)) & (e))); h += T1; d = T1 + T2; } while (0);
  do { uint32_t T1, T2; T1 = c + ((((uint32_t)(h) << (32 - (6))) | ((uint32_t)(h) >> (6))) ^ (((uint32_t)(h) << (32 - (11))) | ((uint32_t)(h) >> (11))) ^ (((uint32_t)(h) << (32 - (25))) | ((uint32_t)(h) >> (25)))) + ((((a) ^ (b)) & (h)) ^ (b)) + K[i + 5] + w[i + 5]; T2 = ((((uint32_t)(d) << (32 - (2))) | ((uint32_t)(d) >> (2))) ^ (((uint32_t)(d) << (32 - (13))) | ((uint32_t)(d) >> (13))) ^ (((uint32_t)(d) << (32 - (22))) | ((uint32_t)(d) >> (22)))) + (((e) & (f)) | (((e) | (f)) & (d))); g += T1; c = T1 + T2; } while (0);
  do { uint32_t T1, T2; T1 = b + ((((uint32_t)(g) << (32 - (6))) | ((uint32_t)(g) >> (6))) ^ (((uint32_t)(g) << (32 - (11))) | ((uint32_t)(g) >> (11))) ^ (((uint32_t)(g) << (32 - (25))) | ((uint32_t)(g) >> (25)))) + ((((h) ^ (a)) & (g)) ^ (a)) + K[i + 6] + w[i + 6]; T2 = ((((uint32_t)(c) << (32 - (2))) | ((uint32_t)(c) >> (2))) ^ (((uint32_t)(c) << (32 - (13))) | ((uint32_t)(c) >> (13))) ^ (((uint32_t)(c) << (32 - (22))) | ((uint32_t)(c) >> (22)))) + (((d) & (e)) | (((d) | (e)) & (c))); f += T1; b = T1 + T2; } while (0);
  do { uint32_t T1, T2; T1 = a + ((((uint32_t)(f) << (32 - (6))) | ((uint32_t)(f) >> (6))) ^ (((uint32_t)(f) << (32 - (11))) | ((uint32_t)(f) >> (11))) ^ (((uint32_t)(f) << (32 - (25))) | ((uint32_t)(f) >> (25)))) + ((((g) ^ (h)) & (f)) ^ (h)) + K[i + 7] + w[i + 7]; T2 = ((((uint32_t)(b) << (32 - (2))) | ((uint32_t)(b) >> (2))) ^ (((uint32_t)(b) << (32 - (13))) | ((uint32_t)(b) >> (13))) ^ (((uint32_t)(b) << (32 - (22))) | ((uint32_t)(b) >> (22)))) + (((c) & (d)) | (((c) | (d)) & (b))); e += T1; a = T1 + T2; } while (0);
 }
 val[0] += a;
 val[1] += b;
 val[2] += c;
 val[3] += d;
 val[4] += e;
 val[5] += f;
 val[6] += g;
 val[7] += h;
}
static void
sha2small_update(br_sha224_context *cc, const void *data, size_t len)
{
 const unsigned char *buf;
 size_t ptr;
 buf = data;
 ptr = (size_t)cc->count & 63;
 cc->count += (uint64_t)len;
 while (len > 0) {
  size_t clen;
  clen = 64 - ptr;
  if (clen > len) {
   clen = len;
  }
  memcpy(cc->buf + ptr, buf, clen);
  ptr += clen;
  buf += clen;
  len -= clen;
  if (ptr == 64) {
   br_sha2small_round(cc->buf, cc->val);
   ptr = 0;
  }
 }
}
static void
sha2small_out(const br_sha224_context *cc, void *dst, int num)
{
 unsigned char buf[64];
 uint32_t val[8];
 size_t ptr;
 ptr = (size_t)cc->count & 63;
 memcpy(buf, cc->buf, ptr);
 memcpy(val, cc->val, sizeof val);
 buf[ptr ++] = 0x80;
 if (ptr > 56) {
  memset(buf + ptr, 0, 64 - ptr);
  br_sha2small_round(buf, val);
  memset(buf, 0, 56);
 } else {
  memset(buf + ptr, 0, 56 - ptr);
 }
 br_enc64be(buf + 56, cc->count << 3);
 br_sha2small_round(buf, val);
 br_range_enc32be(dst, val, num);
}
void
br_sha224_init(br_sha224_context *cc)
{
 cc->vtable = &br_sha224_vtable;
 memcpy(cc->val, br_sha224_IV, sizeof cc->val);
 cc->count = 0;
}
void
br_sha224_update(br_sha224_context *cc, const void *data, size_t len)
{
 sha2small_update(cc, data, len);
}
void
br_sha224_out(const br_sha224_context *cc, void *dst)
{
 sha2small_out(cc, dst, 7);
}
uint64_t
br_sha224_state(const br_sha224_context *cc, void *dst)
{
 br_range_enc32be(dst, cc->val, 8);
 return cc->count;
}
void
br_sha224_set_state(br_sha224_context *cc, const void *stb, uint64_t count)
{
 br_range_dec32be(cc->val, 8, stb);
 cc->count = count;
}
void
br_sha256_init(br_sha256_context *cc)
{
 cc->vtable = &br_sha256_vtable;
 memcpy(cc->val, br_sha256_IV, sizeof cc->val);
 cc->count = 0;
}
void
br_sha256_out(const br_sha256_context *cc, void *dst)
{
 sha2small_out(cc, dst, 8);
}
const br_hash_class br_sha224_vtable = {
 sizeof(br_sha224_context),
 ((uint32_t)(3) << 0)
  | ((uint32_t)(28) << 8)
  | ((uint32_t)(32) << 15)
  | ((uint32_t)(6) << 23)
  | ((uint32_t)1 << 28)
  | ((uint32_t)1 << 30),
 (void (*)(const br_hash_class **))&br_sha224_init,
 (void (*)(const br_hash_class **,
  const void *, size_t))&br_sha224_update,
 (void (*)(const br_hash_class *const *, void *))&br_sha224_out,
 (uint64_t (*)(const br_hash_class *const *, void *))&br_sha224_state,
 (void (*)(const br_hash_class **, const void *, uint64_t))
  &br_sha224_set_state
};
const br_hash_class br_sha256_vtable = {
 sizeof(br_sha256_context),
 ((uint32_t)(4) << 0)
  | ((uint32_t)(32) << 8)
  | ((uint32_t)(32) << 15)
  | ((uint32_t)(6) << 23)
  | ((uint32_t)1 << 28)
  | ((uint32_t)1 << 30),
 (void (*)(const br_hash_class **))&br_sha256_init,
 (void (*)(const br_hash_class **,
  const void *, size_t))&br_sha224_update,
 (void (*)(const br_hash_class *const *, void *))&br_sha256_out,
 (uint64_t (*)(const br_hash_class *const *, void *))&br_sha224_state,
 (void (*)(const br_hash_class **, const void *, uint64_t))
  &br_sha224_set_state
};
uint32_t
br_i31_add(uint32_t *a, const uint32_t *b, uint32_t ctl)
{
 uint32_t cc;
 size_t u, m;
 cc = 0;
 m = (a[0] + 63) >> 5;
 for (u = 1; u < m; u ++) {
  uint32_t aw, bw, naw;
  aw = a[u];
  bw = b[u];
  naw = aw + bw + cc;
  cc = naw >> 31;
  a[u] = MUX(ctl, naw & (uint32_t)0x7FFFFFFF, aw);
 }
 return cc;
}
uint32_t
br_i31_bit_length(uint32_t *x, size_t xlen)
{
    size_t xlen_init = xlen;
 uint32_t tw, twk;
 size_t C = __VERIFIER_nondet_size_t();
 tw = 0;
 twk = 0;
 while (xlen > 0) {
        __SMACK_code(
            "assume {:loop_invariant} {:custom \"br_i31_bit_length\"} "
            "{:free_var @} {:x @} {:xlen @} {:twk @} {:tw @} {:mem_map MEM(@)} "
            "$and.i1("
                "$ult.i64(@, @), "
                "$and.i1("
                    "$ne.i32("
                        "$load.i32(MEM(@), $add.i64(@, $mul.i64(@, 4))), "
                        "0"
                    "), "
                    "$and.i1("
                        "$eq.i32(@, $load.i32(MEM(@), $add.i64(@, $mul.i64(@, 4)))), "
                        "$and.i1("
                            "$or.i1($ugt.i64(@, @), $eq.i32(@, $trunc.i64.i32(@))), "
                            "$and.i1("
                                "$or.i1($ule.i64(@, @), $eq.i32(@, $trunc.i64.i32(@))), "
                                "$or.i1("
                                    "$ule.i64(@, @), "
                                    "$or.i1("
                                        "$eq.i64(@, @), "
                                        "$eq.i32("
                                            "$load.i32(MEM(@), $add.i64(@, $mul.i64(@, 4))), "
                                            "0"
                                        ")"
                                    ")"
                                ")"
                            ")"
                        ")"
                    ")"
                ")"
            ") == 1;",
            C, x, xlen, twk, tw, x,
            C, xlen_init,
            x, x, C,
            tw, x, x, C,
            xlen, C, twk, C,
            xlen, C, twk, xlen,
            xlen, C,
            xlen, xlen_init,
            x, x, xlen
        );
  xlen--;
        uint32_t c = EQ(tw, 0);
  tw = MUX(c, x[xlen], tw);
        twk = MUX(c, (uint32_t)xlen, twk);
 }
 return (twk << 5) + BIT_LENGTH(tw);
}
uint32_t
br_i31_decode_mod(uint32_t *x, const void *src, size_t len, const uint32_t *m)
{
 const unsigned char *buf;
 size_t mlen, tlen;
 int pass;
 uint32_t r;
 buf = src;
 mlen = (m[0] + 31) >> 5;
 tlen = (mlen << 2);
 if (tlen < len) {
  tlen = len;
 }
 tlen += 4;
 r = 0;
 for (pass = 0; pass < 2; pass ++) {
  size_t u, v;
  uint32_t acc;
  int acc_len;
  v = 1;
  acc = 0;
  acc_len = 0;
  for (u = 0; u < tlen; u ++) {
   uint32_t b;
   if (u < len) {
    b = buf[len - 1 - u];
   } else {
    b = 0;
   }
   acc |= (b << acc_len);
   acc_len += 8;
   if (acc_len >= 31) {
    uint32_t xw;
    xw = acc & (uint32_t)0x7FFFFFFF;
    acc_len -= 31;
    acc = b >> (8 - acc_len);
    if (v <= mlen) {
     if (pass) {
      x[v] = r & xw;
     } else {
      uint32_t cc;
      cc = (uint32_t)CMP(xw, m[v]);
      r = MUX(EQ(cc, 0), r, cc);
     }
    } else {
     if (!pass) {
      r = MUX(EQ(xw, 0), r, 1);
     }
    }
    v ++;
   }
  }
  r >>= 1;
  r |= (r << 1);
 }
 x[0] = m[0];
 return r & (uint32_t)1;
}
void
br_i31_decode(uint32_t *x, const void *src, size_t len)
{
 const unsigned char *buf;
 size_t u, v;
 uint32_t acc;
 int acc_len;
 size_t total_bits = len * 8;
    size_t R = total_bits % 31;
 buf = src;
 u = len;
 v = 1;
 acc = 0;
 acc_len = 0;
 while (u > 0) {
  __SMACK_code(
            "assume {:loop_invariant} {:custom \"br_i31_decode\"} {:buf @} {:R @} {:len @} {:u @} {:v @} {:acc @} {:acc_len @} {:mem_map MEM(@)}"
            "$and.i1("
                "$eq.i64("
                    "$add.i64("
                        "$mul.i64($sub.i64(@, 1), 31), "
                        "$zext.i32.i64(@)"
                    "), "
                    "$mul.i64($sub.i64(@, @), 8)"
                "), "
                "$or.i1("
                    "$and.i1("
                        "$eq.i64(@, 0), "
                        "$eq.i32(@, 0)"
                    "), "
                    "$or.i1("
                        "$and.i1("
                            "$ule.i64(@, 8), "
                            "$eq.i32(@, "
                                "$lshr.i32("
                                    "$zext.i8.i32($load.i8(MEM(@), @)), "
                                    "$sub.i32(8, $trunc.i64.i32(@))"
                                ")"
                            ")"
                        "), "
                        "$or.i1("
                            "$and.i1("
                                "$ule.i64(@, 16), "
                                "$eq.i32(@, $or.i32("
                                    "$shl.i32("
                                        "$zext.i8.i32($load.i8(MEM(@), @)), "
                                        "$sub.i32($trunc.i64.i32(@), 8)"
                                    "), "
                                    "$lshr.i32("
                                        "$zext.i8.i32($load.i8(MEM(@), $add.i64(@, 1))), "
                                        "$sub.i32(16, $trunc.i64.i32(@))"
                                    ")"
                                "))"
                            "), "
                            "$or.i1("
                                "$and.i1("
                                    "$ule.i64(@, 24), "
                                    "$eq.i32(@, $or.i32("
                                        "$shl.i32($zext.i8.i32($load.i8(MEM(@), @)), $sub.i32($trunc.i64.i32(@), 8)), "
                                        "$or.i32("
                                            "$shl.i32($zext.i8.i32($load.i8(MEM(@), $add.i64(@, 1))), $sub.i32($trunc.i64.i32(@), 16)), "
                                            "$lshr.i32($zext.i8.i32($load.i8(MEM(@), $add.i64(@, 2))), $sub.i32(24, $trunc.i64.i32(@)))"
                                        ")"
                                    "))"
                                "), "
                                "$eq.i32(@, $or.i32("
                                    "$shl.i32($zext.i8.i32($load.i8(MEM(@), @)), $sub.i32($trunc.i64.i32(@), 8)), "
                                    "$or.i32("
                                        "$shl.i32($zext.i8.i32($load.i8(MEM(@), $add.i64(@, 1))), $sub.i32($trunc.i64.i32(@), 16)), "
                                        "$or.i32("
                                            "$shl.i32($zext.i8.i32($load.i8(MEM(@), $add.i64(@, 2))), $sub.i32($trunc.i64.i32(@), 24)), "
                                            "$lshr.i32($zext.i8.i32($load.i8(MEM(@), $add.i64(@, 3))), $sub.i32(32, $trunc.i64.i32(@)))"
                                        ")"
                                    ")"
                                "))"
                            ")"
                        ")"
                    ")"
                ")"
            ") == 1;",
            buf, R, len, u, v, acc, acc_len, buf,
            v, acc_len, len, u,
            R, acc,
            R, acc, buf, buf, R,
            R, acc, buf, buf, R, buf, buf, R,
            R, acc, buf, buf, R, buf, buf, R, buf, buf, R,
            acc, buf, buf, R, buf, buf, R, buf, buf, R, buf, buf, R
        );
  u--;
  uint32_t b;
  b = buf[u];
  acc |= (b << acc_len);
        declassified_out(__SMACK_value(acc));
  acc_len += 8;
  if (acc_len >= 31) {
   x[v ++] = acc & (uint32_t)0x7FFFFFFF;
   acc_len -= 31;
   acc = b >> (8 - acc_len);
  }
 }
    declassified_out(__SMACK_value(acc));
 if (acc_len != 0) {
  x[v ++] = acc;
 }
 x[0] = br_i31_bit_length(x + 1, v - 1);
}
void
br_i31_encode(void *dst, size_t len, const uint32_t *x)
{
 unsigned char *buf;
 size_t k, xlen;
 uint32_t acc;
 int acc_len;
 xlen = (x[0] + 31) >> 5;
 if (xlen == 0) {
  memset(dst, 0, len);
  return;
 }
 size_t start_len = len;
 buf = (unsigned char *)dst + len;
 unsigned char *buf_init = buf;
 k = 1;
 acc = 0;
 acc_len = 0;
 while (len != 0) {
  __SMACK_code(
            "assume {:loop_invariant} "
            "$and.i1("
                "$eq.i64("
                    "$mul.i64(31, $sub.i64(@, 1)), "
                    "$add.i64("
                        "$mul.i64(8, $sub.i64(@, @)), "
                        "@"
                    ")"
                "), "
                "$and.i1("
                    "$sle.i64(@, @), "
                    "$eq.i64(@, $sub.i64(@, $sub.i64(@, @)))"
                ")"
            ") == 1;",
            k,
            start_len, len,
            acc_len,
            len, start_len,
            buf, buf_init, start_len, len
        );
  uint32_t w;
  w = (k <= xlen) ? x[k] : 0;
  k ++;
  if (acc_len == 0) {
   acc = w;
   acc_len = 31;
  } else {
   uint32_t z;
   z = acc | (w << acc_len);
   acc_len --;
   acc = w >> (31 - acc_len);
   if (len >= 4) {
    buf -= 4;
    len -= 4;
    br_enc32be(buf, z);
   } else {
    switch (len) {
    case 3:
     buf[-3] = (unsigned char)(z >> 16);
    case 2:
     buf[-2] = (unsigned char)(z >> 8);
    case 1:
     buf[-1] = (unsigned char)z;
     break;
    }
    return;
   }
  }
 }
}
void
br_i31_from_monty(uint32_t *x, const uint32_t *m, uint32_t m0i)
{
 size_t len, u, v;
 len = (m[0] + 31) >> 5;
 for (u = 0; u < len; u ++) {
  uint32_t f;
  uint64_t cc;
  f = (((uint32_t)(x[1]) * (uint32_t)(m0i)) & (uint32_t)0x7FFFFFFF);
  cc = 0;
  for (v = 0; v < len; v ++) {
   uint64_t z;
   z = (uint64_t)x[v + 1] + ((uint64_t)(f) * (uint64_t)(m[v + 1])) + cc;
   cc = z >> 31;
   if (v != 0) {
    x[v] = (uint32_t)z & 0x7FFFFFFF;
   }
  }
  x[len] = (uint32_t)cc;
 }
 br_i31_sub(x, m, NOT(br_i31_sub(x, m, 0)));
}
uint32_t
br_i31_iszero(const uint32_t *x)
{
 uint32_t z;
 size_t u;
 z = 0;
 for (u = (x[0] + 31) >> 5; u > 0; u --) {
  z |= x[u];
 }
 return ~(z | -z) >> 31;
}
void
br_i31_modpow(uint32_t *x,
 const unsigned char *e, size_t elen,
 const uint32_t *m, uint32_t m0i, uint32_t *t1, uint32_t *t2)
{
 size_t mlen;
 uint32_t k;
 mlen = ((m[0] + 63) >> 5) * sizeof m[0];
 memcpy(t1, x, mlen);
 br_i31_to_monty(t1, m);
 br_i31_zero(x, m[0]);
 x[1] = 1;
 for (k = 0; k < ((uint32_t)elen << 3); k ++) {
  uint32_t ctl;
  ctl = (e[elen - 1 - (k >> 3)] >> (k & 7)) & 1;
  br_i31_montymul(t2, x, t1, m, m0i);
  br_ccopy(ctl, x, t2, mlen);
  br_i31_montymul(t2, t1, t1, m, m0i);
  memcpy(t1, t2, mlen);
 }
}
uint32_t
br_i31_modpow_opt(uint32_t *x,
 const unsigned char *e, size_t elen,
 const uint32_t *m, uint32_t m0i, uint32_t *tmp, size_t twlen)
{
 size_t mlen, mwlen;
 uint32_t *t1, *t2, *base;
 size_t u, v;
 uint32_t acc;
 int acc_len, win_len;
 mwlen = (m[0] + 63) >> 5;
 mlen = mwlen * sizeof m[0];
 mwlen += (mwlen & 1);
 t1 = tmp;
 t2 = tmp + mwlen;
 if (twlen < (mwlen << 1)) {
  return 0;
 }
 for (win_len = 5; win_len > 1; win_len --) {
  __SMACK_code(
   "assume {:loop_invariant} {:custom \"br_i31_modpow_opt\"} "
   "{:free_var @} {:win_len @} {:mwlen @} {:twlen @} "
   "$or.i1("
    "$and.i1("
     "$eq.i64(@, 5), "
     "$ule.i64($mul.i64($add.i64($shl.i64(1, 5), 1), @), @)"
    "), "
    "$or.i1("
     "$and.i1("
      "$eq.i64(@, 4), "
      "$ugt.i64($mul.i64($add.i64($shl.i64(1, 5), 1), @), @)"
     "), "
     "$or.i1("
      "$and.i1("
       "$eq.i64(@, 3), "
       "$and.i1("
         "$ugt.i64($mul.i64($add.i64($shl.i64(1, 5), 1), @), @), "
         "$ugt.i64($mul.i64($add.i64($shl.i64(1, 4), 1), @), @)"
       ")"
      "), "
      "$and.i1("
       "$eq.i64(@, 2), "
       "$and.i1("
         "$ugt.i64($mul.i64($add.i64($shl.i64(1, 5), 1), @), @), "
         "$and.i1("
           "$ugt.i64($mul.i64($add.i64($shl.i64(1, 4), 1), @), @), "
           "$ugt.i64($mul.i64($add.i64($shl.i64(1, 3), 1), @), @)"
         ")"
       ")"
      ")"
     ")"
    ")"
   ") == 1;",
   win_len, win_len, mwlen, twlen,
   win_len, mwlen, twlen,
   win_len, mwlen, twlen,
   win_len, mwlen, twlen, mwlen, twlen,
   win_len, mwlen, twlen, mwlen, twlen, mwlen, twlen
  );
  if ((((uint32_t)1 << win_len) + 1) * mwlen <= twlen) {
   break;
  }
 }
 br_i31_to_monty(x, m);
 if (win_len == 1) {
  memcpy(t2, x, mlen);
 } else {
  memcpy(t2 + mwlen, x, mlen);
  base = t2 + mwlen;
  for (u = 2; u < ((unsigned)1 << win_len); u ++) {
   __SMACK_code(
    "assume {:loop_invariant} "
    "$eq.i64("
      "@"
      ", "
      "$add.i64("
     "@"
     ", "
     "$mul.i64(4, "
       "$mul.i64(@, $sub.i64(@, 1))"
     ")"
      ")"
    ") == 1;",
    base, t2, mwlen, u
   );
   br_i31_montymul(base + mwlen, base, x, m, m0i);
   base += mwlen;
  }
 }
 br_i31_zero(x, m[0]);
 x[(m[0] + 31) >> 5] = 1;
 br_i31_muladd_small(x, 0, m);
 acc = 0;
 acc_len = 0;
 const unsigned char *e_init = e;
 size_t elen_init = elen;
 while (acc_len > 0 || elen > 0) {
  __SMACK_code(
   "assume {:loop_invariant} {:custom \"e_buffer_consistency\"} "
   "{:free_var @} {:e @} {:e_init @} {:elen @} {:elen_init @} "
   "$and.i1("
    "$ule.i64(@, @), "
    "$eq.i64(@, $add.i64(@, $sub.i64(@, @))) "
   ") == 1;",
   e, e, e_init, elen, elen_init,
   elen, elen_init,
   e, e_init, elen_init, elen
  );
  int i, k;
  uint32_t bits;
  k = win_len;
  if (acc_len < win_len) {
   if (elen > 0) {
    acc = (acc << 8) | *e ++;
    elen --;
    acc_len += 8;
   } else {
    k = acc_len;
   }
  }
  bits = (acc >> (acc_len - k)) & (((uint32_t)1 << k) - 1);
  acc_len -= k;
  for (i = 0; i < k; i ++) {
   br_i31_montymul(t1, x, x, m, m0i);
   memcpy(x, t1, mlen);
  }
  if (win_len > 1) {
   br_i31_zero(t2, m[0]);
   base = t2 + mwlen;
   for (u = 1; u < ((uint32_t)1 << k); u ++) {
    uint32_t mask;
    mask = -EQ(u, bits);
    for (v = 1; v < mwlen; v ++) {
     t2[v] |= mask & base[v];
    }
    base += mwlen;
   }
  }
  br_i31_montymul(t1, x, t2, m, m0i);
  br_ccopy(NEQ(bits, 0), x, t1, mlen);
 }
 br_i31_from_monty(x, m, m0i);
 return 1;
}
void
br_i31_montymul(uint32_t *d, const uint32_t *x, const uint32_t *y,
 const uint32_t *m, uint32_t m0i)
{
 size_t len, len4, u, v;
 uint32_t dh;
 len = (m[0] + 31) >> 5;
 len4 = len & ~(size_t)3;
 br_i31_zero(d, m[0]);
 dh = 0;
 for (u = 0; u < len; u ++) {
  uint32_t f, xu;
  uint64_t r;
  xu = x[u + 1];
  f = (((uint32_t)((d[1] + (((uint32_t)(x[u + 1]) * (uint32_t)(y[1])) & (uint32_t)0x7FFFFFFF))) * (uint32_t)(m0i)) & (uint32_t)0x7FFFFFFF);
  r = 0;
  for (v = 0; v < len4; v += 4) {
   uint64_t z;
   z = (uint64_t)d[v + 1] + ((uint64_t)(xu) * (uint64_t)(y[v + 1]))
    + ((uint64_t)(f) * (uint64_t)(m[v + 1])) + r;
   r = z >> 31;
   d[v + 0] = (uint32_t)z & 0x7FFFFFFF;
   z = (uint64_t)d[v + 2] + ((uint64_t)(xu) * (uint64_t)(y[v + 2]))
    + ((uint64_t)(f) * (uint64_t)(m[v + 2])) + r;
   r = z >> 31;
   d[v + 1] = (uint32_t)z & 0x7FFFFFFF;
   z = (uint64_t)d[v + 3] + ((uint64_t)(xu) * (uint64_t)(y[v + 3]))
    + ((uint64_t)(f) * (uint64_t)(m[v + 3])) + r;
   r = z >> 31;
   d[v + 2] = (uint32_t)z & 0x7FFFFFFF;
   z = (uint64_t)d[v + 4] + ((uint64_t)(xu) * (uint64_t)(y[v + 4]))
    + ((uint64_t)(f) * (uint64_t)(m[v + 4])) + r;
   r = z >> 31;
   d[v + 3] = (uint32_t)z & 0x7FFFFFFF;
  }
  for (; v < len; v ++) {
   uint64_t z;
   z = (uint64_t)d[v + 1] + ((uint64_t)(xu) * (uint64_t)(y[v + 1]))
    + ((uint64_t)(f) * (uint64_t)(m[v + 1])) + r;
   r = z >> 31;
   d[v] = (uint32_t)z & 0x7FFFFFFF;
  }
  dh += r;
  d[len] = dh & 0x7FFFFFFF;
  dh >>= 31;
 }
 d[0] = m[0];
 br_i31_sub(d, m, NEQ(dh, 0) | NOT(br_i31_sub(d, m, 0)));
}
void
br_i31_muladd_small(uint32_t *x, uint32_t z, const uint32_t *m)
{
 uint32_t m_bitlen;
 unsigned mblr;
 size_t u, mlen;
 uint32_t a0, a1, b0, hi, g, q, tb;
 uint32_t under, over;
 uint32_t cc;
 m_bitlen = m[0];
 if (m_bitlen == 0) {
  return;
 }
 if (m_bitlen <= 31) {
  uint32_t lo;
  hi = x[1] >> 1;
  lo = (x[1] << 31) | z;
  x[1] = br_rem(hi, lo, m[1]);
  return;
 }
 mlen = (m_bitlen + 31) >> 5;
 mblr = (unsigned)m_bitlen & 31;
 hi = x[mlen];
 if (mblr == 0) {
  a0 = x[mlen];
  g_memmove(x + 2, x + 1, (mlen - 1) * sizeof *x);
  x[1] = z;
  a1 = x[mlen];
  b0 = m[mlen];
 } else {
  a0 = ((x[mlen] << (31 - mblr)) | (x[mlen - 1] >> mblr))
   & 0x7FFFFFFF;
  g_memmove(x + 2, x + 1, (mlen - 1) * sizeof *x);
  x[1] = z;
  a1 = ((x[mlen] << (31 - mblr)) | (x[mlen - 1] >> mblr))
   & 0x7FFFFFFF;
  b0 = ((m[mlen] << (31 - mblr)) | (m[mlen - 1] >> mblr))
   & 0x7FFFFFFF;
 }
 g = br_div(a0 >> 1, a1 | (a0 << 31), b0);
 q = MUX(EQ(a0, b0), 0x7FFFFFFF, MUX(EQ(g, 0), 0, g - 1));
 cc = 0;
 tb = 1;
 for (u = 1; u <= mlen; u ++) {
  uint32_t mw, zw, xw, nxw;
  uint64_t zl;
  mw = m[u];
  zl = ((uint64_t)(mw) * (uint64_t)(q)) + cc;
  cc = (uint32_t)(zl >> 31);
  zw = (uint32_t)zl & (uint32_t)0x7FFFFFFF;
  xw = x[u];
  nxw = xw - zw;
  cc += nxw >> 31;
  nxw &= 0x7FFFFFFF;
  x[u] = nxw;
  tb = MUX(EQ(nxw, mw), tb, GT(nxw, mw));
 }
 over = GT(cc, hi);
 under = ~over & (tb | GT(hi, cc));
 br_i31_add(x, m, over);
 br_i31_sub(x, m, under);
}
uint32_t
br_i31_ninv31(uint32_t x)
{
 uint32_t y;
 y = 2 - x;
 y *= 2 - y * x;
 y *= 2 - y * x;
 y *= 2 - y * x;
 y *= 2 - y * x;
 return MUX(x & 1, -y, 0) & 0x7FFFFFFF;
}
void
br_i31_rshift(uint32_t *x, int count)
{
 size_t u, len;
 uint32_t r;
 len = (x[0] + 31) >> 5;
 if (len == 0) {
  return;
 }
 r = x[1] >> count;
 for (u = 2; u <= len; u ++) {
  uint32_t w;
  w = x[u];
  x[u - 1] = ((w << (31 - count)) | r) & 0x7FFFFFFF;
  r = w >> count;
 }
 x[len] = r;
}
uint32_t
br_i31_sub(uint32_t *a, const uint32_t *b, uint32_t ctl)
{
 uint32_t cc;
 size_t u, m;
 cc = 0;
 m = (a[0] + 63) >> 5;
 for (u = 1; u < m; u ++) {
  uint32_t aw, bw, naw;
  aw = a[u];
  bw = b[u];
  naw = aw - bw - cc;
  cc = naw >> 31;
  a[u] = MUX(ctl, naw & 0x7FFFFFFF, aw);
 }
 return cc;
}
void
br_i31_to_monty(uint32_t *x, const uint32_t *m)
{
 uint32_t k;
 for (k = (m[0] + 31) >> 5; k > 0; k --) {
  br_i31_muladd_small(x, 0, m);
 }
}
uint32_t
br_divrem(uint32_t hi, uint32_t lo, uint32_t d, uint32_t *r)
{
 uint32_t q;
 uint32_t ch, cf;
 int k;
 q = 0;
 ch = EQ(hi, d);
 hi = MUX(ch, 0, hi);
 for (k = 31; k > 0; k --) {
  int j;
  uint32_t w, ctl, hi2, lo2;
  j = 32 - k;
  w = (hi << j) | (lo >> k);
  ctl = NOT(GT(d, w)) | (hi >> k);
  hi2 = (w - d) >> j;
  lo2 = lo - (d << k);
  hi = MUX(ctl, hi2, hi);
  lo = MUX(ctl, lo2, lo);
  q |= ctl << k;
 }
 cf = NOT(GT(d, lo)) | hi;
 q |= cf;
 *r = MUX(cf, lo - d, lo);
 return q;
}
static inline size_t
block_size(const br_hash_class *dig)
{
 unsigned ls;
 ls = (unsigned)(dig->desc >> 23)
  & 0x0F;
 return (size_t)1 << ls;
}
static void
process_key(const br_hash_class **hc, void *ks,
 const void *key, size_t key_len, unsigned bb)
{
 unsigned char tmp[256];
 size_t blen, u;
 blen = block_size(*hc);
 memcpy(tmp, key, key_len);
 for (u = 0; u < key_len; u ++) {
  tmp[u] ^= (unsigned char)bb;
 }
 memset(tmp + key_len, bb, blen - key_len);
 generic_hash_init((*hc)->init, hc);
 generic_hash_update((*hc)->update, hc, tmp, blen);
 generic_hash_state((*hc)->state, hc, ks);
}
void
br_hmac_key_init(br_hmac_key_context *kc,
 const br_hash_class *dig, const void *key, size_t key_len)
{
 br_hash_compat_context hc;
 unsigned char kbuf[64];
 kc->dig_vtable = dig;
 hc.vtable = dig;
 if (key_len > block_size(dig)) {
  generic_hash_init(dig->init, &hc.vtable);
  generic_hash_update(dig->update, &hc.vtable, key, key_len);
  generic_hash_out(dig->out, &hc.vtable, kbuf);
  key = kbuf;
  key_len = br_digest_size(dig);
 }
 process_key(&hc.vtable, kc->ksi, key, key_len, 0x36);
 process_key(&hc.vtable, kc->kso, key, key_len, 0x5C);
}
void
br_hmac_init(br_hmac_context *ctx,
 const br_hmac_key_context *kc, size_t out_len)
{
 const br_hash_class *dig;
 size_t blen, hlen;
 dig = kc->dig_vtable;
 blen = block_size(dig);
 generic_hash_init(dig->init, &ctx->dig.vtable);
 generic_hash_set_state(dig->set_state, &ctx->dig.vtable, kc->ksi, (uint64_t)blen);
 memcpy(ctx->kso, kc->kso, sizeof kc->kso);
 hlen = br_digest_size(dig);
 if (out_len > 0 && out_len < hlen) {
  hlen = out_len;
 }
 ctx->out_len = hlen;
}
void
br_hmac_update(br_hmac_context *ctx, const void *data, size_t len)
{
 generic_hash_update(ctx->dig.vtable->update, &ctx->dig.vtable, data, len);
}
size_t
br_hmac_out(const br_hmac_context *ctx, void *out)
{
 const br_hash_class *dig;
 br_hash_compat_context hc;
 unsigned char tmp[64];
 size_t blen, hlen;
 dig = ctx->dig.vtable;
 generic_hash_out(dig->out, &ctx->dig.vtable, tmp);
 blen = block_size(dig);
 generic_hash_init(dig->init, &hc.vtable);
 generic_hash_set_state(dig->set_state, &hc.vtable, ctx->kso, (uint64_t)blen);
 hlen = br_digest_size(dig);
 generic_hash_update(dig->update, &hc.vtable, tmp, hlen);
 generic_hash_out(dig->out, &hc.vtable, tmp);
 memcpy(out, tmp, ctx->out_len);
 return ctx->out_len;
}
void
br_hmac_drbg_init(br_hmac_drbg_context *ctx,
 const br_hash_class *digest_class, const void *seed, size_t len)
{
 size_t hlen;
 ctx->vtable = &br_hmac_drbg_vtable;
 hlen = br_digest_size(digest_class);
 memset(ctx->K, 0x00, hlen);
 memset(ctx->V, 0x01, hlen);
 ctx->digest_class = digest_class;
 br_hmac_drbg_update(ctx, seed, len);
}
void
br_hmac_drbg_generate(br_hmac_drbg_context *ctx, void *out, size_t len)
{
 printf("in br_hmac_drbg_generate\n");
 const br_hash_class *dig;
 br_hmac_key_context kc;
 br_hmac_context hc;
 size_t hlen;
 unsigned char *buf;
 unsigned char x;
 dig = ctx->digest_class;
 hlen = br_digest_size(dig);
 br_hmac_key_init(&kc, dig, ctx->K, hlen);
 buf = out;
 while (len > 0) {
  size_t clen;
  br_hmac_init(&hc, &kc, 0);
  br_hmac_update(&hc, ctx->V, hlen);
  br_hmac_out(&hc, ctx->V);
  clen = hlen;
  if (clen > len) {
   clen = len;
  }
  memcpy(buf, ctx->V, clen);
  buf += clen;
  len -= clen;
 }
 br_hmac_init(&hc, &kc, 0);
 br_hmac_update(&hc, ctx->V, hlen);
 x = 0x00;
 br_hmac_update(&hc, &x, 1);
 br_hmac_out(&hc, ctx->K);
 br_hmac_key_init(&kc, dig, ctx->K, hlen);
 br_hmac_init(&hc, &kc, 0);
 br_hmac_update(&hc, ctx->V, hlen);
 br_hmac_out(&hc, ctx->V);
}
void
br_hmac_drbg_update(br_hmac_drbg_context *ctx, const void *seed, size_t len)
{
 printf("br_hmac_drbg_update: %p\n", ctx);
 const br_hash_class *dig;
 br_hmac_key_context kc;
 br_hmac_context hc;
 size_t hlen;
 unsigned char x;
 dig = ctx->digest_class;
 hlen = br_digest_size(dig);
 br_hmac_key_init(&kc, dig, ctx->K, hlen);
 br_hmac_init(&hc, &kc, 0);
 br_hmac_update(&hc, ctx->V, hlen);
 x = 0x00;
 br_hmac_update(&hc, &x, 1);
 br_hmac_update(&hc, seed, len);
 br_hmac_out(&hc, ctx->K);
 br_hmac_key_init(&kc, dig, ctx->K, hlen);
 br_hmac_init(&hc, &kc, 0);
 br_hmac_update(&hc, ctx->V, hlen);
 br_hmac_out(&hc, ctx->V);
 if (len == 0) {
  return;
 }
 br_hmac_init(&hc, &kc, 0);
 br_hmac_update(&hc, ctx->V, hlen);
 x = 0x01;
 br_hmac_update(&hc, &x, 1);
 br_hmac_update(&hc, seed, len);
 br_hmac_out(&hc, ctx->K);
 br_hmac_key_init(&kc, dig, ctx->K, hlen);
 br_hmac_init(&hc, &kc, 0);
 br_hmac_update(&hc, ctx->V, hlen);
 br_hmac_out(&hc, ctx->V);
}
const br_prng_class br_hmac_drbg_vtable = {
 sizeof(br_hmac_drbg_context),
 (void (*)(const br_prng_class **, const void *, const void *, size_t))
  &br_hmac_drbg_init,
 (void (*)(const br_prng_class **, void *, size_t))
  &br_hmac_drbg_generate,
 (void (*)(const br_prng_class **, const void *, size_t))
  &br_hmac_drbg_update
};
typedef __useconds_t useconds_t;
typedef __socklen_t socklen_t;
extern ssize_t write (int __fd, const void *__buf, size_t __n)
                                         ;
extern char **__environ;
enum
  {
    _PC_LINK_MAX,
    _PC_MAX_CANON,
    _PC_MAX_INPUT,
    _PC_NAME_MAX,
    _PC_PATH_MAX,
    _PC_PIPE_BUF,
    _PC_CHOWN_RESTRICTED,
    _PC_NO_TRUNC,
    _PC_VDISABLE,
    _PC_SYNC_IO,
    _PC_ASYNC_IO,
    _PC_PRIO_IO,
    _PC_SOCK_MAXBUF,
    _PC_FILESIZEBITS,
    _PC_REC_INCR_XFER_SIZE,
    _PC_REC_MAX_XFER_SIZE,
    _PC_REC_MIN_XFER_SIZE,
    _PC_REC_XFER_ALIGN,
    _PC_ALLOC_SIZE_MIN,
    _PC_SYMLINK_MAX,
    _PC_2_SYMLINKS
  };
enum
  {
    _SC_ARG_MAX,
    _SC_CHILD_MAX,
    _SC_CLK_TCK,
    _SC_NGROUPS_MAX,
    _SC_OPEN_MAX,
    _SC_STREAM_MAX,
    _SC_TZNAME_MAX,
    _SC_JOB_CONTROL,
    _SC_SAVED_IDS,
    _SC_REALTIME_SIGNALS,
    _SC_PRIORITY_SCHEDULING,
    _SC_TIMERS,
    _SC_ASYNCHRONOUS_IO,
    _SC_PRIORITIZED_IO,
    _SC_SYNCHRONIZED_IO,
    _SC_FSYNC,
    _SC_MAPPED_FILES,
    _SC_MEMLOCK,
    _SC_MEMLOCK_RANGE,
    _SC_MEMORY_PROTECTION,
    _SC_MESSAGE_PASSING,
    _SC_SEMAPHORES,
    _SC_SHARED_MEMORY_OBJECTS,
    _SC_AIO_LISTIO_MAX,
    _SC_AIO_MAX,
    _SC_AIO_PRIO_DELTA_MAX,
    _SC_DELAYTIMER_MAX,
    _SC_MQ_OPEN_MAX,
    _SC_MQ_PRIO_MAX,
    _SC_VERSION,
    _SC_PAGESIZE,
    _SC_RTSIG_MAX,
    _SC_SEM_NSEMS_MAX,
    _SC_SEM_VALUE_MAX,
    _SC_SIGQUEUE_MAX,
    _SC_TIMER_MAX,
    _SC_BC_BASE_MAX,
    _SC_BC_DIM_MAX,
    _SC_BC_SCALE_MAX,
    _SC_BC_STRING_MAX,
    _SC_COLL_WEIGHTS_MAX,
    _SC_EQUIV_CLASS_MAX,
    _SC_EXPR_NEST_MAX,
    _SC_LINE_MAX,
    _SC_RE_DUP_MAX,
    _SC_CHARCLASS_NAME_MAX,
    _SC_2_VERSION,
    _SC_2_C_BIND,
    _SC_2_C_DEV,
    _SC_2_FORT_DEV,
    _SC_2_FORT_RUN,
    _SC_2_SW_DEV,
    _SC_2_LOCALEDEF,
    _SC_PII,
    _SC_PII_XTI,
    _SC_PII_SOCKET,
    _SC_PII_INTERNET,
    _SC_PII_OSI,
    _SC_POLL,
    _SC_SELECT,
    _SC_UIO_MAXIOV,
    _SC_IOV_MAX = _SC_UIO_MAXIOV,
    _SC_PII_INTERNET_STREAM,
    _SC_PII_INTERNET_DGRAM,
    _SC_PII_OSI_COTS,
    _SC_PII_OSI_CLTS,
    _SC_PII_OSI_M,
    _SC_T_IOV_MAX,
    _SC_THREADS,
    _SC_THREAD_SAFE_FUNCTIONS,
    _SC_GETGR_R_SIZE_MAX,
    _SC_GETPW_R_SIZE_MAX,
    _SC_LOGIN_NAME_MAX,
    _SC_TTY_NAME_MAX,
    _SC_THREAD_DESTRUCTOR_ITERATIONS,
    _SC_THREAD_KEYS_MAX,
    _SC_THREAD_STACK_MIN,
    _SC_THREAD_THREADS_MAX,
    _SC_THREAD_ATTR_STACKADDR,
    _SC_THREAD_ATTR_STACKSIZE,
    _SC_THREAD_PRIORITY_SCHEDULING,
    _SC_THREAD_PRIO_INHERIT,
    _SC_THREAD_PRIO_PROTECT,
    _SC_THREAD_PROCESS_SHARED,
    _SC_NPROCESSORS_CONF,
    _SC_NPROCESSORS_ONLN,
    _SC_PHYS_PAGES,
    _SC_AVPHYS_PAGES,
    _SC_ATEXIT_MAX,
    _SC_PASS_MAX,
    _SC_XOPEN_VERSION,
    _SC_XOPEN_XCU_VERSION,
    _SC_XOPEN_UNIX,
    _SC_XOPEN_CRYPT,
    _SC_XOPEN_ENH_I18N,
    _SC_XOPEN_SHM,
    _SC_2_CHAR_TERM,
    _SC_2_C_VERSION,
    _SC_2_UPE,
    _SC_XOPEN_XPG2,
    _SC_XOPEN_XPG3,
    _SC_XOPEN_XPG4,
    _SC_CHAR_BIT,
    _SC_CHAR_MAX,
    _SC_CHAR_MIN,
    _SC_INT_MAX,
    _SC_INT_MIN,
    _SC_LONG_BIT,
    _SC_WORD_BIT,
    _SC_MB_LEN_MAX,
    _SC_NZERO,
    _SC_SSIZE_MAX,
    _SC_SCHAR_MAX,
    _SC_SCHAR_MIN,
    _SC_SHRT_MAX,
    _SC_SHRT_MIN,
    _SC_UCHAR_MAX,
    _SC_UINT_MAX,
    _SC_ULONG_MAX,
    _SC_USHRT_MAX,
    _SC_NL_ARGMAX,
    _SC_NL_LANGMAX,
    _SC_NL_MSGMAX,
    _SC_NL_NMAX,
    _SC_NL_SETMAX,
    _SC_NL_TEXTMAX,
    _SC_XBS5_ILP32_OFF32,
    _SC_XBS5_ILP32_OFFBIG,
    _SC_XBS5_LP64_OFF64,
    _SC_XBS5_LPBIG_OFFBIG,
    _SC_XOPEN_LEGACY,
    _SC_XOPEN_REALTIME,
    _SC_XOPEN_REALTIME_THREADS,
    _SC_ADVISORY_INFO,
    _SC_BARRIERS,
    _SC_BASE,
    _SC_C_LANG_SUPPORT,
    _SC_C_LANG_SUPPORT_R,
    _SC_CLOCK_SELECTION,
    _SC_CPUTIME,
    _SC_THREAD_CPUTIME,
    _SC_DEVICE_IO,
    _SC_DEVICE_SPECIFIC,
    _SC_DEVICE_SPECIFIC_R,
    _SC_FD_MGMT,
    _SC_FIFO,
    _SC_PIPE,
    _SC_FILE_ATTRIBUTES,
    _SC_FILE_LOCKING,
    _SC_FILE_SYSTEM,
    _SC_MONOTONIC_CLOCK,
    _SC_MULTI_PROCESS,
    _SC_SINGLE_PROCESS,
    _SC_NETWORKING,
    _SC_READER_WRITER_LOCKS,
    _SC_SPIN_LOCKS,
    _SC_REGEXP,
    _SC_REGEX_VERSION,
    _SC_SHELL,
    _SC_SIGNALS,
    _SC_SPAWN,
    _SC_SPORADIC_SERVER,
    _SC_THREAD_SPORADIC_SERVER,
    _SC_SYSTEM_DATABASE,
    _SC_SYSTEM_DATABASE_R,
    _SC_TIMEOUTS,
    _SC_TYPED_MEMORY_OBJECTS,
    _SC_USER_GROUPS,
    _SC_USER_GROUPS_R,
    _SC_2_PBS,
    _SC_2_PBS_ACCOUNTING,
    _SC_2_PBS_LOCATE,
    _SC_2_PBS_MESSAGE,
    _SC_2_PBS_TRACK,
    _SC_SYMLOOP_MAX,
    _SC_STREAMS,
    _SC_2_PBS_CHECKPOINT,
    _SC_V6_ILP32_OFF32,
    _SC_V6_ILP32_OFFBIG,
    _SC_V6_LP64_OFF64,
    _SC_V6_LPBIG_OFFBIG,
    _SC_HOST_NAME_MAX,
    _SC_TRACE,
    _SC_TRACE_EVENT_FILTER,
    _SC_TRACE_INHERIT,
    _SC_TRACE_LOG,
    _SC_LEVEL1_ICACHE_SIZE,
    _SC_LEVEL1_ICACHE_ASSOC,
    _SC_LEVEL1_ICACHE_LINESIZE,
    _SC_LEVEL1_DCACHE_SIZE,
    _SC_LEVEL1_DCACHE_ASSOC,
    _SC_LEVEL1_DCACHE_LINESIZE,
    _SC_LEVEL2_CACHE_SIZE,
    _SC_LEVEL2_CACHE_ASSOC,
    _SC_LEVEL2_CACHE_LINESIZE,
    _SC_LEVEL3_CACHE_SIZE,
    _SC_LEVEL3_CACHE_ASSOC,
    _SC_LEVEL3_CACHE_LINESIZE,
    _SC_LEVEL4_CACHE_SIZE,
    _SC_LEVEL4_CACHE_ASSOC,
    _SC_LEVEL4_CACHE_LINESIZE,
    _SC_IPV6 = _SC_LEVEL1_ICACHE_SIZE + 50,
    _SC_RAW_SOCKETS,
    _SC_V7_ILP32_OFF32,
    _SC_V7_ILP32_OFFBIG,
    _SC_V7_LP64_OFF64,
    _SC_V7_LPBIG_OFFBIG,
    _SC_SS_REPL_MAX,
    _SC_TRACE_EVENT_NAME_MAX,
    _SC_TRACE_NAME_MAX,
    _SC_TRACE_SYS_MAX,
    _SC_TRACE_USER_EVENT_MAX,
    _SC_XOPEN_STREAMS,
    _SC_THREAD_ROBUST_PRIO_INHERIT,
    _SC_THREAD_ROBUST_PRIO_PROTECT,
    _SC_MINSIGSTKSZ,
    _SC_SIGSTKSZ
  };
enum
  {
    _CS_PATH,
    _CS_V6_WIDTH_RESTRICTED_ENVS,
    _CS_GNU_LIBC_VERSION,
    _CS_GNU_LIBPTHREAD_VERSION,
    _CS_V5_WIDTH_RESTRICTED_ENVS,
    _CS_V7_WIDTH_RESTRICTED_ENVS,
    _CS_LFS_CFLAGS = 1000,
    _CS_LFS_LDFLAGS,
    _CS_LFS_LIBS,
    _CS_LFS_LINTFLAGS,
    _CS_LFS64_CFLAGS,
    _CS_LFS64_LDFLAGS,
    _CS_LFS64_LIBS,
    _CS_LFS64_LINTFLAGS,
    _CS_XBS5_ILP32_OFF32_CFLAGS = 1100,
    _CS_XBS5_ILP32_OFF32_LDFLAGS,
    _CS_XBS5_ILP32_OFF32_LIBS,
    _CS_XBS5_ILP32_OFF32_LINTFLAGS,
    _CS_XBS5_ILP32_OFFBIG_CFLAGS,
    _CS_XBS5_ILP32_OFFBIG_LDFLAGS,
    _CS_XBS5_ILP32_OFFBIG_LIBS,
    _CS_XBS5_ILP32_OFFBIG_LINTFLAGS,
    _CS_XBS5_LP64_OFF64_CFLAGS,
    _CS_XBS5_LP64_OFF64_LDFLAGS,
    _CS_XBS5_LP64_OFF64_LIBS,
    _CS_XBS5_LP64_OFF64_LINTFLAGS,
    _CS_XBS5_LPBIG_OFFBIG_CFLAGS,
    _CS_XBS5_LPBIG_OFFBIG_LDFLAGS,
    _CS_XBS5_LPBIG_OFFBIG_LIBS,
    _CS_XBS5_LPBIG_OFFBIG_LINTFLAGS,
    _CS_POSIX_V6_ILP32_OFF32_CFLAGS,
    _CS_POSIX_V6_ILP32_OFF32_LDFLAGS,
    _CS_POSIX_V6_ILP32_OFF32_LIBS,
    _CS_POSIX_V6_ILP32_OFF32_LINTFLAGS,
    _CS_POSIX_V6_ILP32_OFFBIG_CFLAGS,
    _CS_POSIX_V6_ILP32_OFFBIG_LDFLAGS,
    _CS_POSIX_V6_ILP32_OFFBIG_LIBS,
    _CS_POSIX_V6_ILP32_OFFBIG_LINTFLAGS,
    _CS_POSIX_V6_LP64_OFF64_CFLAGS,
    _CS_POSIX_V6_LP64_OFF64_LDFLAGS,
    _CS_POSIX_V6_LP64_OFF64_LIBS,
    _CS_POSIX_V6_LP64_OFF64_LINTFLAGS,
    _CS_POSIX_V6_LPBIG_OFFBIG_CFLAGS,
    _CS_POSIX_V6_LPBIG_OFFBIG_LDFLAGS,
    _CS_POSIX_V6_LPBIG_OFFBIG_LIBS,
    _CS_POSIX_V6_LPBIG_OFFBIG_LINTFLAGS,
    _CS_POSIX_V7_ILP32_OFF32_CFLAGS,
    _CS_POSIX_V7_ILP32_OFF32_LDFLAGS,
    _CS_POSIX_V7_ILP32_OFF32_LIBS,
    _CS_POSIX_V7_ILP32_OFF32_LINTFLAGS,
    _CS_POSIX_V7_ILP32_OFFBIG_CFLAGS,
    _CS_POSIX_V7_ILP32_OFFBIG_LDFLAGS,
    _CS_POSIX_V7_ILP32_OFFBIG_LIBS,
    _CS_POSIX_V7_ILP32_OFFBIG_LINTFLAGS,
    _CS_POSIX_V7_LP64_OFF64_CFLAGS,
    _CS_POSIX_V7_LP64_OFF64_LDFLAGS,
    _CS_POSIX_V7_LP64_OFF64_LIBS,
    _CS_POSIX_V7_LP64_OFF64_LINTFLAGS,
    _CS_POSIX_V7_LPBIG_OFFBIG_CFLAGS,
    _CS_POSIX_V7_LPBIG_OFFBIG_LDFLAGS,
    _CS_POSIX_V7_LPBIG_OFFBIG_LIBS,
    _CS_POSIX_V7_LPBIG_OFFBIG_LINTFLAGS,
    _CS_V6_ENV,
    _CS_V7_ENV
  };
extern char *optarg;
extern int optind;
extern int opterr;
extern int optopt;
int fake_getentropy(unsigned char *tmp, size_t len) {
 for (size_t i = 0; i < len; ++i) {
  tmp[i] = (unsigned char)(i + 1);
 }
 return 0;
}
static int
seeder_getentropy(const br_prng_class **ctx)
{
 unsigned char tmp[32];
 if (fake_getentropy(tmp, sizeof tmp) == 0) {
  g_prng_update((*ctx)->update, ctx, tmp, sizeof tmp);
  return 1;
 }
 return 0;
}
br_prng_seeder
br_prng_seeder_system(const char **name)
{
 if (name != ((void*)0)) {
  *name = "getentropy";
 }
 return &seeder_getentropy;
}
br_rsa_pkcs1_vrfy
br_rsa_pkcs1_vrfy_get_default(void)
{
 return &br_rsa_i31_pkcs1_vrfy;
}
br_rsa_public
br_rsa_public_get_default(void)
{
 return &br_rsa_i31_public;
}
uint32_t
br_rsa_i31_pkcs1_vrfy(const unsigned char *x, size_t xlen,
 const unsigned char *hash_oid, size_t hash_len,
 const br_rsa_public_key *pk, unsigned char *hash_out)
{
 unsigned char sig[4096 >> 3];
 if (xlen > (sizeof sig)) {
  return 0;
 }
 memcpy(sig, x, xlen);
 if (!br_rsa_i31_public(sig, xlen, pk)) {
  return 0;
 }
 return br_rsa_pkcs1_sig_unpad(sig, xlen, hash_oid, hash_len, hash_out);
}
uint32_t
br_rsa_i31_public(unsigned char *x, size_t xlen,
 const br_rsa_public_key *pk)
{
 const unsigned char *n;
 size_t nlen;
 uint32_t tmp[1 + (4 * (2 + ((4096 + 30) / 31)))];
 uint32_t *m, *a, *t;
 size_t fwlen;
 long z;
 uint32_t m0i, r;
 n = pk->n;
 nlen = pk->nlen;
 while (nlen > 0 && *n == 0) {
  n ++;
  nlen --;
 }
 if (nlen == 0 || nlen > (4096 >> 3) || xlen != nlen) {
  return 0;
 }
 z = (long)nlen << 3;
 fwlen = 1;
 while (z > 0) {
  z -= 31;
  fwlen ++;
 }
 fwlen += (fwlen & 1);
 m = tmp;
 a = m + fwlen;
 t = m + 2 * fwlen;
 br_i31_decode(m, n, nlen);
 m0i = br_i31_ninv31(m[1]);
 r = m0i & 1;
 r &= br_i31_decode_mod(a, x, xlen, m);
 br_i31_modpow_opt(a, pk->e, pk->elen, m, m0i, t, (4 * (2 + ((4096 + 30) / 31))) - 2 * fwlen);
 br_i31_encode(x, xlen, a);
 return r;
}
uint32_t
br_rsa_pkcs1_sig_unpad(const unsigned char *sig, size_t sig_len,
 const unsigned char *hash_oid, size_t hash_len,
 unsigned char *hash_out)
{
 static const unsigned char pad1[] = {
  0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
 };
 unsigned char pad2[43];
 size_t u, x2, x3, pad_len, zlen;
 if (sig_len < 11) {
  return 0;
 } printf("sig_len: %d\n", sig_len);
 if (g_memcmp(sig, pad1, sizeof pad1) != 0) {
  return 0;
 }
 for (u = sizeof pad1; u < sig_len; u ++) {
  if (sig[u] != 0xFF) {
   break;
  }
 }
 if (hash_oid == ((void*)0)) {
  if (sig_len - u != hash_len + 1 || sig[u] != 0x00) {
   return 0;
  }
 } else {
  x3 = hash_oid[0]; printf("x3: %d\n", x3);
  pad_len = x3 + 9;
  memset(pad2, 0, pad_len);
  zlen = sig_len - u - hash_len; printf("zlen: %d\n", zlen); printf("pad_len: %d\n", pad_len);
  if (zlen == pad_len) {
   x2 = x3 + 2;
  } else if (zlen == pad_len + 2) {
   x2 = x3 + 4;
   pad_len = zlen;
   pad2[pad_len - 4] = 0x05;
  } else {
   return 0;
  }
  pad2[1] = 0x30;
  pad2[2] = x2 + hash_len + 4;
  pad2[3] = 0x30;
  pad2[4] = x2;
  pad2[5] = 0x06;
  memcpy(pad2 + 6, hash_oid, x3 + 1); printf("pad2: \n"); for (int i = 0; i < x3 + 1; i++) { printf("%02x", hash_oid[i]); } printf("\n");
  pad2[pad_len - 2] = 0x04;
  pad2[pad_len - 1] = hash_len;
  if (g_memcmp(pad2, sig + u, pad_len) != 0) {
   return 0;
  }
 }
 memcpy(hash_out, sig + sig_len - hash_len, hash_len); printf("hash_out: \n"); for (int i = 0; i < hash_len; i++) { printf("%02x", hash_out[i]); } printf("\n");
 return 1;
}
int g_read(void* fn_pointer, void *read_context,
  unsigned char *data, size_t len){
 if (fn_pointer == &sock_read) {
  return sock_read(read_context, data, len);
 } else {
  printf("g_read: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
int g_write(void* fn_pointer, void *write_context,
  unsigned char *data, size_t len){
 if (fn_pointer == &sock_write) {
  return sock_write(write_context, data, len);
 } else {
  printf("g_write: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
size_t g_do_sign(void *fn_pointer, const br_ssl_client_certificate_class **pctx,
  int hash_id, size_t hv_len, unsigned char *data, size_t len){
 printf("g_do_sign: %p\n", fn_pointer);
 __VERIFIER_assume(0);
}
uint32_t g_mul(void *fn_pointer, unsigned char *G, size_t Glen,
  const unsigned char *x, size_t xlen, int curve){
 if (fn_pointer == &ec_all_m31_api_mul) {
  return ec_all_m31_api_mul(G, Glen, x, xlen, curve);
 } else {
  printf("g_mul: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
size_t g_mulgen(void *fn_pointer, unsigned char *R,
  const unsigned char *x, size_t xlen, int curve){
 if (fn_pointer == &ec_all_m31_api_mulgen) {
  return ec_all_m31_api_mulgen(R, x, xlen, curve);
 } else {
  printf("g_mulgen: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
const unsigned char *g_order(void *fn_pointer, int curve, size_t *len){
 if (fn_pointer == &ec_all_m31_api_order) {
  return ec_all_m31_api_order(curve, len);
 } else {
  printf("g_order: %p, curve: %d\n", fn_pointer, curve);
  __VERIFIER_assume(0);
 }
}
size_t g_xoff(void *fn_pointer, int curve, size_t *len){
 if (fn_pointer == &ec_all_m31_api_xoff) {
  return ec_all_m31_api_xoff(curve, len);
 } else {
  printf("g_xoff: %p, curve: %d\n", fn_pointer, curve);
  __VERIFIER_assume(0);
 }
}
uint32_t g_irsavrfy(void *fn_pointer, const unsigned char *x, size_t xlen,
 const unsigned char *hash_oid, size_t hash_len,
 const br_rsa_public_key *pk, unsigned char *hash_out){
 if (fn_pointer == &br_rsa_i31_pkcs1_vrfy) {
  return br_rsa_i31_pkcs1_vrfy(x, xlen, hash_oid, hash_len, pk, hash_out);
 } else {
  printf("g_irsavrfy: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
const br_x509_pkey *g_get_pkey(void *fn_pointer,
  const br_x509_class *const *ctx, unsigned *usages){
 if (fn_pointer == &xm_get_pkey) {
  return xm_get_pkey(ctx, usages);
 } else {
  printf("g_get_pkey: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void g_prf(void *fn_pointer, void *dst, size_t len,
 const void *secret, size_t secret_len, const char *label,
 size_t seed_num, const br_tls_prf_seed_chunk *seed){
 if (fn_pointer == &br_tls12_sha256_prf) {
  return br_tls12_sha256_prf(dst, len, secret, secret_len, label, seed_num, seed);
 } else {
  printf("g_prf: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void g_choose(void *fn_pointer, const br_ssl_client_certificate_class **pctx,
  const br_ssl_client_context *cc, uint32_t auth_types,
  br_ssl_client_certificate *choices){
 printf("g_choose: %p\n", fn_pointer);
 __VERIFIER_assume(0);
}
void g_start_chain(void *fn_pointer, const br_x509_class **ctx,
  const char *server_name){
 if (fn_pointer == &xm_start_chain) {
  xm_start_chain(ctx, server_name);
 } else {
  printf("g_start_chain: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void g_start_cert(void *fn_pointer, const br_x509_class **ctx,
  uint32_t cert_type){
 if (fn_pointer == &xm_start_cert) {
  xm_start_cert(ctx, cert_type);
 } else {
  printf("g_start_cert: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void g_append(void *fn_pointer, const br_x509_class **ctx,
  const void *data, size_t len){
 if (fn_pointer == &xm_append) {
  xm_append(ctx, data, len);
 } else {
  printf("g_append: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void g_end_cert(void *fn_pointer, const br_x509_class **ctx){
 if (fn_pointer == &xm_end_cert) {
  xm_end_cert(ctx);
 } else {
  printf("g_end_cert: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
unsigned g_end_chain(void *fn_pointer, const br_x509_class **ctx){
 if (fn_pointer == &xm_end_chain) {
  return xm_end_chain(ctx);
 } else {
  printf("g_end_chain: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void generic_max_plaintext(void *fn_pointer, const br_sslrec_out_class *const *ctx, size_t *start, size_t *end)
{
 if (fn_pointer == &clear_max_plaintext) {
  clear_max_plaintext(ctx, start, end);
 }
 else if (fn_pointer == &chapol_max_plaintext) {
  chapol_max_plaintext(ctx, start, end);
 }
 else {
  printf("generic_max_plaintext: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void generic_enc_init(void *fn_pointer, const br_block_cbcenc_class **ctx,
  const void *key, size_t key_len){
 if (fn_pointer == &br_aes_ct64_cbcenc_init) {
  br_aes_ct64_cbcenc_init(ctx, key, key_len);
 } else{
  __VERIFIER_assume(0);
 }
}
uint32_t g_br_block_ctr_run(void *fn_pointer, const br_block_ctr_class *const *ctx,
  const void *iv, uint32_t cc, void *data, size_t len){
 if (fn_pointer == &br_aes_ct64_ctr_run) {
  return br_aes_ct64_ctr_run(ctx, iv, cc, data, len);
 } else{
  __VERIFIER_assume(0);
 }
}
unsigned char *generic_encrypt(void *fn_pointer, const br_sslrec_out_class **ctx,
  int record_type, unsigned version,
  void *plaintext, size_t *len){
 printf("generic_encrypt: %p\n", fn_pointer);
 if (fn_pointer == &clear_encrypt) {
  printf("clear_encrypt: %p\n", fn_pointer);
  return clear_encrypt(ctx, record_type, version, plaintext, len);
 }
 else if (fn_pointer == &chapol_encrypt) {
  return chapol_encrypt(ctx, record_type, version, plaintext, len);
 }
 else {
  printf("generic_encrypt: %p, %p, %p\n", fn_pointer, clear_encrypt, &clear_encrypt);
  __VERIFIER_assume(0);
 }
}
unsigned char *generic_decrypt(void *fn_pointer, const br_sslrec_in_class **ctx,
  int record_type, unsigned version,
  void *ciphertext, size_t *len){
 if (fn_pointer == &chapol_decrypt) {
  return chapol_decrypt(ctx, record_type, version, ciphertext, len);
 }
 else {
  __VERIFIER_assume(0);
 }
}
void generic_ipoly(void *fn_pointer, const void *key, const void *iv,
 void *data, size_t len, const void *aad, size_t aad_len,
 void *tag, br_chacha20_run ichacha, int encrypt){
 if (fn_pointer == &br_poly1305_ctmul_run) {
  br_poly1305_ctmul_run(key, iv, data, len, aad, aad_len, tag, ichacha, encrypt);
 } else {
  __VERIFIER_assume(0);
 }
}
uint32_t generic_chacha(void *fn_pointer, const void *key,
 const void *iv, uint32_t cc, void *data, size_t len){
 if (fn_pointer == &br_chacha20_ct_run) {
  return br_chacha20_ct_run(key, iv, cc, data, len);
 } else {
  printf("generic_chacha: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void g_br_block_init(void *fn_pointer, const br_block_cbcenc_class *const *ctx,
  const void *key, size_t key_len){
 if (fn_pointer == &br_aes_ct64_ctrcbc_init) {
  br_aes_ct64_ctrcbc_init(ctx, key, key_len);
 } else {
  printf("g_br_block_init: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void generic_hash_init(void *fn_pointer, const br_hash_class **ctx){
 if (fn_pointer == &br_sha256_init) {
  br_sha256_init(ctx);
 }
 else if (fn_pointer == &br_sha384_init) {
  br_sha384_init(ctx);
 }
 else if (fn_pointer == &br_sha1_init) {
  br_sha1_init(ctx);
 }
 else if (fn_pointer == &br_md5_init) {
  br_md5_init(ctx);
 }
 else if (fn_pointer == &br_sha224_init) {
  br_sha224_init(ctx);
 }
 else if (fn_pointer == &br_sha512_init) {
  br_sha512_init(ctx);
 }
 else {
  printf("generic_hash_init: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void generic_hash_update(void *fn_pointer, const br_hash_class *const *ctx, const void *data, size_t len){
 if (fn_pointer == &br_sha224_update) {
  br_sha224_update(ctx, data, len);
 }
 else if (fn_pointer == &br_sha384_update) {
  br_sha384_update(ctx, data, len);
 }
 else if (fn_pointer == &br_sha1_update) {
  br_sha1_update(ctx, data, len);
 }
 else if (fn_pointer == &br_md5_update) {
  br_md5_update(ctx, data, len);
 }
 else if (fn_pointer == &br_sha224_update) {
  br_sha224_update(ctx, data, len);
 }
 else {
  printf("generic_hash_update: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void generic_hash_out(void *fn_pointer, const br_hash_class *const *ctx, void *dst){
 if (fn_pointer == &br_sha256_out) {
  br_sha256_out(ctx, dst);
 }
 else if (fn_pointer == &br_sha384_out) {
  br_sha384_out(ctx, dst);
 }
 else if (fn_pointer == &br_sha1_out) {
  br_sha1_out(ctx, dst);
 }
 else if (fn_pointer == &br_md5_out) {
  br_md5_out(ctx, dst);
 }
 else if (fn_pointer == &br_sha224_out) {
  br_sha224_out(ctx, dst);
 }
 else {
  printf("generic_hash_out: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
uint64_t generic_hash_state(void *fn_pointer, const br_hash_class *const *ctx, void *out){
 if (fn_pointer == &br_sha224_state) {
  return br_sha224_state(ctx, out);
 }
 else if (fn_pointer == &br_sha384_state) {
  return br_sha384_state(ctx, out);
 }
 else if (fn_pointer == &br_sha1_state) {
  return br_sha1_state(ctx, out);
 }
 else if (fn_pointer == &br_md5_state) {
  return br_md5_state(ctx, out);
 }
 else if (fn_pointer == &br_sha224_state) {
  return br_sha224_state(ctx, out);
 }
 else {
  printf("generic_hash_state: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void generic_hash_set_state(void *fn_pointer, const br_hash_class *const *ctx, void *stb, uint64_t count){
 if (fn_pointer == &br_sha224_set_state) {
  br_sha224_set_state(ctx, stb, count);
 }
 else if (fn_pointer == &br_sha384_set_state) {
  br_sha384_set_state(ctx, stb, count);
 }
 else if (fn_pointer == &br_sha1_set_state) {
  br_sha1_set_state(ctx, stb, count);
 }
 else if (fn_pointer == &br_md5_set_state) {
  br_md5_set_state(ctx, stb, count);
 }
 else if (fn_pointer == &br_sha224_set_state) {
  br_sha224_set_state(ctx, stb, count);
 }
 else {
  printf("generic_set_state: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
int generic_check_length(void *fn_pointer, const br_sslrec_in_class **ctx, size_t len){
 if (fn_pointer == &chapol_check_length) {
  return chapol_check_length(ctx, len);
 }
 else {
  printf("generic_check_length: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
uint32_t generic_muladd(void *fn_pointer, unsigned char *A, const unsigned char *B, size_t len,
 const unsigned char *x, size_t xlen,
 const unsigned char *y, size_t ylen, int curve){
 __VERIFIER_assume(0);
}
void g_generator(void *fn_pointer, int curve, size_t *len){
 if (fn_pointer == &ec_all_m31_api_generator) {
  ec_all_m31_api_generator(curve, len);
 } else {
  printf("g_generator: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
uint32_t g_do_keyx(void *fn_pointer, const br_ssl_client_certificate_class **pctx,
  unsigned char *data, size_t *len){
 printf("g_do_keyx: %p\n", fn_pointer);
 __VERIFIER_assume(0);
}
uint32_t g_iecdsa(void *fn_pointer, const br_ec_impl *impl,
 const void *hash, size_t hash_len,
 const br_ec_public_key *pk, const void *sig, size_t sig_len){
 if (fn_pointer == &br_ecdsa_i31_vrfy_asn1) {
  return br_ecdsa_i31_vrfy_asn1(impl, hash, hash_len, pk, sig, sig_len);
 } else {
  printf("g_iecdsa: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
uint32_t g_irsa(void *fn_pointer,
 const void *x, size_t xlen,
 const unsigned char *hash_oid, size_t hash_len,
 const br_rsa_public_key *pk, unsigned char *hash_out){
 if (fn_pointer == &br_rsa_i31_pkcs1_vrfy) {
  return br_rsa_i31_pkcs1_vrfy(x, xlen, hash_oid, hash_len, pk, hash_out);
 } else {
  printf("g_irsa: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void br_hash_dn_init(void *fn_pointer, const br_hash_class *const *ctx){
 if (fn_pointer == &br_sha256_init) {
  br_sha256_init(ctx);
 } else {
  printf("br_hash_dn_init: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void br_hash_dn_update(void *fn_pointer, const br_hash_class *const *ctx, const void *data, size_t len){
 if (fn_pointer == &br_sha224_update) {
  br_sha224_update(ctx, data, len);
 } else {
  printf("br_hash_dn_update: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void br_hash_dn_out(void *fn_pointer, const br_hash_class *const *ctx, void *dst){
 if (fn_pointer == &br_sha256_out) {
  br_sha256_out(ctx, dst);
 } else {
  printf("br_hash_dn_out: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
void generic_hs_run(void *fn_pointer, void *cc){
 if (fn_pointer == &br_ssl_hs_client_run) {
  br_ssl_hs_client_run(cc);
 }
 else {
  __VERIFIER_assume(0);
 }
}
void g_append_name(void *fn_pointer, const br_ssl_client_certificate_class **pctx,
  const unsigned char *data, size_t len){
 printf("g_append_name: %p\n", fn_pointer);
 __VERIFIER_assume(0);
}
void g_start_name_list(void *fn_pointer, const br_ssl_client_certificate_class **pctx){
 printf("g_start_name_list: %p\n", fn_pointer);
 __VERIFIER_assume(0);
}
void g_end_name_list(void *fn_pointer, const br_ssl_client_certificate_class **pctx){
 printf("g_end_name_list: %p\n", fn_pointer);
 __VERIFIER_assume(0);
}
void g_start_name(void *fn_pointer, const br_ssl_client_certificate_class **pctx, size_t len){
 printf("g_start_name: %p\n", fn_pointer);
 __VERIFIER_assume(0);
}
void g_end_name(void *fn_pointer, const br_ssl_client_certificate_class **pctx){
 printf("g_end_name: %p\n", fn_pointer);
 __VERIFIER_assume(0);
}
void g_prng_update(void *fn_pointer, const br_prng_class **ctx,
  const void *seed, size_t seed_len){
 if (fn_pointer == &br_hmac_drbg_update) {
  br_hmac_drbg_update(ctx, seed, seed_len);
 } else {
  printf("g_prng_update: %p\n", fn_pointer);
  __VERIFIER_assume(0);
 }
}
int g_time(void *fn_pointer, void *tctx,
 uint32_t not_before_days, uint32_t not_before_seconds,
 uint32_t not_after_days, uint32_t not_after_seconds){
 __VERIFIER_assume(0);
}
void
br_tls_phash(void *dst, size_t len,
 const br_hash_class *dig,
 const void *secret, size_t secret_len, const char *label,
 size_t seed_num, const br_tls_prf_seed_chunk *seed)
{
 unsigned char *buf;
 unsigned char tmp[64], a[64];
 br_hmac_key_context kc;
 br_hmac_context hc;
 size_t label_len, hlen, u;
 if (len == 0) {
  return;
 }
 buf = dst;
 for (label_len = 0; label[label_len]; label_len ++);
 hlen = br_digest_size(dig);
 br_hmac_key_init(&kc, dig, secret, secret_len);
 br_hmac_init(&hc, &kc, 0);
 br_hmac_update(&hc, label, label_len);
 for (u = 0; u < seed_num; u ++) {
  br_hmac_update(&hc, seed[u].data, seed[u].len);
 }
 br_hmac_out(&hc, a);
 for (;;) {
  br_hmac_init(&hc, &kc, 0);
  br_hmac_update(&hc, a, hlen);
  br_hmac_update(&hc, label, label_len);
  for (u = 0; u < seed_num; u ++) {
   br_hmac_update(&hc, seed[u].data, seed[u].len);
  }
  br_hmac_out(&hc, tmp);
  for (u = 0; u < hlen && u < len; u ++) {
   buf[u] ^= tmp[u];
  }
  buf += u;
  len -= u;
  if (len == 0) {
   return;
  }
  br_hmac_init(&hc, &kc, 0);
  br_hmac_update(&hc, a, hlen);
  br_hmac_out(&hc, a);
 }
}
void
br_tls10_prf(void *dst, size_t len,
 const void *secret, size_t secret_len, const char *label,
 size_t seed_num, const br_tls_prf_seed_chunk *seed)
{
 const unsigned char *s1;
 size_t slen;
 s1 = secret;
 slen = (secret_len + 1) >> 1;
 memset(dst, 0, len);
 br_tls_phash(dst, len, &br_md5_vtable,
  s1, slen, label, seed_num, seed);
 br_tls_phash(dst, len, &br_sha1_vtable,
  s1 + secret_len - slen, slen, label, seed_num, seed);
}
void
br_tls12_sha256_prf(void *dst, size_t len,
 const void *secret, size_t secret_len, const char *label,
 size_t seed_num, const br_tls_prf_seed_chunk *seed)
{
 memset(dst, 0, len);
 br_tls_phash(dst, len, &br_sha256_vtable,
  secret, secret_len, label, seed_num, seed);
}
void
br_tls12_sha384_prf(void *dst, size_t len,
 const void *secret, size_t secret_len, const char *label,
 size_t seed_num, const br_tls_prf_seed_chunk *seed)
{
 memset(dst, 0, len);
 br_tls_phash(dst, len, &br_sha384_vtable,
  secret, secret_len, label, seed_num, seed);
}
void
br_ssl_client_zero(br_ssl_client_context *cc)
{
 memset(cc, 0, sizeof *cc);
}
int
br_ssl_client_reset(br_ssl_client_context *cc,
 const char *server_name, int resume_session)
{
 size_t n;
 br_ssl_engine_set_buffer(&cc->eng, ((void*)0), 0, 0);
 printf("after set buffer\n");
 cc->eng.version_out = cc->eng.version_min;
 if (!resume_session) {
  br_ssl_client_forget_session(cc);
 }
 if (!br_ssl_engine_init_rand(&cc->eng)) {
  return 0;
 }
 cc->eng.reneg = 0;
 if (server_name == ((void*)0)) {
  cc->eng.server_name[0] = 0;
 } else {
  n = g_strlen(server_name) + 1;
  if (n > sizeof cc->eng.server_name) {
   br_ssl_engine_fail(&cc->eng, 1);
   return 0;
  }
  memcpy(cc->eng.server_name, server_name, n);
 }
 br_ssl_engine_hs_reset(&cc->eng,
  br_ssl_hs_client_init_main, br_ssl_hs_client_run);
 return br_ssl_engine_last_error(&cc->eng) == 0;
}
void
br_ssl_client_set_default_rsapub(br_ssl_client_context *cc)
{
 br_ssl_client_set_rsapub(cc, br_rsa_public_get_default());
}
void
br_ssl_client_init_full(br_ssl_client_context *cc,
 br_x509_minimal_context *xc,
 const br_x509_trust_anchor *trust_anchors, size_t trust_anchors_num)
{
 static const uint16_t suites[] = {
  0xCCA9,
  0xCCA8,
  0xC02B,
  0xC02F,
  0xC02C,
  0xC030,
  0xC0AC,
  0xC0AD,
  0xC0AE,
  0xC0AF,
  0xC023,
  0xC027,
  0xC024,
  0xC028,
  0xC009,
  0xC013,
  0xC00A,
  0xC014,
  0xC02D,
  0xC031,
  0xC02E,
  0xC032,
  0xC025,
  0xC029,
  0xC026,
  0xC02A,
  0xC004,
  0xC00E,
  0xC005,
  0xC00F,
  0x009C,
  0x009D,
  0xC09C,
  0xC09D,
  0xC0A0,
  0xC0A1,
  0x003C,
  0x003D,
  0x002F,
  0x0035,
  0xC008,
  0xC012,
  0xC003,
  0xC00D,
  0x000A
 };
 static const br_hash_class *hashes[] = {
  &br_md5_vtable,
  &br_sha1_vtable,
  &br_sha224_vtable,
  &br_sha256_vtable,
  &br_sha384_vtable,
  &br_sha512_vtable
 };
 int id;
 br_ssl_client_zero(cc);
 br_ssl_engine_set_versions(&cc->eng, 0x0301, 0x0303);
 br_x509_minimal_init(xc, &br_sha256_vtable,
  trust_anchors, trust_anchors_num);
 br_ssl_engine_set_suites(&cc->eng, suites,
  (sizeof suites) / (sizeof suites[0]));
 br_ssl_client_set_default_rsapub(cc);
 br_ssl_engine_set_default_rsavrfy(&cc->eng);
 br_ssl_engine_set_default_ecdsa(&cc->eng);
 br_x509_minimal_set_rsa(xc, br_ssl_engine_get_rsavrfy(&cc->eng));
 br_x509_minimal_set_ecdsa(xc,
  br_ssl_engine_get_ec(&cc->eng),
  br_ssl_engine_get_ecdsa(&cc->eng));
 for (id = 1; id <= 6; id ++) {
  const br_hash_class *hc;
  hc = hashes[id - 1];
  br_ssl_engine_set_hash(&cc->eng, id, hc);
  br_x509_minimal_set_hash(xc, id, hc);
 }
 br_ssl_engine_set_x509(&cc->eng, &xc->vtable);
 br_ssl_engine_set_prf10(&cc->eng, &br_tls10_prf);
 br_ssl_engine_set_prf_sha256(&cc->eng, &br_tls12_sha256_prf);
 br_ssl_engine_set_prf_sha384(&cc->eng, &br_tls12_sha384_prf);
 br_ssl_engine_set_default_aes_cbc(&cc->eng);
 br_ssl_engine_set_default_aes_ccm(&cc->eng);
 br_ssl_engine_set_default_aes_gcm(&cc->eng);
 br_ssl_engine_set_default_des_cbc(&cc->eng);
 br_ssl_engine_set_default_chapol(&cc->eng);
}
void
br_ssl_engine_fail(br_ssl_engine_context *rc, int err)
{
 if (rc->iomode != 0) {
  rc->iomode = 0;
  rc->err = err;
 }
}
static void
make_ready_in(br_ssl_engine_context *rc)
{
 rc->ixa = rc->ixb = 0;
 rc->ixc = 5;
 if (rc->iomode == 1) {
  rc->iomode = 3;
 }
}
static void
make_ready_out(br_ssl_engine_context *rc)
{
 size_t a, b;
 a = 5;
 b = rc->obuf_len - a;
 generic_max_plaintext(rc->out.vtable->max_plaintext, &rc->out.vtable, &a, &b);
 if ((b - a) > rc->max_frag_len) {
  b = a + rc->max_frag_len;
 }
 rc->oxa = a;
 rc->oxb = b;
 rc->oxc = a;
 if (rc->iomode == 2) {
  rc->iomode = 3;
 }
}
void
br_ssl_engine_set_buffer(br_ssl_engine_context *rc,
 void *buf, size_t buf_len, int bidi)
{
 if (buf == ((void*)0)) {
  br_ssl_engine_set_buffers_bidi(rc, ((void*)0), 0, ((void*)0), 0);
 } else {
  if (bidi) {
   size_t w;
   if (buf_len < (512 + 325
    + 512 + 85))
   {
    rc->iomode = 0;
    rc->err = 1;
    return;
   } else if (buf_len < (16384 + 325
    + 512 + 85))
   {
    w = 512 + 85;
   } else {
    w = buf_len - (16384 + 325);
   }
   br_ssl_engine_set_buffers_bidi(rc,
    buf, buf_len - w,
    (unsigned char *)buf + w, w);
  } else {
   br_ssl_engine_set_buffers_bidi(rc,
    buf, buf_len, ((void*)0), 0);
  }
 }
}
void
br_ssl_engine_set_buffers_bidi(br_ssl_engine_context *rc,
 void *ibuf, size_t ibuf_len, void *obuf, size_t obuf_len)
{
 rc->iomode = 3;
 rc->incrypt = 0;
 rc->err = 0;
 rc->version_in = 0;
 rc->record_type_in = 0;
 rc->version_out = 0;
 rc->record_type_out = 0;
 if (ibuf == ((void*)0)) {
  if (rc->ibuf == ((void*)0)) {
   br_ssl_engine_fail(rc, 1);
  }
 } else {
  unsigned u;
  rc->ibuf = ibuf;
  rc->ibuf_len = ibuf_len;
  if (obuf == ((void*)0)) {
   obuf = ibuf;
   obuf_len = ibuf_len;
  }
  rc->obuf = obuf;
  rc->obuf_len = obuf_len;
  for (u = 14; u >= 9; u --) {
   size_t flen;
   flen = (size_t)1 << u;
   if (obuf_len >= flen + 85
    && ibuf_len >= flen + 325)
   {
    break;
   }
  }
  if (u == 8) {
   br_ssl_engine_fail(rc, 1);
   return;
  } else if (u == 13) {
   u = 12;
  }
  rc->max_frag_len = (size_t)1 << u;
  rc->log_max_frag_len = u;
  rc->peer_log_max_frag_len = 0;
 }
 rc->out.vtable = &br_sslrec_out_clear_vtable;
 make_ready_in(rc);
 make_ready_out(rc);
}
static void
engine_clearbuf(br_ssl_engine_context *rc)
{
 make_ready_in(rc);
 make_ready_out(rc);
}
static int
rng_init(br_ssl_engine_context *cc)
{
 const br_hash_class *h;
 if (cc->rng_init_done != 0) {
  return 1;
 }
 h = br_multihash_getimpl(&cc->mhash, 4);
 if (!h) {
  h = br_multihash_getimpl(&cc->mhash, 5);
  if (!h) {
   h = br_multihash_getimpl(&cc->mhash,
    2);
   if (!h) {
    br_ssl_engine_fail(cc, 2);
    return 0;
   }
  }
 }
 br_hmac_drbg_init(&cc->rng, h, ((void*)0), 0);
 cc->rng_init_done = 1;
 return 1;
}
int
br_ssl_engine_init_rand(br_ssl_engine_context *cc)
{
 if (!rng_init(cc)) {
  return 0;
 }
 if (!cc->rng_os_rand_done) {
  br_prng_seeder sd;
  sd = br_prng_seeder_system(((void*)0));
  if (sd != 0 && sd(&cc->rng.vtable)) {
   cc->rng_init_done = 2;
  }
  cc->rng_os_rand_done = 1;
 }
 if (cc->rng_init_done < 2) {
  br_ssl_engine_fail(cc, 8);
  return 0;
 }
 return 1;
}
static unsigned char *
recvrec_buf(const br_ssl_engine_context *rc, size_t *len)
{
 if (rc->shutdown_recv) {
  *len = 0;
  return ((void*)0);
 }
 switch (rc->iomode) {
 case 1:
 case 3:
  if (rc->ixa == rc->ixb) {
   size_t z;
   z = rc->ixc;
   if (z > rc->ibuf_len - rc->ixa) {
    z = rc->ibuf_len - rc->ixa;
   }
   *len = z;
   return rc->ibuf + rc->ixa;
  }
  break;
 }
 *len = 0;
 return ((void*)0);
}
static void
recvrec_ack(br_ssl_engine_context *rc, size_t len)
{
 unsigned char *pbuf;
 size_t pbuf_len;
 if (rc->iomode == 3 && rc->ibuf == rc->obuf) {
  rc->iomode = 1;
 }
 rc->ixb = (rc->ixa += len);
 rc->ixc -= len;
 if (rc->ixa < 5) {
  return;
 }
 if (rc->ixa == 5) {
  unsigned version;
  unsigned rlen;
  rc->record_type_in = rc->ibuf[0];
  version = br_dec16be(rc->ibuf + 1);
  if ((version >> 8) != 3) {
   br_ssl_engine_fail(rc, 3);
   return;
  }
  if (rc->version_in != 0 && rc->version_in != version) {
   br_ssl_engine_fail(rc, 4);
   return;
  }
  rc->version_in = version;
  rlen = br_dec16be(rc->ibuf + 3);
  if (rc->incrypt) {
   if (!generic_check_length(rc->in.vtable->check_length, &rc->in.vtable, rlen))
   {
    br_ssl_engine_fail(rc, 5);
    return;
   }
   if (rlen > (rc->ibuf_len - 5)) {
    br_ssl_engine_fail(rc, 6);
    return;
   }
  } else {
   if (rlen > 16384) {
    br_ssl_engine_fail(rc, 5);
    return;
   }
  }
  if (rlen == 0) {
   make_ready_in(rc);
  } else {
   rc->ixa = rc->ixb = 5;
   rc->ixc = rlen;
  }
  return;
 }
 if (!rc->incrypt) {
  rc->ixa = 5;
  return;
 }
 if (rc->ixc != 0) {
  return;
 }
 pbuf_len = rc->ixa - 5;
 pbuf = generic_decrypt(rc->in.vtable->decrypt, &rc->in.vtable,
  rc->record_type_in, rc->version_in, rc->ibuf + 5, &pbuf_len);
 if (pbuf == 0) {
  br_ssl_engine_fail(rc, 7);
  return;
 }
 rc->ixa = (size_t)(pbuf - rc->ibuf);
 rc->ixb = rc->ixa + pbuf_len;
 if (rc->ixa == rc->ixb) {
  make_ready_in(rc);
 }
}
int
br_ssl_engine_recvrec_finished(const br_ssl_engine_context *rc)
{
 switch (rc->iomode) {
 case 1:
 case 3:
  return rc->ixc == 0 || rc->ixa < 5;
 default:
  return 1;
 }
}
static unsigned char *
recvpld_buf(const br_ssl_engine_context *rc, size_t *len)
{
 switch (rc->iomode) {
 case 1:
 case 3:
  *len = rc->ixb - rc->ixa;
  return (*len == 0) ? ((void*)0) : (rc->ibuf + rc->ixa);
 default:
  *len = 0;
  return ((void*)0);
 }
}
static void
recvpld_ack(br_ssl_engine_context *rc, size_t len)
{
 rc->ixa += len;
 if (rc->ixa == rc->ixb) {
  if (rc->ixc == 0) {
   make_ready_in(rc);
  } else {
   rc->ixa = rc->ixb = 5;
  }
 }
}
static unsigned char *
sendpld_buf(const br_ssl_engine_context *rc, size_t *len)
{
 switch (rc->iomode) {
 case 2:
 case 3:
  *len = rc->oxb - rc->oxa;
  return (*len == 0) ? ((void*)0) : (rc->obuf + rc->oxa);
 default:
  *len = 0;
  return ((void*)0);
 }
}
static void
sendpld_flush(br_ssl_engine_context *rc, int force)
{
 size_t xlen;
 unsigned char *buf;
 if (rc->oxa == rc->oxb) {
  return;
 }
 xlen = rc->oxa - rc->oxc;
 if (xlen == 0 && !force) {
  return;
 }
 buf = generic_encrypt(rc->out.vtable->encrypt, &rc->out.vtable,
  rc->record_type_out, rc->version_out,
  rc->obuf + rc->oxc, &xlen);
 rc->oxb = rc->oxa = (size_t)(buf - rc->obuf);
 rc->oxc = rc->oxa + xlen;
}
static void
sendpld_ack(br_ssl_engine_context *rc, size_t len)
{
 if (rc->iomode == 3 && rc->ibuf == rc->obuf) {
  rc->iomode = 2;
 }
 rc->oxa += len;
 if (rc->oxa >= rc->oxb) {
  rc->oxb = rc->oxa + 1;
  sendpld_flush(rc, 0);
 }
}
static unsigned char *
sendrec_buf(const br_ssl_engine_context *rc, size_t *len)
{
 switch (rc->iomode) {
 case 2:
 case 3:
  if (rc->oxc > rc->oxa) {
   *len = rc->oxc - rc->oxa;
   return rc->obuf + rc->oxa;
  }
  break;
 }
 *len = 0;
 return ((void*)0);
}
static void
sendrec_ack(br_ssl_engine_context *rc, size_t len)
{
 rc->oxb = (rc->oxa += len);
 if (rc->oxa == rc->oxc) {
  make_ready_out(rc);
 }
}
static inline int
has_rec_tosend(const br_ssl_engine_context *rc)
{
 return rc->oxa == rc->oxb && rc->oxa != rc->oxc;
}
void
clear_max_plaintext(const br_sslrec_out_clear_context *cc,
 size_t *start, size_t *end)
{
 size_t len;
 (void)cc;
 len = *end - *start;
 if (len > 16384) {
  *end = *start + 16384;
 }
}
unsigned char *
clear_encrypt(br_sslrec_out_clear_context *cc,
 int record_type, unsigned version, void *data, size_t *data_len)
{
 unsigned char *buf;
 (void)cc;
 buf = (unsigned char *)data - 5;
 buf[0] = record_type;
 br_enc16be(buf + 1, version);
 br_enc16be(buf + 3, *data_len);
 *data_len += 5;
 return buf;
}
const br_sslrec_out_class br_sslrec_out_clear_vtable = {
 sizeof(br_sslrec_out_clear_context),
 (void (*)(const br_sslrec_out_class *const *, size_t *, size_t *))
  &clear_max_plaintext,
 (unsigned char *(*)(const br_sslrec_out_class **,
  int, unsigned, void *, size_t *))
  &clear_encrypt
};
void
br_ssl_engine_set_suites(br_ssl_engine_context *cc,
 const uint16_t *suites, size_t suites_num)
{
 if ((suites_num * sizeof *suites) > sizeof cc->suites_buf) {
  br_ssl_engine_fail(cc, 1);
  return;
 }
 memcpy(cc->suites_buf, suites, suites_num * sizeof *suites);
 cc->suites_num = suites_num;
}
static void
jump_handshake(br_ssl_engine_context *cc, int action)
{
 for (;;) {
  size_t hlen_in, hlen_out;
  cc->hbuf_in = recvpld_buf(cc, &hlen_in);
  if (cc->hbuf_in != ((void*)0)
   && cc->record_type_in == 23)
  {
   hlen_in = 0;
  }
  cc->saved_hbuf_out = cc->hbuf_out = sendpld_buf(cc, &hlen_out);
  if (cc->hbuf_out != ((void*)0) && br_ssl_engine_has_pld_to_send(cc)) {
   hlen_out = 0;
  }
  cc->hlen_in = hlen_in;
  cc->hlen_out = hlen_out;
  cc->action = action;
  generic_hs_run(cc->hsrun, &cc->cpu);
  if (br_ssl_engine_closed(cc)) {
   return;
  }
  if (cc->hbuf_out != cc->saved_hbuf_out) {
   sendpld_ack(cc, cc->hbuf_out - cc->saved_hbuf_out);
  }
  if (hlen_in != cc->hlen_in) {
   recvpld_ack(cc, hlen_in - cc->hlen_in);
   if (cc->hlen_in == 0) {
    action = 0;
    continue;
   }
  }
  break;
 }
}
void
br_ssl_engine_flush_record(br_ssl_engine_context *cc)
{
 if (cc->hbuf_out != cc->saved_hbuf_out) {
  sendpld_ack(cc, cc->hbuf_out - cc->saved_hbuf_out);
 }
 if (br_ssl_engine_has_pld_to_send(cc)) {
  sendpld_flush(cc, 0);
 }
 cc->saved_hbuf_out = cc->hbuf_out = sendpld_buf(cc, &cc->hlen_out);
}
unsigned char *
br_ssl_engine_sendapp_buf(const br_ssl_engine_context *cc, size_t *len)
{
 if (!(cc->application_data & 1)) {
  *len = 0;
  return ((void*)0);
 }
 return sendpld_buf(cc, len);
}
void
br_ssl_engine_sendapp_ack(br_ssl_engine_context *cc, size_t len)
{
 sendpld_ack(cc, len);
}
unsigned char *
br_ssl_engine_recvapp_buf(const br_ssl_engine_context *cc, size_t *len)
{
 if (!(cc->application_data & 1)
  || cc->record_type_in != 23)
 {
  *len = 0;
  return ((void*)0);
 }
 return recvpld_buf(cc, len);
}
unsigned char *
br_ssl_engine_sendrec_buf(const br_ssl_engine_context *cc, size_t *len)
{
 return sendrec_buf(cc, len);
}
void
br_ssl_engine_sendrec_ack(br_ssl_engine_context *cc, size_t len)
{
 sendrec_ack(cc, len);
 if (len != 0 && !has_rec_tosend(cc)
  && (cc->record_type_out != 23
  || (cc->application_data & 1) == 0))
 {
  jump_handshake(cc, 0);
 }
}
unsigned char *
br_ssl_engine_recvrec_buf(const br_ssl_engine_context *cc, size_t *len)
{
 return recvrec_buf(cc, len);
}
void
br_ssl_engine_recvrec_ack(br_ssl_engine_context *cc, size_t len)
{
 unsigned char *buf;
 recvrec_ack(cc, len);
 if (br_ssl_engine_closed(cc)) {
  return;
 }
 buf = recvpld_buf(cc, &len);
 if (buf != ((void*)0)) {
  switch (cc->record_type_in) {
  case 20:
  case 21:
  case 22:
   jump_handshake(cc, 0);
   break;
  case 23:
   if (cc->application_data == 1) {
    break;
   }
   if (cc->application_data == 2) {
    recvpld_ack(cc, len);
    break;
   }
  default:
   br_ssl_engine_fail(cc, 10);
   break;
  }
 }
}
unsigned
br_ssl_engine_current_state(const br_ssl_engine_context *cc)
{
 unsigned s;
 size_t len;
 if (br_ssl_engine_closed(cc)) {
  return 0x0001;
 }
 s = 0;
 if (br_ssl_engine_sendrec_buf(cc, &len) != ((void*)0)) {
  s |= 0x0002;
 }
 if (br_ssl_engine_recvrec_buf(cc, &len) != ((void*)0)) {
  s |= 0x0004;
 }
 if (br_ssl_engine_sendapp_buf(cc, &len) != ((void*)0)) {
  s |= 0x0008;
 }
 if (br_ssl_engine_recvapp_buf(cc, &len) != ((void*)0)) {
  s |= 0x0010;
 }
 return s;
}
void
br_ssl_engine_flush(br_ssl_engine_context *cc, int force)
{
 if (!br_ssl_engine_closed(cc) && (cc->application_data & 1) != 0) {
  sendpld_flush(cc, force);
 }
}
void
br_ssl_engine_hs_reset(br_ssl_engine_context *cc,
 void (*hsinit)(void *), void (*hsrun)(void *))
{
 engine_clearbuf(cc);
 cc->cpu.dp = cc->dp_stack;
 cc->cpu.rp = cc->rp_stack;
 hsinit(&cc->cpu);
 cc->hsrun = hsrun;
 cc->shutdown_recv = 0;
 cc->application_data = 0;
 cc->alert = 0;
 jump_handshake(cc, 0);
}
br_tls_prf_impl
br_ssl_engine_get_PRF(br_ssl_engine_context *cc, int prf_id)
{
 if (cc->session.version >= 0x0303) {
  if (prf_id == 5) {
   return cc->prf_sha384;
  } else {
   return cc->prf_sha256;
  }
 } else {
  return cc->prf10;
 }
}
void
br_ssl_engine_compute_master(br_ssl_engine_context *cc,
 int prf_id, const void *pms, size_t pms_len)
{
 br_tls_prf_impl iprf;
 br_tls_prf_seed_chunk seed[2] = {
  { cc->client_random, sizeof cc->client_random },
  { cc->server_random, sizeof cc->server_random }
 };
 iprf = br_ssl_engine_get_PRF(cc, prf_id);
 g_prf(iprf, cc->session.master_secret, sizeof cc->session.master_secret,
   pms, pms_len, "master secret", 2, seed);
}
static void
compute_key_block(br_ssl_engine_context *cc, int prf_id,
 size_t half_len, unsigned char *kb)
{
 br_tls_prf_impl iprf;
 br_tls_prf_seed_chunk seed[2] = {
  { cc->server_random, sizeof cc->server_random },
  { cc->client_random, sizeof cc->client_random }
 };
 iprf = br_ssl_engine_get_PRF(cc, prf_id);
 g_prf(iprf, kb, half_len << 1,
  cc->session.master_secret, sizeof cc->session.master_secret,
  "key expansion", 2, seed);
}
void
br_ssl_engine_switch_cbc_in(br_ssl_engine_context *cc,
 int is_client, int prf_id, int mac_id,
 const br_block_cbcdec_class *bc_impl, size_t cipher_key_len)
{
 unsigned char kb[192];
 unsigned char *cipher_key, *mac_key, *iv;
 const br_hash_class *imh;
 size_t mac_key_len, mac_out_len, iv_len;
 imh = br_ssl_engine_get_hash(cc, mac_id);
 mac_out_len = (imh->desc >> 8) & 0x7F;
 mac_key_len = mac_out_len;
 if (cc->session.version >= 0x0302) {
  iv_len = 0;
 } else {
  iv_len = bc_impl->block_size;
 }
 compute_key_block(cc, prf_id,
  mac_key_len + cipher_key_len + iv_len, kb);
 if (is_client) {
  mac_key = &kb[mac_key_len];
  cipher_key = &kb[(mac_key_len << 1) + cipher_key_len];
  iv = &kb[((mac_key_len + cipher_key_len) << 1) + iv_len];
 } else {
  mac_key = &kb[0];
  cipher_key = &kb[mac_key_len << 1];
  iv = &kb[(mac_key_len + cipher_key_len) << 1];
 }
 if (iv_len == 0) {
  iv = ((void*)0);
 }
 in_cbc_init(&cc->in.cbc.vtable,
  bc_impl, cipher_key, cipher_key_len,
  imh, mac_key, mac_key_len, mac_out_len, iv);
 cc->incrypt = 1;
}
void
br_ssl_engine_switch_cbc_out(br_ssl_engine_context *cc,
 int is_client, int prf_id, int mac_id,
 const br_block_cbcenc_class *bc_impl, size_t cipher_key_len)
{
 unsigned char kb[192];
 unsigned char *cipher_key, *mac_key, *iv;
 const br_hash_class *imh;
 size_t mac_key_len, mac_out_len, iv_len;
 imh = br_ssl_engine_get_hash(cc, mac_id);
 mac_out_len = (imh->desc >> 8) & 0x7F;
 mac_key_len = mac_out_len;
 if (cc->session.version >= 0x0302) {
  iv_len = 0;
 } else {
  iv_len = bc_impl->block_size;
 }
 compute_key_block(cc, prf_id,
  mac_key_len + cipher_key_len + iv_len, kb);
 if (is_client) {
  mac_key = &kb[0];
  cipher_key = &kb[mac_key_len << 1];
  iv = &kb[(mac_key_len + cipher_key_len) << 1];
 } else {
  mac_key = &kb[mac_key_len];
  cipher_key = &kb[(mac_key_len << 1) + cipher_key_len];
  iv = &kb[((mac_key_len + cipher_key_len) << 1) + iv_len];
 }
 if (iv_len == 0) {
  iv = ((void*)0);
 }
 out_cbc_init(&cc->out.cbc.vtable,
  bc_impl, cipher_key, cipher_key_len,
  imh, mac_key, mac_key_len, mac_out_len, iv);
}
void
br_ssl_engine_switch_gcm_in(br_ssl_engine_context *cc,
 int is_client, int prf_id,
 const br_block_ctr_class *bc_impl, size_t cipher_key_len)
{
 unsigned char kb[72];
 unsigned char *cipher_key, *iv;
 compute_key_block(cc, prf_id, cipher_key_len + 4, kb);
 if (is_client) {
  cipher_key = &kb[cipher_key_len];
  iv = &kb[(cipher_key_len << 1) + 4];
 } else {
  cipher_key = &kb[0];
  iv = &kb[cipher_key_len << 1];
 }
 in_gcm_init(&cc->in.gcm.vtable.in,
  bc_impl, cipher_key, cipher_key_len, cc->ighash, iv);
 cc->incrypt = 1;
}
void
br_ssl_engine_switch_gcm_out(br_ssl_engine_context *cc,
 int is_client, int prf_id,
 const br_block_ctr_class *bc_impl, size_t cipher_key_len)
{
 unsigned char kb[72];
 unsigned char *cipher_key, *iv;
 compute_key_block(cc, prf_id, cipher_key_len + 4, kb);
 if (is_client) {
  cipher_key = &kb[0];
  iv = &kb[cipher_key_len << 1];
 } else {
  cipher_key = &kb[cipher_key_len];
  iv = &kb[(cipher_key_len << 1) + 4];
 }
 out_gcm_init(&cc->out.gcm.vtable.out,
  bc_impl, cipher_key, cipher_key_len, cc->ighash, iv);
}
void
br_ssl_engine_switch_chapol_in(br_ssl_engine_context *cc,
 int is_client, int prf_id)
{
 unsigned char kb[88];
 unsigned char *cipher_key, *iv;
 compute_key_block(cc, prf_id, 44, kb);
 if (is_client) {
  cipher_key = &kb[32];
  iv = &kb[76];
 } else {
  cipher_key = &kb[0];
  iv = &kb[64];
 }
 in_chapol_init(&cc->in.chapol.vtable.in,
  cc->ichacha, cc->ipoly, cipher_key, iv);
 cc->incrypt = 1;
}
void
br_ssl_engine_switch_chapol_out(br_ssl_engine_context *cc,
 int is_client, int prf_id)
{
 unsigned char kb[88];
 unsigned char *cipher_key, *iv;
 compute_key_block(cc, prf_id, 44, kb);
 if (is_client) {
  cipher_key = &kb[0];
  iv = &kb[64];
 } else {
  cipher_key = &kb[32];
  iv = &kb[76];
 }
 out_chapol_init(&cc->out.chapol.vtable.out,
  cc->ichacha, cc->ipoly, cipher_key, iv);
}
void
br_ssl_engine_switch_ccm_in(br_ssl_engine_context *cc,
 int is_client, int prf_id,
 const br_block_ctrcbc_class *bc_impl,
 size_t cipher_key_len, size_t tag_len)
{
 unsigned char kb[72];
 unsigned char *cipher_key, *iv;
 compute_key_block(cc, prf_id, cipher_key_len + 4, kb);
 if (is_client) {
  cipher_key = &kb[cipher_key_len];
  iv = &kb[(cipher_key_len << 1) + 4];
 } else {
  cipher_key = &kb[0];
  iv = &kb[cipher_key_len << 1];
 }
 in_ccm_init(&cc->in.ccm.vtable.in, bc_impl, cipher_key, cipher_key_len, iv, tag_len);
 cc->incrypt = 1;
}
void
br_ssl_engine_switch_ccm_out(br_ssl_engine_context *cc,
 int is_client, int prf_id,
 const br_block_ctrcbc_class *bc_impl,
 size_t cipher_key_len, size_t tag_len)
{
 unsigned char kb[72];
 unsigned char *cipher_key, *iv;
 compute_key_block(cc, prf_id, cipher_key_len + 4, kb);
 if (is_client) {
  cipher_key = &kb[0];
  iv = &kb[cipher_key_len << 1];
 } else {
  cipher_key = &kb[cipher_key_len];
  iv = &kb[(cipher_key_len << 1) + 4];
 }
 out_ccm_init(&cc->out.ccm.vtable.out,
  bc_impl, cipher_key, cipher_key_len, iv, tag_len);
}
void
br_ssl_engine_set_default_aes_cbc(br_ssl_engine_context *cc)
{
 br_ssl_engine_set_cbc(cc,
  &br_sslrec_in_cbc_vtable,
  &br_sslrec_out_cbc_vtable);
 br_ssl_engine_set_aes_cbc(cc,
  &br_aes_ct64_cbcenc_vtable,
  &br_aes_ct64_cbcdec_vtable);
}
void
br_ssl_engine_set_default_aes_ccm(br_ssl_engine_context *cc)
{
 br_ssl_engine_set_ccm(cc,
  &br_sslrec_in_ccm_vtable,
  &br_sslrec_out_ccm_vtable);
 br_ssl_engine_set_aes_ctrcbc(cc, &br_aes_ct64_ctrcbc_vtable);
}
void
br_ssl_engine_set_default_aes_gcm(br_ssl_engine_context *cc)
{
 br_ssl_engine_set_gcm(cc,
  &br_sslrec_in_gcm_vtable,
  &br_sslrec_out_gcm_vtable);
 br_ssl_engine_set_aes_ctr(cc, &br_aes_ct64_ctr_vtable);
 br_ssl_engine_set_ghash(cc, &br_ghash_ctmul64);
}
void
br_ssl_engine_set_default_chapol(br_ssl_engine_context *cc)
{
 br_ssl_engine_set_chapol(cc,
  &br_sslrec_in_chapol_vtable,
  &br_sslrec_out_chapol_vtable);
  br_ssl_engine_set_chacha20(cc, &br_chacha20_ct_run);
  br_ssl_engine_set_poly1305(cc, &br_poly1305_ctmul_run);
}
void
br_ssl_engine_set_default_des_cbc(br_ssl_engine_context *cc)
{
 br_ssl_engine_set_cbc(cc,
  &br_sslrec_in_cbc_vtable,
  &br_sslrec_out_cbc_vtable);
 br_ssl_engine_set_des_cbc(cc,
  &br_des_ct_cbcenc_vtable,
  &br_des_ct_cbcdec_vtable);
}
void
br_ssl_engine_set_default_ecdsa(br_ssl_engine_context *cc)
{
 br_ssl_engine_set_ec(cc, &br_ec_all_m31);
 br_ssl_engine_set_ecdsa(cc, &br_ecdsa_i31_vrfy_asn1);
}
void
br_ssl_engine_set_default_rsavrfy(br_ssl_engine_context *cc)
{
 br_ssl_engine_set_rsavrfy(cc, br_rsa_pkcs1_vrfy_get_default());
}
void br_ssl_hs_client_init_main(void *t0ctx);
void br_ssl_hs_client_run(void *t0ctx);
static int
verify_SKE_sig(br_ssl_client_context *ctx,
 int hash, int use_rsa, size_t sig_len)
{
 const br_x509_class **xc;
 const br_x509_pkey *pk;
 br_multihash_context mhc;
 unsigned char hv[64], head[4];
 size_t hv_len;
 xc = ctx->eng.x509ctx;
 pk = g_get_pkey((*xc)->get_pkey, xc, ((void*)0));
 br_multihash_zero(&mhc);
 br_multihash_copyimpl(&mhc, &ctx->eng.mhash);
 br_multihash_init(&mhc);
 br_multihash_update(&mhc,
  ctx->eng.client_random, sizeof ctx->eng.client_random);
 br_multihash_update(&mhc,
  ctx->eng.server_random, sizeof ctx->eng.server_random);
 head[0] = 3;
 head[1] = 0;
 head[2] = ctx->eng.ecdhe_curve;
 head[3] = ctx->eng.ecdhe_point_len;
 br_multihash_update(&mhc, head, sizeof head);
 br_multihash_update(&mhc,
  ctx->eng.ecdhe_point, ctx->eng.ecdhe_point_len);
 if (hash) {
  hv_len = br_multihash_out(&mhc, hash, hv);
  if (hv_len == 0) {
   return 26;
  }
 } else {
  if (!br_multihash_out(&mhc, 1, hv)
   || !br_multihash_out(&mhc, 2, hv + 16))
  {
   return 26;
  }
  hv_len = 36;
 }
 if (use_rsa) {
  unsigned char tmp[64];
  const unsigned char *hash_oid;
  if (hash) {
   hash_oid = HASH_OID[hash - 2];
  } else {
   hash_oid = ((void*)0);
  }
  if (!g_irsavrfy(ctx->eng.irsavrfy, ctx->eng.pad, sig_len,
   hash_oid, hv_len, &pk->key.rsa, tmp)
   || g_memcmp(tmp, hv, hv_len) != 0)
  {
   return 27;
  }
 } else {
  if (!g_iecdsa(ctx->eng.iecdsa, ctx->eng.iec, hv, hv_len, &pk->key.ec,
   ctx->eng.pad, sig_len))
  {
   return 27;
  }
 }
 return 0;
}
static int
make_pms_ecdh(br_ssl_client_context *ctx, unsigned ecdhe, int prf_id)
{
 int curve;
 unsigned char key[66], point[133];
 const unsigned char *order, *point_src;
 size_t glen, olen, point_len, xoff, xlen;
 unsigned char mask;
 if (ecdhe) {
  curve = ctx->eng.ecdhe_curve;
  point_src = ctx->eng.ecdhe_point;
  point_len = ctx->eng.ecdhe_point_len;
 } else {
  const br_x509_class **xc;
  const br_x509_pkey *pk;
  xc = ctx->eng.x509ctx;
  pk = g_get_pkey((*xc)->get_pkey, xc, ((void*)0));
  curve = pk->key.ec.curve;
  point_src = pk->key.ec.q;
  point_len = pk->key.ec.qlen;
 }
 if ((ctx->eng.iec->supported_curves & ((uint32_t)1 << curve)) == 0) {
  return -26;
 }
 order = g_order(ctx->eng.iec->order, curve, &olen);
 mask = 0xFF;
 while (mask >= order[0]) {
  mask >>= 1;
 }
 br_hmac_drbg_generate(&ctx->eng.rng, key, olen);
 __SMACK_values(key, 32);
 key[0] &= mask;
 key[olen - 1] |= 0x01;
 g_generator(ctx->eng.iec->generator, curve, &glen);
 if (glen != point_len) {
  return -26;
 }
 memcpy(point, point_src, glen);
 if (!g_mul(ctx->eng.iec->mul, point, glen, key, olen, curve)) {
  return -26;
 }
 xoff = g_xoff(ctx->eng.iec->xoff, curve, &xlen);
 br_ssl_engine_compute_master(&ctx->eng, prf_id, point + xoff, xlen);
 g_mulgen(ctx->eng.iec->mulgen, point, key, olen, curve);
 memcpy(ctx->eng.pad, point, glen);
 return (int)glen;
}
static int
make_pms_static_ecdh(br_ssl_client_context *ctx, int prf_id)
{
 unsigned char point[133];
 size_t point_len;
 const br_x509_class **xc;
 const br_x509_pkey *pk;
 xc = ctx->eng.x509ctx;
 pk = g_get_pkey((*xc)->get_pkey, xc, ((void*)0));
 point_len = pk->key.ec.qlen;
 if (point_len > sizeof point) {
  return -1;
 }
 memcpy(point, pk->key.ec.q, point_len);
 if (!g_do_keyx((*ctx->client_auth_vtable)->do_keyx, ctx->client_auth_vtable, point, &point_len))
 {
  return -1;
 }
 br_ssl_engine_compute_master(&ctx->eng,
  prf_id, point, point_len);
 return 0;
}
static size_t
make_client_sign(br_ssl_client_context *ctx)
{
 size_t hv_len;
 if (ctx->hash_id) {
  hv_len = br_multihash_out(&ctx->eng.mhash,
   ctx->hash_id, ctx->eng.pad);
 } else {
  br_multihash_out(&ctx->eng.mhash,
   1, ctx->eng.pad);
  br_multihash_out(&ctx->eng.mhash,
   2, ctx->eng.pad + 16);
  hv_len = 36;
 }
 return g_do_sign((*ctx->client_auth_vtable)->do_sign, ctx->client_auth_vtable, ctx->hash_id, hv_len,
  ctx->eng.pad, sizeof ctx->eng.pad);
}
static const unsigned char t0_datablock[] = {
 0x00, 0x00, 0x0A, 0x00, 0x24, 0x00, 0x2F, 0x01, 0x24, 0x00, 0x35, 0x02,
 0x24, 0x00, 0x3C, 0x01, 0x44, 0x00, 0x3D, 0x02, 0x44, 0x00, 0x9C, 0x03,
 0x04, 0x00, 0x9D, 0x04, 0x05, 0xC0, 0x03, 0x40, 0x24, 0xC0, 0x04, 0x41,
 0x24, 0xC0, 0x05, 0x42, 0x24, 0xC0, 0x08, 0x20, 0x24, 0xC0, 0x09, 0x21,
 0x24, 0xC0, 0x0A, 0x22, 0x24, 0xC0, 0x0D, 0x30, 0x24, 0xC0, 0x0E, 0x31,
 0x24, 0xC0, 0x0F, 0x32, 0x24, 0xC0, 0x12, 0x10, 0x24, 0xC0, 0x13, 0x11,
 0x24, 0xC0, 0x14, 0x12, 0x24, 0xC0, 0x23, 0x21, 0x44, 0xC0, 0x24, 0x22,
 0x55, 0xC0, 0x25, 0x41, 0x44, 0xC0, 0x26, 0x42, 0x55, 0xC0, 0x27, 0x11,
 0x44, 0xC0, 0x28, 0x12, 0x55, 0xC0, 0x29, 0x31, 0x44, 0xC0, 0x2A, 0x32,
 0x55, 0xC0, 0x2B, 0x23, 0x04, 0xC0, 0x2C, 0x24, 0x05, 0xC0, 0x2D, 0x43,
 0x04, 0xC0, 0x2E, 0x44, 0x05, 0xC0, 0x2F, 0x13, 0x04, 0xC0, 0x30, 0x14,
 0x05, 0xC0, 0x31, 0x33, 0x04, 0xC0, 0x32, 0x34, 0x05, 0xC0, 0x9C, 0x06,
 0x04, 0xC0, 0x9D, 0x07, 0x04, 0xC0, 0xA0, 0x08, 0x04, 0xC0, 0xA1, 0x09,
 0x04, 0xC0, 0xAC, 0x26, 0x04, 0xC0, 0xAD, 0x27, 0x04, 0xC0, 0xAE, 0x28,
 0x04, 0xC0, 0xAF, 0x29, 0x04, 0xCC, 0xA8, 0x15, 0x04, 0xCC, 0xA9, 0x25,
 0x04, 0x00, 0x00
};
static const unsigned char t0_codeblock[] = {
 0x00, 0x01, 0x00, 0x0A, 0x00, 0x00, 0x01, 0x00, 0x0D, 0x00, 0x00, 0x01,
 0x00, 0x0E, 0x00, 0x00, 0x01, 0x00, 0x0F, 0x00, 0x00, 0x01, 0x01, 0x08,
 0x00, 0x00, 0x01, 0x01, 0x09, 0x00, 0x00, 0x01, 0x02, 0x08, 0x00, 0x00,
 0x01, 0x02, 0x09, 0x00, 0x00, 0x25, 0x25, 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(12) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(16) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(17) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(24) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(18) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(14) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(22) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(1) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(19) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(21) >> (0)) & 0x7F), 0x00, 0x00, 0x01, (unsigned char)(((uint32_t)(4) >> (0)) & 0x7F),
 0x00, 0x00, 0x01, (unsigned char)(((uint32_t)(20) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(26) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(23) >> (0)) & 0x7F), 0x00, 0x00, 0x01, (unsigned char)(((uint32_t)(0) >> (0)) & 0x7F),
 0x00, 0x00, 0x01, (unsigned char)(((uint32_t)(15) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(25) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(10) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(3) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(28) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, action)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, action)) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, alert)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, alert)) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, application_data)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, application_data)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_client_context, auth_type)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_client_context, auth_type)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, session) + __builtin_offsetof(br_ssl_session_parameters, cipher_suite)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, session) + __builtin_offsetof(br_ssl_session_parameters, cipher_suite)) >> (0)) & 0x7F),
 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, client_random)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, client_random)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, close_received)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, close_received)) >> (0)) & 0x7F), 0x00,
 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, ecdhe_curve)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, ecdhe_curve)) >> (0)) & 0x7F),
 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, ecdhe_point)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, ecdhe_point)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, ecdhe_point_len)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, ecdhe_point_len)) >> (0)) & 0x7F), 0x00,
 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, flags)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, flags)) >> (0)) & 0x7F), 0x00,
 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_client_context, hash_id)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_client_context, hash_id)) >> (0)) & 0x7F), 0x00,
 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_client_context, hashes)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_client_context, hashes)) >> (0)) & 0x7F), 0x00,
 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, log_max_frag_len)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, log_max_frag_len)) >> (0)) & 0x7F),
 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_client_context, min_clienthello_len)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_client_context, min_clienthello_len)) >> (0)) & 0x7F), 0x00,
 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, pad)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, pad)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, protocol_names_num)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, protocol_names_num)) >> (0)) & 0x7F),
 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, record_type_in)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, record_type_in)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, record_type_out)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, record_type_out)) >> (0)) & 0x7F), 0x00,
 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, reneg)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, reneg)) >> (0)) & 0x7F), 0x00,
 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, saved_finished)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, saved_finished)) >> (0)) & 0x7F),
 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, selected_protocol)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, selected_protocol)) >> (0)) & 0x7F), 0x00,
 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, server_name)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, server_name)) >> (0)) & 0x7F),
 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, server_random)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, server_random)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, session) + __builtin_offsetof(br_ssl_session_parameters, session_id)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, session) + __builtin_offsetof(br_ssl_session_parameters, session_id)) >> (0)) & 0x7F),
 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, session) + __builtin_offsetof(br_ssl_session_parameters, session_id_len)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, session) + __builtin_offsetof(br_ssl_session_parameters, session_id_len)) >> (0)) & 0x7F),
 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, shutdown_recv)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, shutdown_recv)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, suites_buf)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, suites_buf)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, suites_num)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, suites_num)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, session) + __builtin_offsetof(br_ssl_session_parameters, version)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, session) + __builtin_offsetof(br_ssl_session_parameters, version)) >> (0)) & 0x7F),
 0x00, 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, version_in)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, version_in)) >> (0)) & 0x7F),
 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, version_max)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, version_max)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, version_min)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, version_min)) >> (0)) & 0x7F), 0x00,
 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_ssl_engine_context, version_out)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_ssl_engine_context, version_out)) >> (0)) & 0x7F),
 0x00, 0x00, 0x09, 0x26, 0x58, 0x06, 0x02, 0x68, 0x28, 0x00, 0x00, 0x06,
 0x08, 0x2C, 0x0E, 0x05, 0x02, 0x71, 0x28, 0x04, 0x01, 0x3C, 0x00, 0x00,
 0x01, 0x01, 0x00, 0x01, 0x03, 0x00, 0x99, 0x26, 0x5E, 0x44, 0x9D, 0x26,
 0x05, 0x04, 0x60, 0x01, 0x00, 0x00, 0x02, 0x00, 0x0E, 0x06, 0x02, 0x9D,
 0x00, 0x5E, 0x04, 0x6B, 0x00, 0x06, 0x02, 0x68, 0x28, 0x00, 0x00, 0x26,
 0x89, 0x44, 0x05, 0x03, 0x01, 0x0C, 0x08, 0x44, 0x79, 0x2C, 0xAB, 0x1C,
 0x84, 0x01, 0x0C, 0x31, 0x00, 0x00, 0x26, 0x1F, 0x01, 0x08, 0x0B, 0x44,
 0x5C, 0x1F, 0x08, 0x00, 0x01, 0x03, 0x00, 0x77, 0x2E, 0x02, 0x00, 0x36,
 0x17, 0x01, 0x01, 0x0B, 0x77, 0x3E, 0x29, 0x1A, 0x36, 0x06, 0x07, 0x02,
 0x00, 0xCF, 0x03, 0x00, 0x04, 0x75, 0x01, 0x00, 0xC5, 0x02, 0x00, 0x26,
 0x1A, 0x17, 0x06, 0x02, 0x6F, 0x28, 0xCF, 0x04, 0x76, 0x01, 0x01, 0x00,
 0x77, 0x3E, 0x01, 0x16, 0x87, 0x3E, 0x01, 0x00, 0x8A, 0x3C, 0x34, 0xD5,
 0x29, 0xB4, 0x06, 0x09, 0x01, 0x7F, 0xAF, 0x01, 0x7F, 0xD2, 0x04, 0x80,
 0x53, 0xB1, 0x79, 0x2C, 0xA1, 0x01, (unsigned char)(((uint32_t)(0x20) >> (0)) & 0x7F), 0x17,
 0x06, 0x01, 0xB5, 0xB8, 0x26, 0x01, 0x0D, 0x0E, 0x06, 0x07, 0x25, 0xB7,
 0xB8, 0x01, 0x7F, 0x04, 0x02, 0x01, 0x00, 0x03, 0x00, 0x01, 0x0E, 0x0E,
 0x05, 0x02, 0x72, 0x28, 0x06, 0x02, 0x67, 0x28, 0x33, 0x06, 0x02, 0x72,
 0x28, 0x02, 0x00, 0x06, 0x1C, 0xD3, 0x80, 0x2E, 0x01, 0x81, 0x7F, 0x0E,
 0x06, 0x0D, 0x25, 0x01, 0x10, 0xDE, 0x01, 0x00, 0xDD, 0x79, 0x2C, 0xAB,
 0x24, 0x04, 0x04, 0xD6, 0x06, 0x01, 0xD4, 0x04, 0x01, 0xD6, 0x01, 0x7F,
 0xD2, 0x01, 0x7F, 0xAF, 0x01, 0x01, 0x77, 0x3E, 0x01, 0x17, 0x87, 0x3E,
 0x00, 0x00, 0x38, 0x38, 0x00, 0x00, 0x9A, 0x01, 0x0C, 0x11, 0x01, 0x00,
 0x38, 0x0E, 0x06, 0x05, 0x25, 0x01,
 (unsigned char)(((uint32_t)(1 | 0x10) >> (0)) & 0x7F), 0x04, 0x30, 0x01, 0x01,
 0x38, 0x0E, 0x06, 0x05, 0x25, 0x01,
 (unsigned char)(((uint32_t)(1 | 0x20) >> (0)) & 0x7F), 0x04, 0x25, 0x01, 0x02,
 0x38, 0x0E, 0x06, 0x05, 0x25, 0x01,
 (unsigned char)(((uint32_t)(2 | 0x20) >> (0)) & 0x7F), 0x04, 0x1A, 0x01, 0x03,
 0x38, 0x0E, 0x06, 0x05, 0x25, 0x01,
 (unsigned char)(((uint32_t)(2 | 0x10) >> (0)) & 0x7F), 0x04, 0x0F, 0x01, 0x04,
 0x38, 0x0E, 0x06, 0x05, 0x25, 0x01,
 (unsigned char)(((uint32_t)(2 | 0x10) >> (0)) & 0x7F), 0x04, 0x04, 0x01, 0x00,
 0x44, 0x25, 0x00, 0x00, 0x82, 0x2E, 0x01, 0x0E, 0x0E, 0x06, 0x04, 0x01,
 0x00, 0x04, 0x02, 0x01, 0x05, 0x00, 0x00, 0x40, 0x06, 0x04, 0x01, 0x06,
 0x04, 0x02, 0x01, 0x00, 0x00, 0x00, 0x88, 0x2E, 0x26, 0x06, 0x08, 0x01,
 0x01, 0x09, 0x01, 0x11, 0x07, 0x04, 0x03, 0x25, 0x01, 0x05, 0x00, 0x01,
 0x41, 0x03, 0x00, 0x25, 0x01, 0x00, 0x43, 0x06, 0x03, 0x02, 0x00, 0x08,
 0x42, 0x06, 0x03, 0x02, 0x00, 0x08, 0x26, 0x06, 0x06, 0x01, 0x01, 0x0B,
 0x01, 0x06, 0x08, 0x00, 0x00, 0x8B, 0x3F, 0x26, 0x06, 0x03, 0x01, 0x09,
 0x08, 0x00, 0x01, 0x40, 0x26, 0x06, 0x1E, 0x01, 0x00, 0x03, 0x00, 0x26,
 0x06, 0x0E, 0x26, 0x01, 0x01, 0x17, 0x02, 0x00, 0x08, 0x03, 0x00, 0x01,
 0x01, 0x11, 0x04, 0x6F, 0x25, 0x02, 0x00, 0x01, 0x01, 0x0B, 0x01, 0x06,
 0x08, 0x00, 0x00, 0x7F, 0x2D, 0x44, 0x11, 0x01, 0x01, 0x17, 0x35, 0x00,
 0x00, 0x9F, 0xCE, 0x26, 0x01, 0x07, 0x17, 0x01, 0x00, 0x38, 0x0E, 0x06,
 0x09, 0x25, 0x01, 0x10, 0x17, 0x06, 0x01, 0x9F, 0x04, 0x35, 0x01, 0x01,
 0x38, 0x0E, 0x06, 0x2C, 0x25, 0x25, 0x01, 0x00, 0x77, 0x3E, 0xB3, 0x88,
 0x2E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0xA8, 0x37, 0x06, 0x17, 0x29, 0x1A,
 0x36, 0x06, 0x04, 0xCE, 0x25, 0x04, 0x78, 0x01, 0x80, 0x64, 0xC5, 0x01,
 0x01, 0x77, 0x3E, 0x01, 0x17, 0x87, 0x3E, 0x04, 0x01, 0x9F, 0x04, 0x03,
 0x72, 0x28, 0x25, 0x04, 0xFF, 0x34, 0x01, 0x26, 0x03, 0x00, 0x09, 0x26,
 0x58, 0x06, 0x02, 0x68, 0x28, 0x02, 0x00, 0x00, 0x00, 0x9A, 0x01, 0x0F,
 0x17, 0x00, 0x00, 0x76, 0x2E, 0x01, 0x00, 0x38, 0x0E, 0x06, 0x10, 0x25,
 0x26, 0x01, 0x01, 0x0D, 0x06, 0x03, 0x25, 0x01, 0x02, 0x76, 0x3E, 0x01,
 0x00, 0x04, 0x21, 0x01, 0x01, 0x38, 0x0E, 0x06, 0x14, 0x25, 0x01, 0x00,
 0x76, 0x3E, 0x26, 0x01, 0x80, 0x64, 0x0E, 0x06, 0x05, 0x01, 0x82, 0x00,
 0x08, 0x28, 0x5A, 0x04, 0x07, 0x25, 0x01, 0x82, 0x00, 0x08, 0x28, 0x25,
 0x00, 0x00, 0x01, 0x00, 0x2F, 0x06, 0x05, 0x3A, 0xAC, 0x37, 0x04, 0x78,
 0x26, 0x06, 0x04, 0x01, 0x01, 0x8F, 0x3E, 0x00, 0x01, 0xBF, 0xAA, 0xBF,
 0xAA, 0xC1, 0x84, 0x44, 0x26, 0x03, 0x00, 0xB6, 0x9B, 0x9B, 0x02, 0x00,
 0x4D, 0x26, 0x58, 0x06, 0x0A, 0x01, 0x03, 0xA8, 0x06, 0x02, 0x72, 0x28,
 0x25, 0x04, 0x03, 0x5C, 0x8A, 0x3C, 0x00, 0x00, 0x2F, 0x06, 0x0B, 0x86,
 0x2E, 0x01, 0x14, 0x0D, 0x06, 0x02, 0x72, 0x28, 0x04, 0x11, 0xCE, 0x01,
 0x07, 0x17, 0x26, 0x01, 0x02, 0x0D, 0x06, 0x06, 0x06, 0x02, 0x72, 0x28,
 0x04, 0x70, 0x25, 0xC2, 0x01, 0x01, 0x0D, 0x33, 0x37, 0x06, 0x02, 0x61,
 0x28, 0x26, 0x01, 0x01, 0xC8, 0x36, 0xB2, 0x00, 0x01, 0xB8, 0x01, 0x0B,
 0x0E, 0x05, 0x02, 0x72, 0x28, 0x26, 0x01, 0x03, 0x0E, 0x06, 0x08, 0xC0,
 0x06, 0x02, 0x68, 0x28, 0x44, 0x25, 0x00, 0x44, 0x57, 0xC0, 0xAA, 0x26,
 0x06, 0x23, 0xC0, 0xAA, 0x26, 0x56, 0x26, 0x06, 0x18, 0x26, 0x01, 0x82,
 0x00, 0x0F, 0x06, 0x05, 0x01, 0x82, 0x00, 0x04, 0x01, 0x26, 0x03, 0x00,
 0x84, 0x02, 0x00, 0xB6, 0x02, 0x00, 0x53, 0x04, 0x65, 0x9B, 0x54, 0x04,
 0x5A, 0x9B, 0x9B, 0x55, 0x26, 0x06, 0x02, 0x35, 0x00, 0x25, 0x2B, 0x00,
 0x00, 0x79, 0x2C, 0xA1, 0x01, 0x7F, 0xB0, 0x26, 0x58, 0x06, 0x02, 0x35,
 0x28, 0x26, 0x05, 0x02, 0x72, 0x28, 0x38, 0x17, 0x0D, 0x06, 0x02, 0x74,
 0x28, 0x3B, 0x00, 0x00, 0x9C, 0xB8, 0x01, 0x14, 0x0D, 0x06, 0x02, 0x72,
 0x28, 0x84, 0x01, 0x0C, 0x08, 0x01, 0x0C, 0xB6, 0x9B, 0x84, 0x26, 0x01,
 0x0C, 0x08, 0x01, 0x0C, 0x30, 0x05, 0x02, 0x64, 0x28, 0x00, 0x00, 0xB9,
 0x06, 0x02, 0x72, 0x28, 0x06, 0x02, 0x66, 0x28, 0x00, 0x0A, 0xB8, 0x01,
 0x02, 0x0E, 0x05, 0x02, 0x72, 0x28, 0xBF, 0x03, 0x00, 0x02, 0x00, 0x95,
 0x2C, 0x0A, 0x02, 0x00, 0x94, 0x2C, 0x0F, 0x37, 0x06, 0x02, 0x73, 0x28,
 0x02, 0x00, 0x93, 0x2C, 0x0D, 0x06, 0x02, 0x6B, 0x28, 0x02, 0x00, 0x96,
 0x3C, 0x8C, 0x01, 0x20, 0xB6, 0x01, 0x00, 0x03, 0x01, 0xC1, 0x03, 0x02,
 0x02, 0x02, 0x01, 0x20, 0x0F, 0x06, 0x02, 0x70, 0x28, 0x84, 0x02, 0x02,
 0xB6, 0x02, 0x02, 0x8E, 0x2E, 0x0E, 0x02, 0x02, 0x01, 0x00, 0x0F, 0x17,
 0x06, 0x0B, 0x8D, 0x84, 0x02, 0x02, 0x30, 0x06, 0x04, 0x01, 0x7F, 0x03,
 0x01, 0x8D, 0x84, 0x02, 0x02, 0x31, 0x02, 0x02, 0x8E, 0x3E, 0x02, 0x00,
 0x92, 0x02, 0x01, 0x98, 0xBF, 0x26, 0xC3, 0x58, 0x06, 0x02, 0x62, 0x28,
 0x26, 0xCD, 0x02, 0x00, 0x01, 0x86, 0x03, 0x0A, 0x17, 0x06, 0x02, 0x62,
 0x28, 0x79, 0x02, 0x01, 0x98, 0xC1, 0x06, 0x02, 0x63, 0x28, 0x26, 0x06,
 0x81, 0x47, 0xBF, 0xAA, 0xA6, 0x03, 0x03, 0xA4, 0x03, 0x04, 0xA2, 0x03,
 0x05, 0xA5, 0x03, 0x06, 0xA7, 0x03, 0x07, 0xA3, 0x03, 0x08, 0x27, 0x03,
 0x09, 0x26, 0x06, 0x81, 0x18, 0xBF, 0x01, 0x00, 0x38, 0x0E, 0x06, 0x0F,
 0x25, 0x02, 0x03, 0x05, 0x02, 0x6C, 0x28, 0x01, 0x00, 0x03, 0x03, 0xBE,
 0x04, 0x80, 0x7F, 0x01, 0x01, 0x38, 0x0E, 0x06, 0x0F, 0x25, 0x02, 0x05,
 0x05, 0x02, 0x6C, 0x28, 0x01, 0x00, 0x03, 0x05, 0xBC, 0x04, 0x80, 0x6A,
 0x01, 0x83, 0xFE, 0x01, 0x38, 0x0E, 0x06, 0x0F, 0x25, 0x02, 0x04, 0x05,
 0x02, 0x6C, 0x28, 0x01, 0x00, 0x03, 0x04, 0xBD, 0x04, 0x80, 0x53, 0x01,
 0x0D, 0x38, 0x0E, 0x06, 0x0E, 0x25, 0x02, 0x06, 0x05, 0x02, 0x6C, 0x28,
 0x01, 0x00, 0x03, 0x06, 0xBA, 0x04, 0x3F, 0x01, 0x0A, 0x38, 0x0E, 0x06,
 0x0E, 0x25, 0x02, 0x07, 0x05, 0x02, 0x6C, 0x28, 0x01, 0x00, 0x03, 0x07,
 0xBA, 0x04, 0x2B, 0x01, 0x0B, 0x38, 0x0E, 0x06, 0x0E, 0x25, 0x02, 0x08,
 0x05, 0x02, 0x6C, 0x28, 0x01, 0x00, 0x03, 0x08, 0xBA, 0x04, 0x17, 0x01,
 0x10, 0x38, 0x0E, 0x06, 0x0E, 0x25, 0x02, 0x09, 0x05, 0x02, 0x6C, 0x28,
 0x01, 0x00, 0x03, 0x09, 0xAE, 0x04, 0x03, 0x6C, 0x28, 0x25, 0x04, 0xFE,
 0x64, 0x02, 0x04, 0x06, 0x0D, 0x02, 0x04, 0x01, 0x05, 0x0F, 0x06, 0x02,
 0x69, 0x28, 0x01, 0x01, 0x88, 0x3E, 0x9B, 0x04, 0x0C, 0xA4, 0x01, 0x05,
 0x0F, 0x06, 0x02, 0x69, 0x28, 0x01, 0x01, 0x88, 0x3E, 0x9B, 0x02, 0x01,
 0x00, 0x04, 0xB8, 0x01, 0x0C, 0x0E, 0x05, 0x02, 0x72, 0x28, 0xC1, 0x01,
 0x03, 0x0E, 0x05, 0x02, 0x6D, 0x28, 0xBF, 0x26, 0x7C, 0x3E, 0x26, 0x01,
 0x20, 0x10, 0x06, 0x02, 0x6D, 0x28, 0x40, 0x44, 0x11, 0x01, 0x01, 0x17,
 0x05, 0x02, 0x6D, 0x28, 0xC1, 0x26, 0x01, 0x81, 0x05, 0x0F, 0x06, 0x02,
 0x6D, 0x28, 0x26, 0x7E, 0x3E, 0x7D, 0x44, 0xB6, 0x92, 0x2C, 0x01, 0x86,
 0x03, 0x10, 0x03, 0x00, 0x79, 0x2C, 0xCB, 0x03, 0x01, 0x01, 0x02, 0x03,
 0x02, 0x02, 0x00, 0x06, 0x21, 0xC1, 0x26, 0x26, 0x01, 0x02, 0x0A, 0x44,
 0x01, 0x06, 0x0F, 0x37, 0x06, 0x02, 0x6D, 0x28, 0x03, 0x02, 0xC1, 0x02,
 0x01, 0x01, 0x01, 0x0B, 0x01, 0x03, 0x08, 0x0E, 0x05, 0x02, 0x6D, 0x28,
 0x04, 0x08, 0x02, 0x01, 0x06, 0x04, 0x01, 0x00, 0x03, 0x02, 0xBF, 0x26,
 0x03, 0x03, 0x26, 0x01, 0x84, 0x00, 0x0F, 0x06, 0x02, 0x6E, 0x28, 0x84,
 0x44, 0xB6, 0x02, 0x02, 0x02, 0x01, 0x02, 0x03, 0x50, 0x26, 0x06, 0x01,
 0x28, 0x25, 0x9B, 0x00, 0x02, 0x03, 0x00, 0x03, 0x01, 0x02, 0x00, 0x97,
 0x02, 0x01, 0x02, 0x00, 0x39, 0x26, 0x01, 0x00, 0x0E, 0x06, 0x02, 0x60,
 0x00, 0xD0, 0x04, 0x74, 0x02, 0x01, 0x00, 0x03, 0x00, 0xC1, 0xAA, 0x26,
 0x06, 0x80, 0x43, 0xC1, 0x01, 0x01, 0x38, 0x0E, 0x06, 0x06, 0x25, 0x01,
 0x81, 0x7F, 0x04, 0x2E, 0x01, 0x80, 0x40, 0x38, 0x0E, 0x06, 0x07, 0x25,
 0x01, 0x83, 0xFE, 0x00, 0x04, 0x20, 0x01, 0x80, 0x41, 0x38, 0x0E, 0x06,
 0x07, 0x25, 0x01, 0x84, 0x80, 0x00, 0x04, 0x12, 0x01, 0x80, 0x42, 0x38,
 0x0E, 0x06, 0x07, 0x25, 0x01, 0x88, 0x80, 0x00, 0x04, 0x04, 0x01, 0x00,
 0x44, 0x25, 0x02, 0x00, 0x37, 0x03, 0x00, 0x04, 0xFF, 0x39, 0x9B, 0x79,
 0x2C, 0xC9, 0x05, 0x09, 0x02, 0x00, 0x01, 0x83, 0xFF, 0x7F, 0x17, 0x03,
 0x00, 0x92, 0x2C, 0x01, 0x86, 0x03, 0x10, 0x06, 0x3A, 0xBB, 0x26, 0x81,
 0x3D, 0x41, 0x25, 0x26, 0x01, 0x08, 0x0B, 0x37, 0x01, 0x8C, 0x80, 0x00,
 0x37, 0x17, 0x02, 0x00, 0x17, 0x02, 0x00, 0x01, 0x8C, 0x80, 0x00, 0x17,
 0x06, 0x19, 0x26, 0x01, 0x81, 0x7F, 0x17, 0x06, 0x05, 0x01, 0x84, 0x80,
 0x00, 0x37, 0x26, 0x01, 0x83, 0xFE, 0x00, 0x17, 0x06, 0x05, 0x01, 0x88,
 0x80, 0x00, 0x37, 0x03, 0x00, 0x04, 0x09, 0x02, 0x00, 0x01, 0x8C, 0x88,
 0x01, 0x17, 0x03, 0x00, 0x16, 0xBF, 0xAA, 0x26, 0x06, 0x23, 0xBF, 0xAA,
 0x26, 0x15, 0x26, 0x06, 0x18, 0x26, 0x01, 0x82, 0x00, 0x0F, 0x06, 0x05,
 0x01, 0x82, 0x00, 0x04, 0x01, 0x26, 0x03, 0x01, 0x84, 0x02, 0x01, 0xB6,
 0x02, 0x01, 0x12, 0x04, 0x65, 0x9B, 0x13, 0x04, 0x5A, 0x9B, 0x14, 0x9B,
 0x02, 0x00, 0x2A, 0x00, 0x00, 0xB9, 0x26, 0x5A, 0x06, 0x07, 0x25, 0x06,
 0x02, 0x66, 0x28, 0x04, 0x74, 0x00, 0x00, 0xC2, 0x01, 0x03, 0xC0, 0x44,
 0x25, 0x44, 0x00, 0x00, 0xBF, 0xC6, 0x00, 0x03, 0x01, 0x00, 0x03, 0x00,
 0xBF, 0xAA, 0x26, 0x06, 0x80, 0x50, 0xC1, 0x03, 0x01, 0xC1, 0x03, 0x02,
 0x02, 0x01, 0x01, 0x08, 0x0E, 0x06, 0x16, 0x02, 0x02, 0x01, 0x0F, 0x0C,
 0x06, 0x0D, 0x01, 0x01, 0x02, 0x02, 0x01, 0x10, 0x08, 0x0B, 0x02, 0x00,
 0x37, 0x03, 0x00, 0x04, 0x2A, 0x02, 0x01, 0x01, 0x02, 0x10, 0x02, 0x01,
 0x01, 0x06, 0x0C, 0x17, 0x02, 0x02, 0x01, 0x01, 0x0E, 0x02, 0x02, 0x01,
 0x03, 0x0E, 0x37, 0x17, 0x06, 0x11, 0x02, 0x00, 0x01, 0x01, 0x02, 0x02,
 0x5D, 0x01, 0x02, 0x0B, 0x02, 0x01, 0x08, 0x0B, 0x37, 0x03, 0x00, 0x04,
 0xFF, 0x2C, 0x9B, 0x02, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x01, 0x0E, 0x05,
 0x02, 0x65, 0x28, 0xC1, 0x01, 0x08, 0x08, 0x82, 0x2E, 0x0E, 0x05, 0x02,
 0x65, 0x28, 0x00, 0x00, 0xBF, 0x88, 0x2E, 0x05, 0x15, 0x01, 0x01, 0x0E,
 0x05, 0x02, 0x69, 0x28, 0xC1, 0x01, 0x00, 0x0E, 0x05, 0x02, 0x69, 0x28,
 0x01, 0x02, 0x88, 0x3E, 0x04, 0x1C, 0x01, 0x19, 0x0E, 0x05, 0x02, 0x69,
 0x28, 0xC1, 0x01, 0x18, 0x0E, 0x05, 0x02, 0x69, 0x28, 0x84, 0x01, 0x18,
 0xB6, 0x89, 0x84, 0x01, 0x18, 0x30, 0x05, 0x02, 0x69, 0x28, 0x00, 0x00,
 0xBF, 0x06, 0x02, 0x6A, 0x28, 0x00, 0x00, 0x01, 0x02, 0x97, 0xC2, 0x01,
 0x08, 0x0B, 0xC2, 0x08, 0x00, 0x00, 0x01, 0x03, 0x97, 0xC2, 0x01, 0x08,
 0x0B, 0xC2, 0x08, 0x01, 0x08, 0x0B, 0xC2, 0x08, 0x00, 0x00, 0x01, 0x01,
 0x97, 0xC2, 0x00, 0x00, 0x3A, 0x26, 0x58, 0x05, 0x01, 0x00, 0x25, 0xD0,
 0x04, 0x76, 0x02, 0x03, 0x00, 0x91, 0x2E, 0x03, 0x01, 0x01, 0x00, 0x26,
 0x02, 0x01, 0x0A, 0x06, 0x10, 0x26, 0x01, 0x01, 0x0B, 0x90, 0x08, 0x2C,
 0x02, 0x00, 0x0E, 0x06, 0x01, 0x00, 0x5C, 0x04, 0x6A, 0x25, 0x01, 0x7F,
 0x00, 0x00, 0x01, 0x15, 0x87, 0x3E, 0x44, 0x52, 0x25, 0x52, 0x25, 0x29,
 0x00, 0x00, 0x01, 0x01, 0x44, 0xC4, 0x00, 0x00, 0x44, 0x38, 0x97, 0x44,
 0x26, 0x06, 0x05, 0xC2, 0x25, 0x5D, 0x04, 0x78, 0x25, 0x00, 0x00, 0x26,
 0x01, 0x81, 0xAC, 0x00, 0x0E, 0x06, 0x04, 0x25, 0x01, 0x7F, 0x00, 0x9A,
 0x59, 0x00, 0x02, 0x03, 0x00, 0x79, 0x2C, 0x9A, 0x03, 0x01, 0x02, 0x01,
 0x01, 0x0F, 0x17, 0x02, 0x01, 0x01, 0x04, 0x11, 0x01, 0x0F, 0x17, 0x02,
 0x01, 0x01, 0x08, 0x11, 0x01, 0x0F, 0x17, 0x01, 0x00, 0x38, 0x0E, 0x06,
 0x10, 0x25, 0x01, 0x00, 0x01, 0x18, 0x02, 0x00, 0x06, 0x03, 0x49, 0x04,
 0x01, 0x4A, 0x04, 0x81, 0x0D, 0x01, 0x01, 0x38, 0x0E, 0x06, 0x10, 0x25,
 0x01, 0x01, 0x01, 0x10, 0x02, 0x00, 0x06, 0x03, 0x49, 0x04, 0x01, 0x4A,
 0x04, 0x80, 0x77, 0x01, 0x02, 0x38, 0x0E, 0x06, 0x10, 0x25, 0x01, 0x01,
 0x01, 0x20, 0x02, 0x00, 0x06, 0x03, 0x49, 0x04, 0x01, 0x4A, 0x04, 0x80,
 0x61, 0x01, 0x03, 0x38, 0x0E, 0x06, 0x0F, 0x25, 0x25, 0x01, 0x10, 0x02,
 0x00, 0x06, 0x03, 0x47, 0x04, 0x01, 0x48, 0x04, 0x80, 0x4C, 0x01, 0x04,
 0x38, 0x0E, 0x06, 0x0E, 0x25, 0x25, 0x01, 0x20, 0x02, 0x00, 0x06, 0x03,
 0x47, 0x04, 0x01, 0x48, 0x04, 0x38, 0x01, 0x05, 0x38, 0x0E, 0x06, 0x0C,
 0x25, 0x25, 0x02, 0x00, 0x06, 0x03, 0x4B, 0x04, 0x01, 0x4C, 0x04, 0x26,
 0x26, 0x01, 0x09, 0x0F, 0x06, 0x02, 0x68, 0x28, 0x44, 0x25, 0x26, 0x01,
 0x01, 0x17, 0x01, 0x04, 0x0B, 0x01, 0x10, 0x08, 0x44, 0x01, 0x08, 0x17,
 0x01, 0x10, 0x44, 0x09, 0x02, 0x00, 0x06, 0x03, 0x45, 0x04, 0x01, 0x46,
 0x00, 0x25, 0x00, 0x00, 0x9A, 0x01, 0x0C, 0x11, 0x01, 0x02, 0x0F, 0x00,
 0x00, 0x9A, 0x01, 0x0C, 0x11, 0x26, 0x5B, 0x44, 0x01, 0x03, 0x0A, 0x17,
 0x00, 0x00, 0x9A, 0x01, 0x0C, 0x11, 0x01, 0x01, 0x0E, 0x00, 0x00, 0x9A,
 0x01, 0x0C, 0x11, 0x5A, 0x00, 0x00, 0x9A, 0x01, 0x81, 0x70, 0x17, 0x01,
 0x20, 0x0D, 0x00, 0x00, 0x1B, 0x01, 0x00, 0x75, 0x2E, 0x26, 0x06, 0x22,
 0x01, 0x01, 0x38, 0x0E, 0x06, 0x06, 0x25, 0x01, 0x00, 0x9E, 0x04, 0x14,
 0x01, 0x02, 0x38, 0x0E, 0x06, 0x0D, 0x25, 0x77, 0x2E, 0x01, 0x01, 0x0E,
 0x06, 0x03, 0x01, 0x10, 0x37, 0x04, 0x01, 0x25, 0x04, 0x01, 0x25, 0x7B,
 0x2E, 0x05, 0x33, 0x2F, 0x06, 0x30, 0x86, 0x2E, 0x01, 0x14, 0x38, 0x0E,
 0x06, 0x06, 0x25, 0x01, 0x02, 0x37, 0x04, 0x22, 0x01, 0x15, 0x38, 0x0E,
 0x06, 0x09, 0x25, 0xAD, 0x06, 0x03, 0x01, 0x7F, 0x9E, 0x04, 0x13, 0x01,
 0x16, 0x38, 0x0E, 0x06, 0x06, 0x25, 0x01, 0x01, 0x37, 0x04, 0x07, 0x25,
 0x01, 0x04, 0x37, 0x01, 0x00, 0x25, 0x1A, 0x06, 0x03, 0x01, 0x08, 0x37,
 0x00, 0x00, 0x1B, 0x26, 0x05, 0x13, 0x2F, 0x06, 0x10, 0x86, 0x2E, 0x01,
 0x15, 0x0E, 0x06, 0x08, 0x25, 0xAD, 0x01, 0x00, 0x77, 0x3E, 0x04, 0x01,
 0x20, 0x00, 0x00, 0xCE, 0x01, 0x07, 0x17, 0x01, 0x01, 0x0F, 0x06, 0x02,
 0x72, 0x28, 0x00, 0x01, 0x03, 0x00, 0x29, 0x1A, 0x06, 0x05, 0x02, 0x00,
 0x87, 0x3E, 0x00, 0xCE, 0x25, 0x04, 0x74, 0x00, 0x01, 0x14, 0xD1, 0x01,
 0x01, 0xDE, 0x29, 0x26, 0x01, 0x00, 0xC8, 0x01, 0x16, 0xD1, 0xD7, 0x29,
 0x00, 0x00, 0x01, 0x0B, 0xDE, 0x4E, 0x26, 0x26, 0x01, 0x03, 0x08, 0xDD,
 0xDD, 0x18, 0x26, 0x58, 0x06, 0x02, 0x25, 0x00, 0xDD, 0x1D, 0x26, 0x06,
 0x05, 0x84, 0x44, 0xD8, 0x04, 0x77, 0x25, 0x04, 0x6C, 0x00, 0x21, 0x01,
 0x0F, 0xDE, 0x26, 0x92, 0x2C, 0x01, 0x86, 0x03, 0x10, 0x06, 0x0C, 0x01,
 0x04, 0x08, 0xDD, 0x80, 0x2E, 0xDE, 0x78, 0x2E, 0xDE, 0x04, 0x02, 0x5E,
 0xDD, 0x26, 0xDC, 0x84, 0x44, 0xD8, 0x00, 0x02, 0xA4, 0xA6, 0x08, 0xA2,
 0x08, 0xA5, 0x08, 0xA7, 0x08, 0xA3, 0x08, 0x27, 0x08, 0x03, 0x00, 0x01,
 0x01, 0xDE, 0x01, 0x27, 0x8E, 0x2E, 0x08, 0x91, 0x2E, 0x01, 0x01, 0x0B,
 0x08, 0x02, 0x00, 0x06, 0x04, 0x5E, 0x02, 0x00, 0x08, 0x83, 0x2C, 0x38,
 0x09, 0x26, 0x5B, 0x06, 0x24, 0x02, 0x00, 0x05, 0x04, 0x44, 0x5E, 0x44,
 0x5F, 0x01, 0x04, 0x09, 0x26, 0x58, 0x06, 0x03, 0x25, 0x01, 0x00, 0x26,
 0x01, 0x04, 0x08, 0x02, 0x00, 0x08, 0x03, 0x00, 0x44, 0x01, 0x04, 0x08,
 0x38, 0x08, 0x44, 0x04, 0x03, 0x25, 0x01, 0x7F, 0x03, 0x01, 0xDD, 0x94,
 0x2C, 0xDC, 0x7A, 0x01, 0x04, 0x19, 0x7A, 0x01, 0x04, 0x08, 0x01, 0x1C,
 0x32, 0x7A, 0x01, 0x20, 0xD8, 0x8D, 0x8E, 0x2E, 0xDA, 0x91, 0x2E, 0x26,
 0x01, 0x01, 0x0B, 0xDC, 0x90, 0x44, 0x26, 0x06, 0x0F, 0x5D, 0x38, 0x2C,
 0x26, 0xC7, 0x05, 0x02, 0x62, 0x28, 0xDC, 0x44, 0x5E, 0x44, 0x04, 0x6E,
 0x60, 0x01, 0x01, 0xDE, 0x01, 0x00, 0xDE, 0x02, 0x00, 0x06, 0x81, 0x5A,
 0x02, 0x00, 0xDC, 0xA4, 0x06, 0x0E, 0x01, 0x83, 0xFE, 0x01, 0xDC, 0x89,
 0xA4, 0x01, 0x04, 0x09, 0x26, 0xDC, 0x5D, 0xDA, 0xA6, 0x06, 0x16, 0x01,
 0x00, 0xDC, 0x8B, 0xA6, 0x01, 0x04, 0x09, 0x26, 0xDC, 0x01, 0x02, 0x09,
 0x26, 0xDC, 0x01, 0x00, 0xDE, 0x01, 0x03, 0x09, 0xD9, 0xA2, 0x06, 0x0C,
 0x01, 0x01, 0xDC, 0x01, 0x01, 0xDC, 0x82, 0x2E, 0x01, 0x08, 0x09, 0xDE,
 0xA5, 0x06, 0x19, 0x01, 0x0D, 0xDC, 0xA5, 0x01, 0x04, 0x09, 0x26, 0xDC,
 0x01, 0x02, 0x09, 0xDC, 0x42, 0x06, 0x03, 0x01, 0x03, 0xDB, 0x43, 0x06,
 0x03, 0x01, 0x01, 0xDB, 0xA7, 0x26, 0x06, 0x36, 0x01, 0x0A, 0xDC, 0x01,
 0x04, 0x09, 0x26, 0xDC, 0x5F, 0xDC, 0x40, 0x01, 0x00, 0x26, 0x01, 0x82,
 0x80, 0x80, 0x80, 0x00, 0x17, 0x06, 0x0A, 0x01, 0xFD, 0xFF, 0xFF, 0xFF,
 0x7F, 0x17, 0x01, 0x1D, 0xDC, 0x26, 0x01, 0x20, 0x0A, 0x06, 0x0C, 0xA0,
 0x11, 0x01, 0x01, 0x17, 0x06, 0x02, 0x26, 0xDC, 0x5C, 0x04, 0x6E, 0x60,
 0x04, 0x01, 0x25, 0xA3, 0x06, 0x0A, 0x01, 0x0B, 0xDC, 0x01, 0x02, 0xDC,
 0x01, 0x82, 0x00, 0xDC, 0x27, 0x26, 0x06, 0x1F, 0x01, 0x10, 0xDC, 0x01,
 0x04, 0x09, 0x26, 0xDC, 0x5F, 0xDC, 0x85, 0x2C, 0x01, 0x00, 0xA0, 0x0F,
 0x06, 0x0A, 0x26, 0x1E, 0x26, 0xDE, 0x84, 0x44, 0xD8, 0x5C, 0x04, 0x72,
 0x60, 0x04, 0x01, 0x25, 0x02, 0x01, 0x58, 0x05, 0x11, 0x01, 0x15, 0xDC,
 0x02, 0x01, 0x26, 0xDC, 0x26, 0x06, 0x06, 0x5D, 0x01, 0x00, 0xDE, 0x04,
 0x77, 0x25, 0x00, 0x00, 0x01, 0x10, 0xDE, 0x79, 0x2C, 0x26, 0xCC, 0x06,
 0x0C, 0xAB, 0x23, 0x26, 0x5E, 0xDD, 0x26, 0xDC, 0x84, 0x44, 0xD8, 0x04,
 0x0D, 0x26, 0xCA, 0x44, 0xAB, 0x22, 0x26, 0x5C, 0xDD, 0x26, 0xDE, 0x84,
 0x44, 0xD8, 0x00, 0x00, 0x9C, 0x01, 0x14, 0xDE, 0x01, 0x0C, 0xDD, 0x84,
 0x01, 0x0C, 0xD8, 0x00, 0x00, 0x51, 0x26, 0x01, 0x00, 0x0E, 0x06, 0x02,
 0x60, 0x00, 0xCE, 0x25, 0x04, 0x73, 0x00, 0x26, 0xDC, 0xD8, 0x00, 0x00,
 0x26, 0xDE, 0xD8, 0x00, 0x01, 0x03, 0x00, 0x41, 0x25, 0x26, 0x01, 0x10,
 0x17, 0x06, 0x06, 0x01, 0x04, 0xDE, 0x02, 0x00, 0xDE, 0x26, 0x01, 0x08,
 0x17, 0x06, 0x06, 0x01, 0x03, 0xDE, 0x02, 0x00, 0xDE, 0x26, 0x01, 0x20,
 0x17, 0x06, 0x06, 0x01, 0x05, 0xDE, 0x02, 0x00, 0xDE, 0x26, 0x01, 0x80,
 0x40, 0x17, 0x06, 0x06, 0x01, 0x06, 0xDE, 0x02, 0x00, 0xDE, 0x01, 0x04,
 0x17, 0x06, 0x06, 0x01, 0x02, 0xDE, 0x02, 0x00, 0xDE, 0x00, 0x00, 0x26,
 0x01, 0x08, 0x4F, 0xDE, 0xDE, 0x00, 0x00, 0x26, 0x01, 0x10, 0x4F, 0xDE,
 0xDC, 0x00, 0x00, 0x26, 0x52, 0x06, 0x02, 0x25, 0x00, 0xCE, 0x25, 0x04,
 0x76
};
static const uint16_t t0_caddr[] = {
 0,
 5,
 10,
 15,
 20,
 25,
 30,
 35,
 40,
 44,
 48,
 52,
 56,
 60,
 64,
 68,
 72,
 76,
 80,
 84,
 88,
 92,
 96,
 100,
 104,
 108,
 112,
 116,
 120,
 124,
 129,
 134,
 139,
 144,
 149,
 154,
 159,
 164,
 169,
 174,
 179,
 184,
 189,
 194,
 199,
 204,
 209,
 214,
 219,
 224,
 229,
 234,
 239,
 244,
 249,
 254,
 259,
 264,
 269,
 274,
 279,
 284,
 289,
 294,
 303,
 316,
 320,
 345,
 351,
 370,
 381,
 422,
 542,
 546,
 611,
 626,
 637,
 655,
 684,
 694,
 730,
 740,
 818,
 832,
 838,
 897,
 916,
 951,
 1000,
 1076,
 1103,
 1134,
 1145,
 1497,
 1644,
 1668,
 1884,
 1898,
 1907,
 1911,
 2006,
 2027,
 2083,
 2090,
 2101,
 2117,
 2123,
 2134,
 2169,
 2181,
 2187,
 2202,
 2218,
 2411,
 2420,
 2433,
 2442,
 2449,
 2459,
 2565,
 2590,
 2603,
 2619,
 2637,
 2669,
 2703,
 3071,
 3107,
 3120,
 3134,
 3139,
 3144,
 3210,
 3218,
 3226
};
void br_ssl_hs_client_init_main(void *ctx) { t0_context *t0ctx = ctx; t0ctx->ip = &t0_codeblock[0]; do { const unsigned char *t0_newip; uint32_t t0_lnum; t0_newip = &t0_codeblock[t0_caddr[(169) - 88]]; t0_lnum = t0_parse7E_unsigned(&t0_newip); (t0ctx->rp) += t0_lnum; *((t0ctx->rp) ++) = (uint32_t)((t0ctx->ip) - &t0_codeblock[0]) + (t0_lnum << 16); (t0ctx->ip) = t0_newip; } while (0); }
void
br_ssl_hs_client_run(void *t0ctx)
{
 uint32_t *dp, *rp;
 const unsigned char *ip;
 dp = ((t0_context *)t0ctx)->dp;
 rp = ((t0_context *)t0ctx)->rp;
 ip = ((t0_context *)t0ctx)->ip;
 goto t0_next;
 for (;;) {
  uint32_t t0x;
 t0_next:
  t0x = (*(*(&ip)) ++);
  if (t0x < 88) {
   switch (t0x) {
    int32_t t0off;
   case 0:
    t0x = (*-- rp);
    rp -= (t0x >> 16);
    t0x &= 0xFFFF;
    if (t0x == 0) {
     ip = ((void*)0);
     goto t0_exit;
    }
    ip = &t0_codeblock[t0x];
    break;
   case 1:
    do { *(int32_t *)dp = (t0_parse7E_signed(&ip)); dp ++; } while (0);
    break;
   case 2:
    do { *dp = ((*(rp - 2 - (t0_parse7E_unsigned(&ip))))); dp ++; } while (0);
    break;
   case 3:
    (*(rp - 2 - (t0_parse7E_unsigned(&ip)))) = (*-- dp);
    break;
   case 4:
    t0off = t0_parse7E_signed(&ip);
    ip += t0off;
    break;
   case 5:
    t0off = t0_parse7E_signed(&ip);
    if ((*-- dp)) {
     ip += t0off;
    }
    break;
   case 6:
    t0off = t0_parse7E_signed(&ip);
    if (!(*-- dp)) {
     ip += t0off;
    }
    break;
   case 7: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (a * b); dp ++; } while (0);
    }
    break;
   case 8: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (a + b); dp ++; } while (0);
    }
    break;
   case 9: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (a - b); dp ++; } while (0);
    }
    break;
   case 10: {
 int32_t b = (*(int32_t *)(-- dp));
 int32_t a = (*(int32_t *)(-- dp));
 do { *dp = (-(uint32_t)(a < b)); dp ++; } while (0);
    }
    break;
   case 11: {
 int c = (int)(*(int32_t *)(-- dp));
 uint32_t x = (*-- dp);
 do { *dp = (x << c); dp ++; } while (0);
    }
    break;
   case 12: {
 int32_t b = (*(int32_t *)(-- dp));
 int32_t a = (*(int32_t *)(-- dp));
 do { *dp = (-(uint32_t)(a <= b)); dp ++; } while (0);
    }
    break;
   case 13: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (-(uint32_t)(a != b)); dp ++; } while (0);
    }
    break;
   case 14: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (-(uint32_t)(a == b)); dp ++; } while (0);
    }
    break;
   case 15: {
 int32_t b = (*(int32_t *)(-- dp));
 int32_t a = (*(int32_t *)(-- dp));
 do { *dp = (-(uint32_t)(a > b)); dp ++; } while (0);
    }
    break;
   case 16: {
 int32_t b = (*(int32_t *)(-- dp));
 int32_t a = (*(int32_t *)(-- dp));
 do { *dp = (-(uint32_t)(a >= b)); dp ++; } while (0);
    }
    break;
   case 17: {
 int c = (int)(*(int32_t *)(-- dp));
 int32_t x = (*(int32_t *)(-- dp));
 do { *(int32_t *)dp = (x >> c); dp ++; } while (0);
    }
    break;
   case 18: {
 size_t len;
 len = (*-- dp);
 if (((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable != ((void*)0)) {
  g_append_name((*((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable)->append_name, ((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->pad, len);
 }
    }
    break;
   case 19: {
 if (((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable != ((void*)0)) {
  g_end_name((*((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable)->end_name, ((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable);
 }
    }
    break;
   case 20: {
 if (((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable != ((void*)0)) {
  g_end_name_list((*((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable)->end_name_list, ((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable);
 }
    }
    break;
   case 21: {
 size_t len;
 len = (*-- dp);
 if (((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable != ((void*)0)) {
  g_start_name((*((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable)->start_name, ((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable, len);
 }
    }
    break;
   case 22: {
 if (((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable != ((void*)0)) {
  g_start_name_list((*((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable)->start_name_list, ((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable);
 }
    }
    break;
   case 23: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (a & b); dp ++; } while (0);
    }
    break;
   case 24: {
 if (((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->chain_len == 0) {
  do { *(int32_t *)dp = (-1); dp ++; } while (0);
 } else {
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->cert_cur = ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->chain->data;
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->cert_len = ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->chain->data_len;
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->chain ++;
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->chain_len --;
  do { *dp = (((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->cert_len); dp ++; } while (0);
 }
    }
    break;
   case 25: {
 size_t len = (size_t)(*-- dp);
 void *addr = (unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + (size_t)(*-- dp);
 memset(addr, 0, len);
    }
    break;
   case 26: {
 do { *(int32_t *)dp = (-(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_out > 0)); dp ++; } while (0);
    }
    break;
   case 27: {
 do { goto t0_exit; } while (0);
    }
    break;
   case 28: {
 int prf_id = (*-- dp);
 int from_client = (*(int32_t *)(-- dp));
 unsigned char tmp[48];
 br_tls_prf_seed_chunk seed;
 br_tls_prf_impl prf = br_ssl_engine_get_PRF(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), prf_id);
 seed.data = tmp;
 if (((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->session.version >= 0x0303) {
  seed.len = br_multihash_out(&((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->mhash, prf_id, tmp);
 } else {
  br_multihash_out(&((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->mhash, 1, tmp);
  br_multihash_out(&((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->mhash, 2, tmp + 16);
  seed.len = 36;
 }
 g_prf(prf, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->pad, 12, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->session.master_secret,
  sizeof ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->session.master_secret,
  from_client ? "client finished" : "server finished",
  1, &seed);
    }
    break;
   case 29: {
 size_t clen;
 clen = ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->cert_len;
 if (clen > sizeof ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->pad) {
  clen = sizeof ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->pad;
 }
 memcpy(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->pad, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->cert_cur, clen);
 ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->cert_cur += clen;
 ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->cert_len -= clen;
 do { *dp = (clen); dp ++; } while (0);
    }
    break;
   case 30: {
 size_t idx = (*-- dp);
 size_t len = g_strlen(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->protocol_names[idx]);
 memcpy(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->pad, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->protocol_names[idx], len);
 do { *dp = (len); dp ++; } while (0);
    }
    break;
   case 31: {
 size_t addr = (*-- dp);
 do { *dp = (t0_datablock[addr]); dp ++; } while (0);
    }
    break;
   case 32: {
 ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_in = 0;
    }
    break;
   case 33: {
 size_t sig_len;
 sig_len = make_client_sign(((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))));
 if (sig_len == 0) {
  br_ssl_engine_fail(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), 26);
  do { goto t0_exit; } while (0);
 }
 do { *dp = (sig_len); dp ++; } while (0);
    }
    break;
   case 34: {
 unsigned prf_id = (*-- dp);
 unsigned ecdhe = (*-- dp);
 int x;
 x = make_pms_ecdh(((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))), ecdhe, prf_id);
 if (x < 0) {
  br_ssl_engine_fail(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), -x);
  do { goto t0_exit; } while (0);
 } else {
  do { *dp = (x); dp ++; } while (0);
 }
    }
    break;
   case 35: {
 __VERIFIER_assume(0);
    }
    break;
   case 36: {
 unsigned prf_id = (*-- dp);
 if (make_pms_static_ecdh(((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))), prf_id) < 0) {
  br_ssl_engine_fail(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), 26);
  do { goto t0_exit; } while (0);
 }
    }
    break;
   case 37: {
 (void)(*-- dp);
    }
    break;
   case 38: {
 do { *dp = ((*(dp - 1 - (0)))); dp ++; } while (0);
    }
    break;
   case 39: {
 size_t u, len;
 if (((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->protocol_names_num == 0) {
  do { *dp = (0); dp ++; } while (0);
  goto t0_next;
 }
 len = 6;
 for (u = 0; u < ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->protocol_names_num; u ++) {
  len += 1 + g_strlen(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->protocol_names[u]);
 }
 do { *dp = (len); dp ++; } while (0);
    }
    break;
   case 40: {
 br_ssl_engine_fail(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), (int)(*(int32_t *)(-- dp)));
 do { goto t0_exit; } while (0);
    }
    break;
   case 41: {
 br_ssl_engine_flush_record(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))));
    }
    break;
   case 42: {
 uint32_t auth_types;
 auth_types = (*-- dp);
 if (((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable != ((void*)0)) {
  br_ssl_client_certificate ux;
  g_choose((*((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable)->choose, ((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->client_auth_vtable,
   ((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))), auth_types, &ux);
  ((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->auth_type = (unsigned char)ux.auth_type;
  ((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->hash_id = (unsigned char)ux.hash_id;
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->chain = ux.chain;
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->chain_len = ux.chain_len;
 } else {
  ((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->hash_id = 0;
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->chain_len = 0;
 }
    }
    break;
   case 43: {
 const br_x509_class *xc;
 const br_x509_pkey *pk;
 unsigned usages;
 xc = *(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx);
 pk = g_get_pkey(xc->get_pkey, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx, &usages);
 if (pk == ((void*)0)) {
  do { *dp = (0); dp ++; } while (0);
 } else {
  do { *dp = (pk->key_type | usages); dp ++; } while (0);
 }
    }
    break;
   case 44: {
 size_t addr = (size_t)(*-- dp);
 do { *dp = (*(uint16_t *)(void *)((unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + addr)); dp ++; } while (0);
    }
    break;
   case 45: {
 size_t addr = (size_t)(*-- dp);
 do { *dp = (*(uint32_t *)(void *)((unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + addr)); dp ++; } while (0);
    }
    break;
   case 46: {
 size_t addr = (size_t)(*-- dp);
 do { *dp = (*((unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + addr)); dp ++; } while (0);
    }
    break;
   case 47: {
 do { *(int32_t *)dp = (-(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_in != 0)); dp ++; } while (0);
    }
    break;
   case 48: {
 size_t len = (size_t)(*-- dp);
 void *addr2 = (unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + (size_t)(*-- dp);
 void *addr1 = (unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + (size_t)(*-- dp);
 int x = g_memcmp(addr1, addr2, len);
 do { *dp = ((uint32_t)-(x == 0)); dp ++; } while (0);
    }
    break;
   case 49: {
 size_t len = (size_t)(*-- dp);
 void *src = (unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + (size_t)(*-- dp);
 void *dst = (unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + (size_t)(*-- dp);
 memcpy(dst, src, len);
    }
    break;
   case 50: {
 size_t len = (size_t)(*-- dp);
 void *addr = (unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + (size_t)(*-- dp);
 br_hmac_drbg_generate(&((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->rng, addr, len);
    }
    break;
   case 51: {
 do { *(int32_t *)dp = (((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_in != 0 || !br_ssl_engine_recvrec_finished(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))); dp ++; } while (0);
    }
    break;
   case 52: {
 br_multihash_init(&((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->mhash);
    }
    break;
   case 53: {
 uint32_t a = (*-- dp);
 do { *dp = (-a); dp ++; } while (0);
    }
    break;
   case 54: {
 uint32_t a = (*-- dp);
 do { *dp = (~a); dp ++; } while (0);
    }
    break;
   case 55: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (a | b); dp ++; } while (0);
    }
    break;
   case 56: {
 do { *dp = ((*(dp - 1 - (1)))); dp ++; } while (0);
    }
    break;
   case 57: {
 size_t clen = ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_in;
 if (clen > 0) {
  uint32_t addr, len;
  len = (*-- dp);
  addr = (*-- dp);
  if ((size_t)len < clen) {
   clen = (size_t)len;
  }
  memcpy((unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + addr, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hbuf_in, clen);
  if (((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->record_type_in == 22) {
   br_multihash_update(&((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->mhash, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hbuf_in, clen);
  }
  do { *dp = (addr + (uint32_t)clen); dp ++; } while (0);
  do { *dp = (len - (uint32_t)clen); dp ++; } while (0);
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hbuf_in += clen;
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_in -= clen;
 }
    }
    break;
   case 58: {
 if (((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_in > 0) {
  unsigned char x;
  x = *((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hbuf_in ++;
  if (((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->record_type_in == 22) {
   br_multihash_update(&((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->mhash, &x, 1);
  }
  do { *dp = (x); dp ++; } while (0);
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_in --;
 } else {
  do { *(int32_t *)dp = (-1); dp ++; } while (0);
 }
    }
    break;
   case 59: {
 const br_x509_class *xc;
 const br_x509_pkey *pk;
 xc = *(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx);
 pk = g_get_pkey(xc->get_pkey, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx, ((void*)0));
 ((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))))->server_curve =
  (pk->key_type == 2) ? pk->key.ec.curve : 0;
    }
    break;
   case 60: {
 size_t addr = (size_t)(*-- dp);
 *(uint16_t *)(void *)((unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + addr) = (uint16_t)(*-- dp);
    }
    break;
   case 61: {
 size_t addr = (size_t)(*-- dp);
 *(uint32_t *)(void *)((unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + addr) = (uint32_t)(*-- dp);
    }
    break;
   case 62: {
 size_t addr = (size_t)(*-- dp);
 *((unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + addr) = (unsigned char)(*-- dp);
    }
    break;
   case 63: {
 void *str = (unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + (size_t)(*-- dp);
 do { *dp = ((uint32_t)g_strlen(str)); dp ++; } while (0);
    }
    break;
   case 64: {
 uint32_t x = ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->iec == ((void*)0) ? 0 : ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->iec->supported_curves;
 do { *dp = (x); dp ++; } while (0);
    }
    break;
   case 65: {
 int i;
 unsigned x, num;
 x = 0;
 num = 0;
 for (i = 2; i <= 6; i ++) {
  if (br_multihash_getimpl(&((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->mhash, i)) {
   x |= 1U << i;
   num ++;
  }
 }
 do { *dp = (x); dp ++; } while (0);
 do { *dp = (num); dp ++; } while (0);
    }
    break;
   case 66: {
 do { *(int32_t *)dp = (-(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->iecdsa != 0)); dp ++; } while (0);
    }
    break;
   case 67: {
 do { *(int32_t *)dp = (-(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->irsavrfy != 0)); dp ++; } while (0);
    }
    break;
   case 68: {
 do { uint32_t t0tmp = *(dp - 2); *(dp - 2) = *(dp - 1); *(dp - 1) = t0tmp; } while (0);
    }
    break;
   case 69: {
 int is_client, prf_id;
 unsigned cipher_key_len, tag_len;
 tag_len = (*-- dp);
 cipher_key_len = (*-- dp);
 prf_id = (*-- dp);
 is_client = (*-- dp);
 br_ssl_engine_switch_ccm_in(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), is_client, prf_id,
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->iaes_ctrcbc, cipher_key_len, tag_len);
    }
    break;
   case 70: {
 int is_client, prf_id;
 unsigned cipher_key_len, tag_len;
 tag_len = (*-- dp);
 cipher_key_len = (*-- dp);
 prf_id = (*-- dp);
 is_client = (*-- dp);
 br_ssl_engine_switch_ccm_out(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), is_client, prf_id,
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->iaes_ctrcbc, cipher_key_len, tag_len);
    }
    break;
   case 71: {
 int is_client, prf_id;
 unsigned cipher_key_len;
 cipher_key_len = (*-- dp);
 prf_id = (*-- dp);
 is_client = (*-- dp);
 br_ssl_engine_switch_gcm_in(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), is_client, prf_id,
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->iaes_ctr, cipher_key_len);
    }
    break;
   case 72: {
 int is_client, prf_id;
 unsigned cipher_key_len;
 cipher_key_len = (*-- dp);
 prf_id = (*-- dp);
 is_client = (*-- dp);
 br_ssl_engine_switch_gcm_out(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), is_client, prf_id,
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->iaes_ctr, cipher_key_len);
    }
    break;
   case 73: {
 int is_client, prf_id, mac_id, aes;
 unsigned cipher_key_len;
 cipher_key_len = (*-- dp);
 aes = (*-- dp);
 mac_id = (*-- dp);
 prf_id = (*-- dp);
 is_client = (*-- dp);
 br_ssl_engine_switch_cbc_in(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), is_client, prf_id, mac_id,
  aes ? ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->iaes_cbcdec : ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->ides_cbcdec, cipher_key_len);
    }
    break;
   case 74: {
 int is_client, prf_id, mac_id, aes;
 unsigned cipher_key_len;
 cipher_key_len = (*-- dp);
 aes = (*-- dp);
 mac_id = (*-- dp);
 prf_id = (*-- dp);
 is_client = (*-- dp);
 br_ssl_engine_switch_cbc_out(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), is_client, prf_id, mac_id,
  aes ? ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->iaes_cbcenc : ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->ides_cbcenc, cipher_key_len);
    }
    break;
   case 75: {
 int is_client, prf_id;
 prf_id = (*-- dp);
 is_client = (*-- dp);
 br_ssl_engine_switch_chapol_in(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), is_client, prf_id);
    }
    break;
   case 76: {
 int is_client, prf_id;
 prf_id = (*-- dp);
 is_client = (*-- dp);
 br_ssl_engine_switch_chapol_out(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))), is_client, prf_id);
    }
    break;
   case 77: {
 size_t len = (*-- dp);
 size_t u;
 for (u = 0; u < ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->protocol_names_num; u ++) {
  const char *name;
  name = ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->protocol_names[u];
  if (len == g_strlen(name) && g_memcmp(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->pad, name, len) == 0) {
   do { *dp = (u); dp ++; } while (0);
   goto t0_next;
  }
 }
 do { *(int32_t *)dp = (-1); dp ++; } while (0);
    }
    break;
   case 78: {
 size_t u;
 uint32_t total;
 total = 0;
 for (u = 0; u < ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->chain_len; u ++) {
  total += 3 + (uint32_t)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->chain[u].data_len;
 }
 do { *dp = (total); dp ++; } while (0);
    }
    break;
   case 79: {
 int c = (int)(*(int32_t *)(-- dp));
 uint32_t x = (*-- dp);
 do { *dp = (x >> c); dp ++; } while (0);
    }
    break;
   case 80: {
 size_t sig_len = (*-- dp);
 int use_rsa = (*(int32_t *)(-- dp));
 int hash = (*(int32_t *)(-- dp));
 do { *dp = (verify_SKE_sig(((br_ssl_client_context *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))), hash, use_rsa, sig_len)); dp ++; } while (0);
    }
    break;
   case 81: {
 size_t clen = ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_out;
 if (clen > 0) {
  uint32_t addr, len;
  len = (*-- dp);
  addr = (*-- dp);
  if ((size_t)len < clen) {
   clen = (size_t)len;
  }
  memcpy(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hbuf_out, (unsigned char *)((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu))) + addr, clen);
  if (((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->record_type_out == 22) {
   br_multihash_update(&((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->mhash, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hbuf_out, clen);
  }
  do { *dp = (addr + (uint32_t)clen); dp ++; } while (0);
  do { *dp = (len - (uint32_t)clen); dp ++; } while (0);
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hbuf_out += clen;
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_out -= clen;
 }
    }
    break;
   case 82: {
 unsigned char x;
 x = (unsigned char)(*-- dp);
 if (((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_out > 0) {
  if (((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->record_type_out == 22) {
   br_multihash_update(&((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->mhash, &x, 1);
  }
  *((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hbuf_out ++ = x;
  ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->hlen_out --;
  do { *(int32_t *)dp = (-1); dp ++; } while (0);
 } else {
  do { *(int32_t *)dp = (0); dp ++; } while (0);
 }
    }
    break;
   case 83: {
 const br_x509_class *xc;
 size_t len;
 xc = *(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx);
 len = (*-- dp);
 g_append(xc->append, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->pad, len);
    }
    break;
   case 84: {
 const br_x509_class *xc;
 xc = *(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx);
 g_end_cert(xc->end_cert, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx);
    }
    break;
   case 85: {
 const br_x509_class *xc;
 xc = *(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx);
 do { *dp = (g_end_chain(xc->end_chain, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx)); dp ++; } while (0);
    }
    break;
   case 86: {
 const br_x509_class *xc;
 xc = *(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx);
 g_start_cert(xc->start_cert, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx, (*-- dp));
    }
    break;
   case 87: {
 const br_x509_class *xc;
 uint32_t bc;
 bc = (*-- dp);
 xc = *(((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx);
 g_start_chain(xc->start_chain, ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->x509ctx, bc ? ((br_ssl_engine_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_ssl_engine_context, cpu)))->server_name : ((void*)0));
    }
    break;
   }
  } else {
   do { const unsigned char *t0_newip; uint32_t t0_lnum; t0_newip = &t0_codeblock[t0_caddr[(t0x) - 88]]; t0_lnum = t0_parse7E_unsigned(&t0_newip); (rp) += t0_lnum; *((rp) ++) = (uint32_t)((ip) - &t0_codeblock[0]) + (t0_lnum << 16); (ip) = t0_newip; } while (0);
  }
 }
t0_exit:
 ((t0_context *)t0ctx)->dp = dp;
 ((t0_context *)t0ctx)->rp = rp;
 ((t0_context *)t0ctx)->ip = ip;
}
void
br_sslio_init(br_sslio_context *ctx,
 br_ssl_engine_context *engine,
 int (*low_read)(void *read_context,
  unsigned char *data, size_t len),
 void *read_context,
 int (*low_write)(void *write_context,
  const unsigned char *data, size_t len),
 void *write_context)
{
 ctx->engine = engine;
 ctx->low_read = low_read;
 ctx->read_context = read_context;
 ctx->low_write = low_write;
 ctx->write_context = write_context;
}
static int
run_until(br_sslio_context *ctx, unsigned target)
{
 for (;;) {
  unsigned state;
  state = br_ssl_engine_current_state(ctx->engine);
  if (state & 0x0001) {
   return -1;
  }
  if (state & 0x0002) {
   unsigned char *buf;
   size_t len;
   int wlen;
   buf = br_ssl_engine_sendrec_buf(ctx->engine, &len);
   wlen = g_write(ctx->low_write, ctx->write_context, buf, len);
   if (wlen < 0) {
    if (!ctx->engine->shutdown_recv) {
     br_ssl_engine_fail(
      ctx->engine, 31);
    }
    return -1;
   }
   if (wlen > 0) {
    br_ssl_engine_sendrec_ack(ctx->engine, wlen);
   }
   continue;
  }
  if (state & target) {
   return 0;
  }
  if (state & 0x0010) {
   return -1;
  }
  if (state & 0x0004) {
   unsigned char *buf;
   size_t len;
   int rlen;
   buf = br_ssl_engine_recvrec_buf(ctx->engine, &len);
   rlen = g_read(ctx->low_read, ctx->read_context, buf, len);
   if (rlen < 0) {
    br_ssl_engine_fail(ctx->engine, 31);
    return -1;
   }
   if (rlen > 0) {
    br_ssl_engine_recvrec_ack(ctx->engine, rlen);
   }
   continue;
  }
  br_ssl_engine_flush(ctx->engine, 0);
 }
}
int
br_sslio_write(br_sslio_context *ctx, const void *src, size_t len)
{
 unsigned char *buf;
 size_t alen;
 if (len == 0) {
  return 0;
 }
 if (run_until(ctx, 0x0008) < 0) {
  return -1;
 }
 buf = br_ssl_engine_sendapp_buf(ctx->engine, &alen);
 if (alen > len) {
  alen = len;
 }
 memcpy(buf, src, alen);
 br_ssl_engine_sendapp_ack(ctx->engine, alen);
 return (int)alen;
}
int
br_sslio_write_all(br_sslio_context *ctx, const void *src, size_t len)
{
 const unsigned char *buf;
 buf = src;
 while (len > 0) {
  int wlen;
  wlen = br_sslio_write(ctx, buf, len);
  if (wlen < 0) {
   return -1;
  }
  buf += wlen;
  len -= (size_t)wlen;
 }
 return 0;
}
void
in_cbc_init(br_sslrec_in_cbc_context *cc,
 const br_block_cbcdec_class *bc_impl,
 const void *bc_key, size_t bc_key_len,
 const br_hash_class *dig_impl,
 const void *mac_key, size_t mac_key_len, size_t mac_out_len,
 const void *iv)
{
 cc->vtable = &br_sslrec_in_cbc_vtable;
 cc->seq = 0;
 generic_enc_init(bc_impl->init, &cc->bc.vtable, bc_key, bc_key_len);
 br_hmac_key_init(&cc->mac, dig_impl, mac_key, mac_key_len);
 cc->mac_len = mac_out_len;
 if (iv == ((void*)0)) {
  memset(cc->iv, 0, sizeof cc->iv);
  cc->explicit_IV = 1;
 } else {
  memcpy(cc->iv, iv, bc_impl->block_size);
  cc->explicit_IV = 0;
 }
}
const br_sslrec_in_cbc_class br_sslrec_in_cbc_vtable = {
 {
  sizeof(br_sslrec_in_cbc_context),
  (int (*)(const br_sslrec_in_class *const *, size_t))
   0,
  (unsigned char *(*)(const br_sslrec_in_class **,
   int, unsigned, void *, size_t *))
   0
 },
 (void (*)(const br_sslrec_in_cbc_class **,
  const br_block_cbcdec_class *, const void *, size_t,
  const br_hash_class *, const void *, size_t, size_t,
  const void *))
  &in_cbc_init
};
void
out_cbc_init(br_sslrec_out_cbc_context *cc,
 const br_block_cbcenc_class *bc_impl,
 const void *bc_key, size_t bc_key_len,
 const br_hash_class *dig_impl,
 const void *mac_key, size_t mac_key_len, size_t mac_out_len,
 const void *iv)
{
 cc->vtable = &br_sslrec_out_cbc_vtable;
 cc->seq = 0;
 generic_enc_init(bc_impl->init, &cc->bc.vtable, bc_key, bc_key_len);
 br_hmac_key_init(&cc->mac, dig_impl, mac_key, mac_key_len);
 cc->mac_len = mac_out_len;
 if (iv == ((void*)0)) {
  memset(cc->iv, 0, sizeof cc->iv);
  cc->explicit_IV = 1;
 } else {
  memcpy(cc->iv, iv, bc_impl->block_size);
  cc->explicit_IV = 0;
 }
}
const br_sslrec_out_cbc_class br_sslrec_out_cbc_vtable = {
 {
  sizeof(br_sslrec_out_cbc_context),
  (void (*)(const br_sslrec_out_class *const *,
   size_t *, size_t *))
   0,
  (unsigned char *(*)(const br_sslrec_out_class **,
   int, unsigned, void *, size_t *))
   0
 },
 (void (*)(const br_sslrec_out_cbc_class **,
  const br_block_cbcenc_class *, const void *, size_t,
  const br_hash_class *, const void *, size_t, size_t,
  const void *))
  &out_cbc_init
};
void
gen_ccm_init(br_sslrec_ccm_context *cc,
 const br_block_ctrcbc_class *bc_impl,
 const void *key, size_t key_len,
 const void *iv, size_t tag_len)
{
 cc->seq = 0;
 generic_enc_init(bc_impl->init, &cc->bc.vtable, key, key_len);
 memcpy(cc->iv, iv, sizeof cc->iv);
 cc->tag_len = tag_len;
}
void
in_ccm_init(br_sslrec_ccm_context *cc,
 const br_block_ctrcbc_class *bc_impl,
 const void *key, size_t key_len,
 const void *iv, size_t tag_len)
{
 cc->vtable.in = &br_sslrec_in_ccm_vtable;
 gen_ccm_init(cc, bc_impl, key, key_len, iv, tag_len);
}
const br_sslrec_in_ccm_class br_sslrec_in_ccm_vtable = {
 {
  sizeof(br_sslrec_ccm_context),
  (int (*)(const br_sslrec_in_class *const *, size_t))
   0,
  (unsigned char *(*)(const br_sslrec_in_class **,
   int, unsigned, void *, size_t *))
   0
 },
 (void (*)(const br_sslrec_in_ccm_class **,
  const br_block_ctrcbc_class *, const void *, size_t,
  const void *, size_t))
  &in_ccm_init
};
void
out_ccm_init(br_sslrec_ccm_context *cc,
 const br_block_ctrcbc_class *bc_impl,
 const void *key, size_t key_len,
 const void *iv, size_t tag_len)
{
 cc->vtable.out = &br_sslrec_out_ccm_vtable;
 gen_ccm_init(cc, bc_impl, key, key_len, iv, tag_len);
}
const br_sslrec_out_ccm_class br_sslrec_out_ccm_vtable = {
 {
  sizeof(br_sslrec_ccm_context),
  (void (*)(const br_sslrec_out_class *const *,
   size_t *, size_t *))
   0,
  (unsigned char *(*)(const br_sslrec_out_class **,
   int, unsigned, void *, size_t *))
   0
 },
 (void (*)(const br_sslrec_out_ccm_class **,
  const br_block_ctrcbc_class *, const void *, size_t,
  const void *, size_t))
  &out_ccm_init
};
static void
gen_chapol_init(br_sslrec_chapol_context *cc,
 br_chacha20_run ichacha, br_poly1305_run ipoly,
 const void *key, const void *iv)
{
 cc->seq = 0;
 cc->ichacha = ichacha;
 cc->ipoly = ipoly;
 memcpy(cc->key, key, sizeof cc->key);
 memcpy(cc->iv, iv, sizeof cc->iv);
}
static void
gen_chapol_process(br_sslrec_chapol_context *cc,
 int record_type, unsigned version, void *data, size_t len,
 void *tag, int encrypt)
{
 unsigned char header[13];
 unsigned char nonce[12];
 uint64_t seq;
 size_t u;
 seq = cc->seq ++;
 br_enc64be(header, seq);
 header[8] = (unsigned char)record_type;
 br_enc16be(header + 9, version);
 br_enc16be(header + 11, len);
 memcpy(nonce, cc->iv, 12);
 for (u = 0; u < 8; u ++) {
  nonce[11 - u] ^= (unsigned char)seq;
  seq >>= 8;
 }
 generic_ipoly(cc->ipoly, cc->key, nonce, data, len, header, sizeof header,
  tag, cc->ichacha, encrypt);
}
void
in_chapol_init(br_sslrec_chapol_context *cc,
 br_chacha20_run ichacha, br_poly1305_run ipoly,
 const void *key, const void *iv)
{
 cc->vtable.in = &br_sslrec_in_chapol_vtable;
 gen_chapol_init(cc, ichacha, ipoly, key, iv);
}
int
chapol_check_length(const br_sslrec_chapol_context *cc, size_t rlen)
{
 (void)cc;
 return rlen >= 16 && rlen <= (16384 + 16);
}
unsigned char *
chapol_decrypt(br_sslrec_chapol_context *cc,
 int record_type, unsigned version, void *data, size_t *data_len)
{
 unsigned char *buf;
 size_t u, len;
 unsigned char tag[16];
 unsigned bad;
 buf = data;
 len = *data_len - 16;
 gen_chapol_process(cc, record_type, version, buf, len, tag, 0);
 bad = 0;
 for (u = 0; u < 16; u ++) {
  bad |= tag[u] ^ buf[len + u];
 }
 if (bad) {
  return ((void*)0);
 }
 *data_len = len;
 return buf;
}
const br_sslrec_in_chapol_class br_sslrec_in_chapol_vtable = {
 {
  sizeof(br_sslrec_chapol_context),
  (int (*)(const br_sslrec_in_class *const *, size_t))
   &chapol_check_length,
  (unsigned char *(*)(const br_sslrec_in_class **,
   int, unsigned, void *, size_t *))
   &chapol_decrypt
 },
 (void (*)(const br_sslrec_in_chapol_class **,
  br_chacha20_run, br_poly1305_run,
  const void *, const void *))
  &in_chapol_init
};
void
out_chapol_init(br_sslrec_chapol_context *cc,
 br_chacha20_run ichacha, br_poly1305_run ipoly,
 const void *key, const void *iv)
{
 cc->vtable.out = &br_sslrec_out_chapol_vtable;
 gen_chapol_init(cc, ichacha, ipoly, key, iv);
}
void
chapol_max_plaintext(const br_sslrec_chapol_context *cc,
 size_t *start, size_t *end)
{
 size_t len;
 (void)cc;
 len = *end - *start - 16;
 if (len > 16384) {
  len = 16384;
 }
 *end = *start + len;
}
unsigned char *
chapol_encrypt(br_sslrec_chapol_context *cc,
 int record_type, unsigned version, void *data, size_t *data_len)
{
 unsigned char *buf;
 size_t len;
 buf = data;
 len = *data_len;
 gen_chapol_process(cc, record_type, version, buf, len, buf + len, 1);
 buf -= 5;
 buf[0] = (unsigned char)record_type;
 br_enc16be(buf + 1, version);
 br_enc16be(buf + 3, len + 16);
 *data_len = len + 21;
 return buf;
}
const br_sslrec_out_chapol_class br_sslrec_out_chapol_vtable = {
 {
  sizeof(br_sslrec_chapol_context),
  (void (*)(const br_sslrec_out_class *const *,
   size_t *, size_t *))
   &chapol_max_plaintext,
  (unsigned char *(*)(const br_sslrec_out_class **,
   int, unsigned, void *, size_t *))
   &chapol_encrypt
 },
 (void (*)(const br_sslrec_out_chapol_class **,
  br_chacha20_run, br_poly1305_run,
  const void *, const void *))
  &out_chapol_init
};
static void
gen_gcm_init(br_sslrec_gcm_context *cc,
 const br_block_ctr_class *bc_impl,
 const void *key, size_t key_len,
 br_ghash gh_impl,
 const void *iv)
{
 unsigned char tmp[12];
 cc->seq = 0;
 g_br_block_init(bc_impl->init, &cc->bc.vtable, key, key_len);
 cc->gh = gh_impl;
 memcpy(cc->iv, iv, sizeof cc->iv);
 memset(cc->h, 0, sizeof cc->h);
 memset(tmp, 0, sizeof tmp);
 g_br_block_ctr_run(bc_impl->run, &cc->bc.vtable, tmp, 0, cc->h, sizeof cc->h);
}
void
in_gcm_init(br_sslrec_gcm_context *cc,
 const br_block_ctr_class *bc_impl,
 const void *key, size_t key_len,
 br_ghash gh_impl,
 const void *iv)
{
 cc->vtable.in = &br_sslrec_in_gcm_vtable;
 gen_gcm_init(cc, bc_impl, key, key_len, gh_impl, iv);
}
const br_sslrec_in_gcm_class br_sslrec_in_gcm_vtable = {
 {
  sizeof(br_sslrec_gcm_context),
  (int (*)(const br_sslrec_in_class *const *, size_t))
   0,
  (unsigned char *(*)(const br_sslrec_in_class **,
   int, unsigned, void *, size_t *))
   0
 },
 (void (*)(const br_sslrec_in_gcm_class **,
  const br_block_ctr_class *, const void *, size_t,
  br_ghash, const void *))
  &in_gcm_init
};
void
out_gcm_init(br_sslrec_gcm_context *cc,
 const br_block_ctr_class *bc_impl,
 const void *key, size_t key_len,
 br_ghash gh_impl,
 const void *iv)
{
 cc->vtable.out = &br_sslrec_out_gcm_vtable;
 gen_gcm_init(cc, bc_impl, key, key_len, gh_impl, iv);
}
const br_sslrec_out_gcm_class br_sslrec_out_gcm_vtable = {
 {
  sizeof(br_sslrec_gcm_context),
  (void (*)(const br_sslrec_out_class *const *,
   size_t *, size_t *))
   0,
  (unsigned char *(*)(const br_sslrec_out_class **,
   int, unsigned, void *, size_t *))
   0
 },
 (void (*)(const br_sslrec_out_gcm_class **,
  const br_block_ctr_class *, const void *, size_t,
  br_ghash, const void *))
  &out_gcm_init
};
void
br_aes_ct64_bitslice_Sbox(uint64_t *q)
{
 uint64_t x0, x1, x2, x3, x4, x5, x6, x7;
 uint64_t y1, y2, y3, y4, y5, y6, y7, y8, y9;
 uint64_t y10, y11, y12, y13, y14, y15, y16, y17, y18, y19;
 uint64_t y20, y21;
 uint64_t z0, z1, z2, z3, z4, z5, z6, z7, z8, z9;
 uint64_t z10, z11, z12, z13, z14, z15, z16, z17;
 uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t9;
 uint64_t t10, t11, t12, t13, t14, t15, t16, t17, t18, t19;
 uint64_t t20, t21, t22, t23, t24, t25, t26, t27, t28, t29;
 uint64_t t30, t31, t32, t33, t34, t35, t36, t37, t38, t39;
 uint64_t t40, t41, t42, t43, t44, t45, t46, t47, t48, t49;
 uint64_t t50, t51, t52, t53, t54, t55, t56, t57, t58, t59;
 uint64_t t60, t61, t62, t63, t64, t65, t66, t67;
 uint64_t s0, s1, s2, s3, s4, s5, s6, s7;
 x0 = q[7];
 x1 = q[6];
 x2 = q[5];
 x3 = q[4];
 x4 = q[3];
 x5 = q[2];
 x6 = q[1];
 x7 = q[0];
 y14 = x3 ^ x5;
 y13 = x0 ^ x6;
 y9 = x0 ^ x3;
 y8 = x0 ^ x5;
 t0 = x1 ^ x2;
 y1 = t0 ^ x7;
 y4 = y1 ^ x3;
 y12 = y13 ^ y14;
 y2 = y1 ^ x0;
 y5 = y1 ^ x6;
 y3 = y5 ^ y8;
 t1 = x4 ^ y12;
 y15 = t1 ^ x5;
 y20 = t1 ^ x1;
 y6 = y15 ^ x7;
 y10 = y15 ^ t0;
 y11 = y20 ^ y9;
 y7 = x7 ^ y11;
 y17 = y10 ^ y11;
 y19 = y10 ^ y8;
 y16 = t0 ^ y11;
 y21 = y13 ^ y16;
 y18 = x0 ^ y16;
 t2 = y12 & y15;
 t3 = y3 & y6;
 t4 = t3 ^ t2;
 t5 = y4 & x7;
 t6 = t5 ^ t2;
 t7 = y13 & y16;
 t8 = y5 & y1;
 t9 = t8 ^ t7;
 t10 = y2 & y7;
 t11 = t10 ^ t7;
 t12 = y9 & y11;
 t13 = y14 & y17;
 t14 = t13 ^ t12;
 t15 = y8 & y10;
 t16 = t15 ^ t12;
 t17 = t4 ^ t14;
 t18 = t6 ^ t16;
 t19 = t9 ^ t14;
 t20 = t11 ^ t16;
 t21 = t17 ^ y20;
 t22 = t18 ^ y19;
 t23 = t19 ^ y21;
 t24 = t20 ^ y18;
 t25 = t21 ^ t22;
 t26 = t21 & t23;
 t27 = t24 ^ t26;
 t28 = t25 & t27;
 t29 = t28 ^ t22;
 t30 = t23 ^ t24;
 t31 = t22 ^ t26;
 t32 = t31 & t30;
 t33 = t32 ^ t24;
 t34 = t23 ^ t33;
 t35 = t27 ^ t33;
 t36 = t24 & t35;
 t37 = t36 ^ t34;
 t38 = t27 ^ t36;
 t39 = t29 & t38;
 t40 = t25 ^ t39;
 t41 = t40 ^ t37;
 t42 = t29 ^ t33;
 t43 = t29 ^ t40;
 t44 = t33 ^ t37;
 t45 = t42 ^ t41;
 z0 = t44 & y15;
 z1 = t37 & y6;
 z2 = t33 & x7;
 z3 = t43 & y16;
 z4 = t40 & y1;
 z5 = t29 & y7;
 z6 = t42 & y11;
 z7 = t45 & y17;
 z8 = t41 & y10;
 z9 = t44 & y12;
 z10 = t37 & y3;
 z11 = t33 & y4;
 z12 = t43 & y13;
 z13 = t40 & y5;
 z14 = t29 & y2;
 z15 = t42 & y9;
 z16 = t45 & y14;
 z17 = t41 & y8;
 t46 = z15 ^ z16;
 t47 = z10 ^ z11;
 t48 = z5 ^ z13;
 t49 = z9 ^ z10;
 t50 = z2 ^ z12;
 t51 = z2 ^ z5;
 t52 = z7 ^ z8;
 t53 = z0 ^ z3;
 t54 = z6 ^ z7;
 t55 = z16 ^ z17;
 t56 = z12 ^ t48;
 t57 = t50 ^ t53;
 t58 = z4 ^ t46;
 t59 = z3 ^ t54;
 t60 = t46 ^ t57;
 t61 = z14 ^ t57;
 t62 = t52 ^ t58;
 t63 = t49 ^ t58;
 t64 = z4 ^ t59;
 t65 = t61 ^ t62;
 t66 = z1 ^ t63;
 s0 = t59 ^ t63;
 s6 = t56 ^ ~t62;
 s7 = t48 ^ ~t60;
 t67 = t64 ^ t65;
 s3 = t53 ^ t66;
 s4 = t51 ^ t66;
 s5 = t47 ^ t65;
 s1 = t64 ^ ~s3;
 s2 = t55 ^ ~t67;
 q[7] = s0;
 q[6] = s1;
 q[5] = s2;
 q[4] = s3;
 q[3] = s4;
 q[2] = s5;
 q[1] = s6;
 q[0] = s7;
}
void
br_aes_ct64_ortho(uint64_t *q)
{
 do { uint64_t a, b; a = (q[0]); b = (q[1]); (q[0]) = (a & (uint64_t)0x5555555555555555) | ((b & (uint64_t)0x5555555555555555) << (1)); (q[1]) = ((a & (uint64_t)0xAAAAAAAAAAAAAAAA) >> (1)) | (b & (uint64_t)0xAAAAAAAAAAAAAAAA); } while (0);
 do { uint64_t a, b; a = (q[2]); b = (q[3]); (q[2]) = (a & (uint64_t)0x5555555555555555) | ((b & (uint64_t)0x5555555555555555) << (1)); (q[3]) = ((a & (uint64_t)0xAAAAAAAAAAAAAAAA) >> (1)) | (b & (uint64_t)0xAAAAAAAAAAAAAAAA); } while (0);
 do { uint64_t a, b; a = (q[4]); b = (q[5]); (q[4]) = (a & (uint64_t)0x5555555555555555) | ((b & (uint64_t)0x5555555555555555) << (1)); (q[5]) = ((a & (uint64_t)0xAAAAAAAAAAAAAAAA) >> (1)) | (b & (uint64_t)0xAAAAAAAAAAAAAAAA); } while (0);
 do { uint64_t a, b; a = (q[6]); b = (q[7]); (q[6]) = (a & (uint64_t)0x5555555555555555) | ((b & (uint64_t)0x5555555555555555) << (1)); (q[7]) = ((a & (uint64_t)0xAAAAAAAAAAAAAAAA) >> (1)) | (b & (uint64_t)0xAAAAAAAAAAAAAAAA); } while (0);
 do { uint64_t a, b; a = (q[0]); b = (q[2]); (q[0]) = (a & (uint64_t)0x3333333333333333) | ((b & (uint64_t)0x3333333333333333) << (2)); (q[2]) = ((a & (uint64_t)0xCCCCCCCCCCCCCCCC) >> (2)) | (b & (uint64_t)0xCCCCCCCCCCCCCCCC); } while (0);
 do { uint64_t a, b; a = (q[1]); b = (q[3]); (q[1]) = (a & (uint64_t)0x3333333333333333) | ((b & (uint64_t)0x3333333333333333) << (2)); (q[3]) = ((a & (uint64_t)0xCCCCCCCCCCCCCCCC) >> (2)) | (b & (uint64_t)0xCCCCCCCCCCCCCCCC); } while (0);
 do { uint64_t a, b; a = (q[4]); b = (q[6]); (q[4]) = (a & (uint64_t)0x3333333333333333) | ((b & (uint64_t)0x3333333333333333) << (2)); (q[6]) = ((a & (uint64_t)0xCCCCCCCCCCCCCCCC) >> (2)) | (b & (uint64_t)0xCCCCCCCCCCCCCCCC); } while (0);
 do { uint64_t a, b; a = (q[5]); b = (q[7]); (q[5]) = (a & (uint64_t)0x3333333333333333) | ((b & (uint64_t)0x3333333333333333) << (2)); (q[7]) = ((a & (uint64_t)0xCCCCCCCCCCCCCCCC) >> (2)) | (b & (uint64_t)0xCCCCCCCCCCCCCCCC); } while (0);
 do { uint64_t a, b; a = (q[0]); b = (q[4]); (q[0]) = (a & (uint64_t)0x0F0F0F0F0F0F0F0F) | ((b & (uint64_t)0x0F0F0F0F0F0F0F0F) << (4)); (q[4]) = ((a & (uint64_t)0xF0F0F0F0F0F0F0F0) >> (4)) | (b & (uint64_t)0xF0F0F0F0F0F0F0F0); } while (0);
 do { uint64_t a, b; a = (q[1]); b = (q[5]); (q[1]) = (a & (uint64_t)0x0F0F0F0F0F0F0F0F) | ((b & (uint64_t)0x0F0F0F0F0F0F0F0F) << (4)); (q[5]) = ((a & (uint64_t)0xF0F0F0F0F0F0F0F0) >> (4)) | (b & (uint64_t)0xF0F0F0F0F0F0F0F0); } while (0);
 do { uint64_t a, b; a = (q[2]); b = (q[6]); (q[2]) = (a & (uint64_t)0x0F0F0F0F0F0F0F0F) | ((b & (uint64_t)0x0F0F0F0F0F0F0F0F) << (4)); (q[6]) = ((a & (uint64_t)0xF0F0F0F0F0F0F0F0) >> (4)) | (b & (uint64_t)0xF0F0F0F0F0F0F0F0); } while (0);
 do { uint64_t a, b; a = (q[3]); b = (q[7]); (q[3]) = (a & (uint64_t)0x0F0F0F0F0F0F0F0F) | ((b & (uint64_t)0x0F0F0F0F0F0F0F0F) << (4)); (q[7]) = ((a & (uint64_t)0xF0F0F0F0F0F0F0F0) >> (4)) | (b & (uint64_t)0xF0F0F0F0F0F0F0F0); } while (0);
}
void
br_aes_ct64_interleave_in(uint64_t *q0, uint64_t *q1, const uint32_t *w)
{
 uint64_t x0, x1, x2, x3;
 x0 = w[0];
 x1 = w[1];
 x2 = w[2];
 x3 = w[3];
 x0 |= (x0 << 16);
 x1 |= (x1 << 16);
 x2 |= (x2 << 16);
 x3 |= (x3 << 16);
 x0 &= (uint64_t)0x0000FFFF0000FFFF;
 x1 &= (uint64_t)0x0000FFFF0000FFFF;
 x2 &= (uint64_t)0x0000FFFF0000FFFF;
 x3 &= (uint64_t)0x0000FFFF0000FFFF;
 x0 |= (x0 << 8);
 x1 |= (x1 << 8);
 x2 |= (x2 << 8);
 x3 |= (x3 << 8);
 x0 &= (uint64_t)0x00FF00FF00FF00FF;
 x1 &= (uint64_t)0x00FF00FF00FF00FF;
 x2 &= (uint64_t)0x00FF00FF00FF00FF;
 x3 &= (uint64_t)0x00FF00FF00FF00FF;
 *q0 = x0 | (x2 << 8);
 *q1 = x1 | (x3 << 8);
}
void
br_aes_ct64_interleave_out(uint32_t *w, uint64_t q0, uint64_t q1)
{
 uint64_t x0, x1, x2, x3;
 x0 = q0 & (uint64_t)0x00FF00FF00FF00FF;
 x1 = q1 & (uint64_t)0x00FF00FF00FF00FF;
 x2 = (q0 >> 8) & (uint64_t)0x00FF00FF00FF00FF;
 x3 = (q1 >> 8) & (uint64_t)0x00FF00FF00FF00FF;
 x0 |= (x0 >> 8);
 x1 |= (x1 >> 8);
 x2 |= (x2 >> 8);
 x3 |= (x3 >> 8);
 x0 &= (uint64_t)0x0000FFFF0000FFFF;
 x1 &= (uint64_t)0x0000FFFF0000FFFF;
 x2 &= (uint64_t)0x0000FFFF0000FFFF;
 x3 &= (uint64_t)0x0000FFFF0000FFFF;
 w[0] = (uint32_t)x0 | (uint32_t)(x0 >> 16);
 w[1] = (uint32_t)x1 | (uint32_t)(x1 >> 16);
 w[2] = (uint32_t)x2 | (uint32_t)(x2 >> 16);
 w[3] = (uint32_t)x3 | (uint32_t)(x3 >> 16);
}
static const unsigned char Rcon[] = {
 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
};
static uint32_t
sub_word(uint32_t x)
{
 uint64_t q[8];
 memset(q, 0, sizeof q);
 q[0] = x;
 br_aes_ct64_ortho(q);
 br_aes_ct64_bitslice_Sbox(q);
 br_aes_ct64_ortho(q);
 return (uint32_t)q[0];
}
unsigned
br_aes_ct64_keysched(uint64_t *comp_skey, const void *key, size_t key_len)
{
 unsigned num_rounds;
 int i, j, k, nk, nkf;
 uint32_t tmp;
 uint32_t skey[60];
 switch (key_len) {
 case 16:
  num_rounds = 10;
  break;
 case 24:
  num_rounds = 12;
  break;
 case 32:
  num_rounds = 14;
  break;
 default:
  return 0;
 }
 nk = (int)(key_len >> 2);
 nkf = (int)((num_rounds + 1) << 2);
 br_range_dec32le(skey, (key_len >> 2), key);
 tmp = skey[(key_len >> 2) - 1];
 for (i = nk, j = 0, k = 0; i < nkf; i ++) {
  if (j == 0) {
   tmp = (tmp << 24) | (tmp >> 8);
   tmp = sub_word(tmp) ^ Rcon[k];
  } else if (nk > 6 && j == 4) {
   tmp = sub_word(tmp);
  }
  tmp ^= skey[i - nk];
  skey[i] = tmp;
  if (++ j == nk) {
   j = 0;
   k ++;
  }
 }
 for (i = 0, j = 0; i < nkf; i += 4, j += 2) {
  uint64_t q[8];
  br_aes_ct64_interleave_in(&q[0], &q[4], skey + i);
  q[1] = q[0];
  q[2] = q[0];
  q[3] = q[0];
  q[5] = q[4];
  q[6] = q[4];
  q[7] = q[4];
  br_aes_ct64_ortho(q);
  comp_skey[j + 0] =
     (q[0] & (uint64_t)0x1111111111111111)
   | (q[1] & (uint64_t)0x2222222222222222)
   | (q[2] & (uint64_t)0x4444444444444444)
   | (q[3] & (uint64_t)0x8888888888888888);
  comp_skey[j + 1] =
     (q[4] & (uint64_t)0x1111111111111111)
   | (q[5] & (uint64_t)0x2222222222222222)
   | (q[6] & (uint64_t)0x4444444444444444)
   | (q[7] & (uint64_t)0x8888888888888888);
 }
 return num_rounds;
}
void
br_aes_ct64_skey_expand(uint64_t *skey,
 unsigned num_rounds, const uint64_t *comp_skey)
{
 unsigned u, v, n;
 n = (num_rounds + 1) << 1;
 for (u = 0, v = 0; u < n; u ++, v += 4) {
  uint64_t x0, x1, x2, x3;
  x0 = x1 = x2 = x3 = comp_skey[u];
  x0 &= (uint64_t)0x1111111111111111;
  x1 &= (uint64_t)0x2222222222222222;
  x2 &= (uint64_t)0x4444444444444444;
  x3 &= (uint64_t)0x8888888888888888;
  x1 >>= 1;
  x2 >>= 2;
  x3 >>= 3;
  skey[v + 0] = (x0 << 4) - x0;
  skey[v + 1] = (x1 << 4) - x1;
  skey[v + 2] = (x2 << 4) - x2;
  skey[v + 3] = (x3 << 4) - x3;
 }
}
const br_block_cbcdec_class br_aes_ct64_cbcdec_vtable = {
 sizeof(br_aes_ct64_cbcdec_keys),
 16,
 4,
 (void (*)(const br_block_cbcdec_class **, const void *, size_t))
  0,
 (void (*)(const br_block_cbcdec_class *const *, void *, void *, size_t))
  0
};
void
br_aes_ct64_cbcenc_init(br_aes_ct64_cbcenc_keys *ctx,
 const void *key, size_t len)
{
 ctx->vtable = &br_aes_ct64_cbcenc_vtable;
 ctx->num_rounds = br_aes_ct64_keysched(ctx->skey, key, len);
}
const br_block_cbcenc_class br_aes_ct64_cbcenc_vtable = {
 sizeof(br_aes_ct64_cbcenc_keys),
 16,
 4,
 (void (*)(const br_block_cbcenc_class **, const void *, size_t))
  &br_aes_ct64_cbcenc_init,
 (void (*)(const br_block_cbcenc_class *const *, void *, void *, size_t))
  0
};
uint32_t
br_aes_ct64_ctr_run(const br_aes_ct64_ctr_keys *ctx,
 const void *iv, uint32_t cc, void *data, size_t len)
{
 unsigned char *buf;
 uint32_t ivw[16];
 uint64_t sk_exp[120];
 br_aes_ct64_skey_expand(sk_exp, ctx->num_rounds, ctx->skey);
 br_range_dec32le(ivw, 3, iv);
 memcpy(ivw + 4, ivw, 3 * sizeof(uint32_t));
 memcpy(ivw + 8, ivw, 3 * sizeof(uint32_t));
 memcpy(ivw + 12, ivw, 3 * sizeof(uint32_t));
 buf = data;
 while (len > 0) {
  uint64_t q[8];
  uint32_t w[16];
  unsigned char tmp[64];
  int i;
  memcpy(w, ivw, sizeof ivw);
  w[3] = br_swap32(cc);
  w[7] = br_swap32(cc + 1);
  w[11] = br_swap32(cc + 2);
  w[15] = br_swap32(cc + 3);
  for (i = 0; i < 4; i ++) {
   br_aes_ct64_interleave_in(
    &q[i], &q[i + 4], w + (i << 2));
  }
  br_aes_ct64_ortho(q);
  br_aes_ct64_bitslice_encrypt(ctx->num_rounds, sk_exp, q);
  br_aes_ct64_ortho(q);
  for (i = 0; i < 4; i ++) {
   br_aes_ct64_interleave_out(
    w + (i << 2), q[i], q[i + 4]);
  }
  br_range_enc32le(tmp, w, 16);
  if (len <= 64) {
   xorbuf(buf, tmp, len);
   cc += (uint32_t)len >> 4;
   break;
  }
  xorbuf(buf, tmp, 64);
  buf += 64;
  len -= 64;
  cc += 4;
 }
 return cc;
}
const br_block_ctr_class br_aes_ct64_ctr_vtable = {
 sizeof(br_aes_ct64_ctr_keys),
 16,
 4,
 (void (*)(const br_block_ctr_class **, const void *, size_t))
  0,
 (uint32_t (*)(const br_block_ctr_class *const *,
  const void *, uint32_t, void *, size_t))
  &br_aes_ct64_ctr_run
};
void
br_aes_ct64_ctrcbc_init(br_aes_ct64_ctrcbc_keys *ctx,
 const void *key, size_t len)
{
 ctx->vtable = &br_aes_ct64_ctrcbc_vtable;
 ctx->num_rounds = br_aes_ct64_keysched(ctx->skey, key, len);
}
const br_block_ctrcbc_class br_aes_ct64_ctrcbc_vtable = {
 sizeof(br_aes_ct64_ctrcbc_keys),
 16,
 4,
 (void (*)(const br_block_ctrcbc_class **, const void *, size_t))
  &br_aes_ct64_ctrcbc_init,
 (void (*)(const br_block_ctrcbc_class *const *,
  void *, void *, void *, size_t))
  0,
 (void (*)(const br_block_ctrcbc_class *const *,
  void *, void *, void *, size_t))
  0,
 (void (*)(const br_block_ctrcbc_class *const *,
  void *, void *, size_t))
  0,
 (void (*)(const br_block_ctrcbc_class *const *,
  void *, const void *, size_t))
  0
};
static inline void
add_round_key(uint64_t *q, const uint64_t *sk)
{
 q[0] ^= sk[0];
 q[1] ^= sk[1];
 q[2] ^= sk[2];
 q[3] ^= sk[3];
 q[4] ^= sk[4];
 q[5] ^= sk[5];
 q[6] ^= sk[6];
 q[7] ^= sk[7];
}
static inline void
shift_rows(uint64_t *q)
{
 int i;
 for (i = 0; i < 8; i ++) {
  uint64_t x;
  x = q[i];
  q[i] = (x & (uint64_t)0x000000000000FFFF)
   | ((x & (uint64_t)0x00000000FFF00000) >> 4)
   | ((x & (uint64_t)0x00000000000F0000) << 12)
   | ((x & (uint64_t)0x0000FF0000000000) >> 8)
   | ((x & (uint64_t)0x000000FF00000000) << 8)
   | ((x & (uint64_t)0xF000000000000000) >> 12)
   | ((x & (uint64_t)0x0FFF000000000000) << 4);
 }
}
static inline uint64_t
rotr32(uint64_t x)
{
 return (x << 32) | (x >> 32);
}
static inline void
mix_columns(uint64_t *q)
{
 uint64_t q0, q1, q2, q3, q4, q5, q6, q7;
 uint64_t r0, r1, r2, r3, r4, r5, r6, r7;
 q0 = q[0];
 q1 = q[1];
 q2 = q[2];
 q3 = q[3];
 q4 = q[4];
 q5 = q[5];
 q6 = q[6];
 q7 = q[7];
 r0 = (q0 >> 16) | (q0 << 48);
 r1 = (q1 >> 16) | (q1 << 48);
 r2 = (q2 >> 16) | (q2 << 48);
 r3 = (q3 >> 16) | (q3 << 48);
 r4 = (q4 >> 16) | (q4 << 48);
 r5 = (q5 >> 16) | (q5 << 48);
 r6 = (q6 >> 16) | (q6 << 48);
 r7 = (q7 >> 16) | (q7 << 48);
 q[0] = q7 ^ r7 ^ r0 ^ rotr32(q0 ^ r0);
 q[1] = q0 ^ r0 ^ q7 ^ r7 ^ r1 ^ rotr32(q1 ^ r1);
 q[2] = q1 ^ r1 ^ r2 ^ rotr32(q2 ^ r2);
 q[3] = q2 ^ r2 ^ q7 ^ r7 ^ r3 ^ rotr32(q3 ^ r3);
 q[4] = q3 ^ r3 ^ q7 ^ r7 ^ r4 ^ rotr32(q4 ^ r4);
 q[5] = q4 ^ r4 ^ r5 ^ rotr32(q5 ^ r5);
 q[6] = q5 ^ r5 ^ r6 ^ rotr32(q6 ^ r6);
 q[7] = q6 ^ r6 ^ r7 ^ rotr32(q7 ^ r7);
}
void
br_aes_ct64_bitslice_encrypt(unsigned num_rounds,
 const uint64_t *skey, uint64_t *q)
{
 unsigned u;
 add_round_key(q, skey);
 for (u = 1; u < num_rounds; u ++) {
  br_aes_ct64_bitslice_Sbox(q);
  shift_rows(q);
  mix_columns(q);
  add_round_key(q, skey + (u << 3));
 }
 br_aes_ct64_bitslice_Sbox(q);
 shift_rows(q);
 add_round_key(q, skey + (num_rounds << 3));
}
uint32_t
br_chacha20_ct_run(const void *key,
 const void *iv, uint32_t cc, void *data, size_t len)
{
 unsigned char *buf;
 uint32_t kw[8], ivw[3];
 size_t u;
 static const uint32_t CW[] = {
  0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
 };
 buf = data;
 for (u = 0; u < 8; u ++) {
  kw[u] = br_dec32le((const unsigned char *)key + (u << 2));
 }
 for (u = 0; u < 3; u ++) {
  ivw[u] = br_dec32le((const unsigned char *)iv + (u << 2));
 }
 while (len > 0) {
  uint32_t state[16];
  int i;
  size_t clen;
  unsigned char tmp[64];
  memcpy(&state[0], CW, sizeof CW);
  memcpy(&state[4], kw, sizeof kw);
  state[12] = cc;
  memcpy(&state[13], ivw, sizeof ivw);
  for (i = 0; i < 10; i ++) {
   do { state[0] += state[4]; state[12] ^= state[0]; state[12] = (state[12] << 16) | (state[12] >> 16); state[8] += state[12]; state[4] ^= state[8]; state[4] = (state[4] << 12) | (state[4] >> 20); state[0] += state[4]; state[12] ^= state[0]; state[12] = (state[12] << 8) | (state[12] >> 24); state[8] += state[12]; state[4] ^= state[8]; state[4] = (state[4] << 7) | (state[4] >> 25); } while (0);
   do { state[1] += state[5]; state[13] ^= state[1]; state[13] = (state[13] << 16) | (state[13] >> 16); state[9] += state[13]; state[5] ^= state[9]; state[5] = (state[5] << 12) | (state[5] >> 20); state[1] += state[5]; state[13] ^= state[1]; state[13] = (state[13] << 8) | (state[13] >> 24); state[9] += state[13]; state[5] ^= state[9]; state[5] = (state[5] << 7) | (state[5] >> 25); } while (0);
   do { state[2] += state[6]; state[14] ^= state[2]; state[14] = (state[14] << 16) | (state[14] >> 16); state[10] += state[14]; state[6] ^= state[10]; state[6] = (state[6] << 12) | (state[6] >> 20); state[2] += state[6]; state[14] ^= state[2]; state[14] = (state[14] << 8) | (state[14] >> 24); state[10] += state[14]; state[6] ^= state[10]; state[6] = (state[6] << 7) | (state[6] >> 25); } while (0);
   do { state[3] += state[7]; state[15] ^= state[3]; state[15] = (state[15] << 16) | (state[15] >> 16); state[11] += state[15]; state[7] ^= state[11]; state[7] = (state[7] << 12) | (state[7] >> 20); state[3] += state[7]; state[15] ^= state[3]; state[15] = (state[15] << 8) | (state[15] >> 24); state[11] += state[15]; state[7] ^= state[11]; state[7] = (state[7] << 7) | (state[7] >> 25); } while (0);
   do { state[0] += state[5]; state[15] ^= state[0]; state[15] = (state[15] << 16) | (state[15] >> 16); state[10] += state[15]; state[5] ^= state[10]; state[5] = (state[5] << 12) | (state[5] >> 20); state[0] += state[5]; state[15] ^= state[0]; state[15] = (state[15] << 8) | (state[15] >> 24); state[10] += state[15]; state[5] ^= state[10]; state[5] = (state[5] << 7) | (state[5] >> 25); } while (0);
   do { state[1] += state[6]; state[12] ^= state[1]; state[12] = (state[12] << 16) | (state[12] >> 16); state[11] += state[12]; state[6] ^= state[11]; state[6] = (state[6] << 12) | (state[6] >> 20); state[1] += state[6]; state[12] ^= state[1]; state[12] = (state[12] << 8) | (state[12] >> 24); state[11] += state[12]; state[6] ^= state[11]; state[6] = (state[6] << 7) | (state[6] >> 25); } while (0);
   do { state[2] += state[7]; state[13] ^= state[2]; state[13] = (state[13] << 16) | (state[13] >> 16); state[8] += state[13]; state[7] ^= state[8]; state[7] = (state[7] << 12) | (state[7] >> 20); state[2] += state[7]; state[13] ^= state[2]; state[13] = (state[13] << 8) | (state[13] >> 24); state[8] += state[13]; state[7] ^= state[8]; state[7] = (state[7] << 7) | (state[7] >> 25); } while (0);
   do { state[3] += state[4]; state[14] ^= state[3]; state[14] = (state[14] << 16) | (state[14] >> 16); state[9] += state[14]; state[4] ^= state[9]; state[4] = (state[4] << 12) | (state[4] >> 20); state[3] += state[4]; state[14] ^= state[3]; state[14] = (state[14] << 8) | (state[14] >> 24); state[9] += state[14]; state[4] ^= state[9]; state[4] = (state[4] << 7) | (state[4] >> 25); } while (0);
  }
  for (u = 0; u < 4; u ++) {
   br_enc32le(&tmp[u << 2], state[u] + CW[u]);
  }
  for (u = 4; u < 12; u ++) {
   br_enc32le(&tmp[u << 2], state[u] + kw[u - 4]);
  }
  br_enc32le(&tmp[48], state[12] + cc);
  for (u = 13; u < 16; u ++) {
   br_enc32le(&tmp[u << 2], state[u] + ivw[u - 13]);
  }
  clen = len < 64 ? len : 64;
  for (u = 0; u < clen; u ++) {
   buf[u] ^= tmp[u];
  }
  buf += clen;
  len -= clen;
  cc ++;
 }
 return cc;
}
const br_block_cbcdec_class br_des_ct_cbcdec_vtable = {
 sizeof(br_des_ct_cbcdec_keys),
 8,
 3,
 (void (*)(const br_block_cbcdec_class **, const void *, size_t))
  0,
 (void (*)(const br_block_cbcdec_class *const *, void *, void *, size_t))
  0
};
const br_block_cbcenc_class br_des_ct_cbcenc_vtable = {
 sizeof(br_des_ct_cbcenc_keys),
 8,
 3,
 (void (*)(const br_block_cbcenc_class **, const void *, size_t))
  0,
 (void (*)(const br_block_cbcenc_class *const *, void *, void *, size_t))
  0
};
static void
poly1305_inner(uint32_t *acc, const uint32_t *r, const void *data, size_t len)
{
 const unsigned char *buf;
 uint32_t a0, a1, a2, a3, a4;
 uint32_t r0, r1, r2, r3, r4;
 uint32_t u1, u2, u3, u4;
 r0 = r[0];
 r1 = r[1];
 r2 = r[2];
 r3 = r[3];
 r4 = r[4];
 u1 = r1 * 5;
 u2 = r2 * 5;
 u3 = r3 * 5;
 u4 = r4 * 5;
 a0 = acc[0];
 a1 = acc[1];
 a2 = acc[2];
 a3 = acc[3];
 a4 = acc[4];
 buf = data;
 while (len > 0) {
  uint64_t w0, w1, w2, w3, w4;
  uint64_t c;
  unsigned char tmp[16];
  if (len < 16) {
   memset(tmp, 0, sizeof tmp);
   memcpy(tmp, buf, len);
   buf = tmp;
   len = 16;
  }
  a0 += br_dec32le(buf) & 0x03FFFFFF;
  a1 += (br_dec32le(buf + 3) >> 2) & 0x03FFFFFF;
  a2 += (br_dec32le(buf + 6) >> 4) & 0x03FFFFFF;
  a3 += (br_dec32le(buf + 9) >> 6) & 0x03FFFFFF;
  a4 += (br_dec32le(buf + 12) >> 8) | 0x01000000;
  w0 = ((uint64_t)(a0) * (uint64_t)(r0)) + ((uint64_t)(a1) * (uint64_t)(u4)) + ((uint64_t)(a2) * (uint64_t)(u3)) + ((uint64_t)(a3) * (uint64_t)(u2)) + ((uint64_t)(a4) * (uint64_t)(u1));
  w1 = ((uint64_t)(a0) * (uint64_t)(r1)) + ((uint64_t)(a1) * (uint64_t)(r0)) + ((uint64_t)(a2) * (uint64_t)(u4)) + ((uint64_t)(a3) * (uint64_t)(u3)) + ((uint64_t)(a4) * (uint64_t)(u2));
  w2 = ((uint64_t)(a0) * (uint64_t)(r2)) + ((uint64_t)(a1) * (uint64_t)(r1)) + ((uint64_t)(a2) * (uint64_t)(r0)) + ((uint64_t)(a3) * (uint64_t)(u4)) + ((uint64_t)(a4) * (uint64_t)(u3));
  w3 = ((uint64_t)(a0) * (uint64_t)(r3)) + ((uint64_t)(a1) * (uint64_t)(r2)) + ((uint64_t)(a2) * (uint64_t)(r1)) + ((uint64_t)(a3) * (uint64_t)(r0)) + ((uint64_t)(a4) * (uint64_t)(u4));
  w4 = ((uint64_t)(a0) * (uint64_t)(r4)) + ((uint64_t)(a1) * (uint64_t)(r3)) + ((uint64_t)(a2) * (uint64_t)(r2)) + ((uint64_t)(a3) * (uint64_t)(r1)) + ((uint64_t)(a4) * (uint64_t)(r0));
  c = w0 >> 26;
  a0 = (uint32_t)w0 & 0x3FFFFFF;
  w1 += c;
  c = w1 >> 26;
  a1 = (uint32_t)w1 & 0x3FFFFFF;
  w2 += c;
  c = w2 >> 26;
  a2 = (uint32_t)w2 & 0x3FFFFFF;
  w3 += c;
  c = w3 >> 26;
  a3 = (uint32_t)w3 & 0x3FFFFFF;
  w4 += c;
  c = w4 >> 26;
  a4 = (uint32_t)w4 & 0x3FFFFFF;
  a0 += (uint32_t)c * 5;
  a1 += a0 >> 26;
  a0 &= 0x3FFFFFF;
  buf += 16;
  len -= 16;
 }
 acc[0] = a0;
 acc[1] = a1;
 acc[2] = a2;
 acc[3] = a3;
 acc[4] = a4;
}
void
br_poly1305_ctmul_run(const void *key, const void *iv,
 void *data, size_t len, const void *aad, size_t aad_len,
 void *tag, br_chacha20_run ichacha, int encrypt)
{
 unsigned char pkey[32], foot[16];
 uint32_t r[5], acc[5], cc, ctl, hi;
 uint64_t w;
 int i;
 memset(pkey, 0, sizeof pkey);
 generic_chacha(ichacha, key, iv, 0, pkey, sizeof pkey);
 if (encrypt) {
  generic_chacha(ichacha, key, iv, 1, data, len);
 }
 r[0] = br_dec32le(pkey) & 0x03FFFFFF;
 r[1] = (br_dec32le(pkey + 3) >> 2) & 0x03FFFF03;
 r[2] = (br_dec32le(pkey + 6) >> 4) & 0x03FFC0FF;
 r[3] = (br_dec32le(pkey + 9) >> 6) & 0x03F03FFF;
 r[4] = (br_dec32le(pkey + 12) >> 8) & 0x000FFFFF;
 memset(acc, 0, sizeof acc);
 br_enc64le(foot, (uint64_t)aad_len);
 br_enc64le(foot + 8, (uint64_t)len);
 poly1305_inner(acc, r, aad, aad_len);
 poly1305_inner(acc, r, data, len);
 poly1305_inner(acc, r, foot, sizeof foot);
 cc = 0;
 for (i = 1; i <= 6; i ++) {
  int j;
  j = (i >= 5) ? i - 5 : i;
  acc[j] += cc;
  cc = acc[j] >> 26;
  acc[j] &= 0x03FFFFFF;
 }
 ctl = GT(acc[0], 0x03FFFFFA);
 for (i = 1; i < 5; i ++) {
  ctl &= EQ(acc[i], 0x03FFFFFF);
 }
 cc = 5;
 for (i = 0; i < 5; i ++) {
  uint32_t t;
  t = (acc[i] + cc);
  cc = t >> 26;
  t &= 0x03FFFFFF;
  acc[i] = MUX(ctl, t, acc[i]);
 }
 w = (uint64_t)acc[0] + ((uint64_t)acc[1] << 26) + br_dec32le(pkey + 16);
 br_enc32le((unsigned char *)tag, (uint32_t)w);
 w = (w >> 32) + ((uint64_t)acc[2] << 20) + br_dec32le(pkey + 20);
 br_enc32le((unsigned char *)tag + 4, (uint32_t)w);
 w = (w >> 32) + ((uint64_t)acc[3] << 14) + br_dec32le(pkey + 24);
 br_enc32le((unsigned char *)tag + 8, (uint32_t)w);
 hi = (uint32_t)(w >> 32) + (acc[4] << 8) + br_dec32le(pkey + 28);
 br_enc32le((unsigned char *)tag + 12, hi);
 if (!encrypt) {
  generic_chacha(ichacha, key, iv, 1, data, len);
 }
}
void br_x509_minimal_init_main(void *t0ctx);
void br_x509_minimal_run(void *t0ctx);
struct tm
{
  int tm_sec;
  int tm_min;
  int tm_hour;
  int tm_mday;
  int tm_mon;
  int tm_year;
  int tm_wday;
  int tm_yday;
  int tm_isdst;
  long int tm_gmtoff;
  const char *tm_zone;
};
struct itimerspec
  {
    struct timespec it_interval;
    struct timespec it_value;
  };
struct sigevent;
extern time_t time (time_t *__timer) __attribute__ ((__nothrow__ ));
extern char *__tzname[2];
extern int __daylight;
extern long int __timezone;
extern char *tzname[2];
extern int daylight;
extern long int timezone;
void
xm_start_chain(const br_x509_class **ctx, const char *server_name);
void
xm_start_cert(const br_x509_class **ctx, uint32_t length);
void
xm_append(const br_x509_class **ctx, const unsigned char *buf, size_t len);
void
xm_end_cert(const br_x509_class **ctx);
unsigned
xm_end_chain(const br_x509_class **ctx);
const br_x509_pkey *
xm_get_pkey(const br_x509_class *const *ctx, unsigned *usages);
void
br_x509_minimal_init(br_x509_minimal_context *ctx,
 const br_hash_class *dn_hash_impl,
 const br_x509_trust_anchor *trust_anchors, size_t trust_anchors_num)
{
 memset(ctx, 0, sizeof *ctx);
 ctx->vtable = &br_x509_minimal_vtable;
 ctx->dn_hash_impl = dn_hash_impl;
 ctx->trust_anchors = trust_anchors;
 ctx->trust_anchors_num = trust_anchors_num;
}
void
xm_start_chain(const br_x509_class **ctx, const char *server_name)
{
 br_x509_minimal_context *cc;
 size_t u;
 cc = (br_x509_minimal_context *)(void *)ctx;
 for (u = 0; u < cc->num_name_elts; u ++) {
  cc->name_elts[u].status = 0;
  cc->name_elts[u].buf[0] = 0;
 }
 memset(&cc->pkey, 0, sizeof cc->pkey);
 cc->num_certs = 0;
 cc->err = 0;
 cc->cpu.dp = cc->dp_stack;
 cc->cpu.rp = cc->rp_stack;
 br_x509_minimal_init_main(&cc->cpu);
 if (server_name == ((void*)0) || *server_name == 0) {
  cc->server_name = ((void*)0);
 } else {
  cc->server_name = server_name;
 }
}
void
xm_start_cert(const br_x509_class **ctx, uint32_t length)
{
 br_x509_minimal_context *cc;
 cc = (br_x509_minimal_context *)(void *)ctx;
 if (cc->err != 0) {
  return;
 }
 if (length == 0) {
  cc->err = 34;
  return;
 }
 cc->cert_length = length;
}
void
xm_append(const br_x509_class **ctx, const unsigned char *buf, size_t len)
{
 br_x509_minimal_context *cc;
 cc = (br_x509_minimal_context *)(void *)ctx;
 if (cc->err != 0) {
  return;
 }
 cc->hbuf = buf;
 cc->hlen = len;
 br_x509_minimal_run(&cc->cpu);
}
void
xm_end_cert(const br_x509_class **ctx)
{
 br_x509_minimal_context *cc;
 cc = (br_x509_minimal_context *)(void *)ctx;
 if (cc->err == 0 && cc->cert_length != 0) {
  cc->err = 34;
 }
 cc->num_certs ++;
}
unsigned
xm_end_chain(const br_x509_class **ctx)
{
 br_x509_minimal_context *cc;
 cc = (br_x509_minimal_context *)(void *)ctx;
 if (cc->err == 0) {
  if (cc->num_certs == 0) {
   cc->err = 35;
  } else {
   cc->err = 62;
  }
 } else if (cc->err == 32) {
  return 0;
 }
 return (unsigned)cc->err;
}
const br_x509_pkey *
xm_get_pkey(const br_x509_class *const *ctx, unsigned *usages)
{
 br_x509_minimal_context *cc;
 cc = (br_x509_minimal_context *)(void *)ctx;
 if (cc->err == 32
  || cc->err == 62)
 {
  if (usages != ((void*)0)) {
   *usages = cc->key_usages;
  }
  return &((br_x509_minimal_context *)(void *)ctx)->pkey;
 } else {
  return ((void*)0);
 }
}
const br_x509_class br_x509_minimal_vtable = {
 sizeof(br_x509_minimal_context),
 xm_start_chain,
 xm_start_cert,
 xm_append,
 xm_end_cert,
 xm_end_chain,
 xm_get_pkey
};
static void
hash_dn(br_x509_minimal_context *ctx, const void *dn, size_t len,
 unsigned char *out)
{
 br_hash_dn_init(ctx->dn_hash_impl->init, &ctx->dn_hash.vtable);
 br_hash_dn_update(ctx->dn_hash_impl->update, &ctx->dn_hash.vtable, dn, len);
 br_hash_dn_out(ctx->dn_hash_impl->out, &ctx->dn_hash.vtable, out);
}
static int
eqbigint(const unsigned char *b1, size_t len1,
 const unsigned char *b2, size_t len2)
{
 while (len1 > 0 && *b1 == 0) {
  b1 ++;
  len1 --;
 }
 while (len2 > 0 && *b2 == 0) {
  b2 ++;
  len2 --;
 }
 if (len1 != len2) {
  return 0;
 }
 return g_memcmp(b1, b2, len1) == 0;
}
static int
eqnocase(const void *s1, const void *s2, size_t len)
{
 const unsigned char *buf1, *buf2;
 buf1 = s1;
 buf2 = s2;
 while (len -- > 0) {
  int x1, x2;
  x1 = *buf1 ++;
  x2 = *buf2 ++;
  if (x1 >= 'A' && x1 <= 'Z') {
   x1 += 'a' - 'A';
  }
  if (x2 >= 'A' && x2 <= 'Z') {
   x2 += 'a' - 'A';
  }
  if (x1 != x2) {
   return 0;
  }
 }
 return 1;
}
static int verify_signature(br_x509_minimal_context *ctx,
 const br_x509_pkey *pk);
static const unsigned char t0_datablock_x509_minimal_decoder[] = {
 0x00, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x09,
 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05, 0x09, 0x2A, 0x86,
 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0E, 0x09, 0x2A, 0x86, 0x48, 0x86,
 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
 0x01, 0x01, 0x0C, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01,
 0x0D, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x09, 0x60, 0x86, 0x48, 0x01,
 0x65, 0x03, 0x04, 0x02, 0x04, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
 0x04, 0x02, 0x01, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
 0x02, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x07,
 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x08, 0x2A, 0x86, 0x48, 0xCE,
 0x3D, 0x03, 0x01, 0x07, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22, 0x05, 0x2B,
 0x81, 0x04, 0x00, 0x23, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01,
 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x01, 0x08, 0x2A, 0x86,
 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
 0x04, 0x03, 0x03, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04,
 0x03, 0x55, 0x04, 0x03, 0x00, 0x1F, 0x03, 0xFC, 0x07, 0x7F, 0x0B, 0x5E,
 0x0F, 0x1F, 0x12, 0xFE, 0x16, 0xBF, 0x1A, 0x9F, 0x1E, 0x7E, 0x22, 0x3F,
 0x26, 0x1E, 0x29, 0xDF, 0x00, 0x1F, 0x03, 0xFD, 0x07, 0x9F, 0x0B, 0x7E,
 0x0F, 0x3F, 0x13, 0x1E, 0x16, 0xDF, 0x1A, 0xBF, 0x1E, 0x9E, 0x22, 0x5F,
 0x26, 0x3E, 0x29, 0xFF, 0x03, 0x55, 0x1D, 0x13, 0x03, 0x55, 0x1D, 0x0F,
 0x03, 0x55, 0x1D, 0x11, 0x03, 0x55, 0x1D, 0x20, 0x08, 0x2B, 0x06, 0x01,
 0x05, 0x05, 0x07, 0x02, 0x01, 0x03, 0x55, 0x1D, 0x23, 0x03, 0x55, 0x1D,
 0x0E, 0x03, 0x55, 0x1D, 0x12, 0x03, 0x55, 0x1D, 0x09, 0x03, 0x55, 0x1D,
 0x1F, 0x03, 0x55, 0x1D, 0x2E, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07,
 0x01, 0x01, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0B
};
static const unsigned char t0_codeblock_x509_minimal_decoder[] = {
 0x00, 0x01, 0x00, 0x0D, 0x00, 0x00, 0x01, 0x00, 0x10, 0x00, 0x00, 0x01,
 0x00, 0x11, 0x00, 0x00, 0x01, 0x01, 0x09, 0x00, 0x00, 0x01, 0x01, 0x0A,
 0x00, 0x00, 0x25, 0x25, 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(45) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(47) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(56) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(37) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(38) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(48) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(57) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(55) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(54) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(40) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(59) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(39) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(36) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(50) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(58) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(42) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(43) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(46) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(44) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(41) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(49) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(60) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)(((uint32_t)(2) >> (0)) & 0x7F), 0x00, 0x00, 0x01, (unsigned char)(((uint32_t)(1) >> (0)) & 0x7F),
 0x00, 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_length)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_length)) >> (0)) & 0x7F), 0x00,
 0x00, 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_sig)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_sig)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_sig_hash_len)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_sig_hash_len)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_sig_hash_oid)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_sig_hash_oid)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_sig_len)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_sig_len)) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_signer_key_type)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, cert_signer_key_type)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, current_dn_hash)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, current_dn_hash)) >> (0)) & 0x7F), 0x00, 0x00,
 0x01, (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, key_usages)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, key_usages)) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, pkey_data)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, pkey_data)) >> (0)) & 0x7F), 0x01,
 (unsigned char)((((uint32_t)(520) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(520) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, min_rsa_size)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, min_rsa_size)) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, next_dn_hash)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, next_dn_hash)) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, num_certs)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, num_certs)) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, pad)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, pad)) >> (0)) & 0x7F), 0x00, 0x00, 0x01,
 (unsigned char)((((uint32_t)(__builtin_offsetof(br_x509_minimal_context, saved_dn_hash)) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(__builtin_offsetof(br_x509_minimal_context, saved_dn_hash)) >> (0)) & 0x7F), 0x00, 0x00, 0x01, 0x80,
 0x73, 0x00, 0x00, 0x01, 0x80, 0x7C, 0x00, 0x00, 0x01, 0x81, 0x02, 0x00,
 0x00, 0x8F, 0x05, 0x05, 0x33, 0x41, 0x01, 0x00, 0x00, 0x33, 0x01, 0x0A,
 0x0E, 0x09, 0x01, 0x9A, 0xFF, 0xB8, 0x00, 0x0A, 0x00, 0x00, 0x01, 0x82,
 0x19, 0x00, 0x00, 0x01, 0x82, 0x01, 0x00, 0x00, 0x01, 0x81, 0x68, 0x00,
 0x02, 0x03, 0x00, 0x03, 0x01, 0x26, 0x02, 0x01, 0x13, 0x3A, 0x02, 0x00,
 0x0F, 0x15, 0x00, 0x00, 0x01, 0x81, 0x74, 0x00, 0x00, 0x05, 0x02, 0x51,
 0x29, 0x00, 0x00, 0x06, 0x02, 0x52, 0x29, 0x00, 0x00, 0x01, 0x10, 0x74,
 0x00, 0x00, 0x11, 0x05, 0x02, 0x55, 0x29, 0x71, 0x00, 0x00, 0x11, 0x05,
 0x02, 0x55, 0x29, 0x72, 0x00, 0x00, 0x06, 0x02, 0x4B, 0x29, 0x00, 0x00,
 0x01, 0x82, 0x11, 0x00, 0x00, 0x26, 0x21, 0x01, 0x08, 0x0E, 0x3A, 0x3F,
 0x21, 0x09, 0x00, 0x0B, 0x03, 0x00, 0x5A, 0x2B, 0xAC, 0x38, 0xAC, 0xB0,
 0x26, 0x01, 0x20, 0x11, 0x06, 0x11, 0x25, 0x71, 0xAA, 0xB0, 0x01, 0x02,
 0x75, 0xAD, 0x01, 0x02, 0x12, 0x06, 0x02, 0x56, 0x29, 0x76, 0xB0, 0x01,
 0x02, 0x75, 0xAB, 0xAC, 0xBF, 0x99, 0x64, 0x60, 0x22, 0x16, 0xAC, 0xA4,
 0x03, 0x01, 0x03, 0x02, 0xA4, 0x02, 0x02, 0x02, 0x01, 0x19, 0x06, 0x02,
 0x4A, 0x29, 0x76, 0x02, 0x00, 0x06, 0x05, 0x9A, 0x03, 0x03, 0x04, 0x09,
 0x99, 0x60, 0x67, 0x22, 0x28, 0x05, 0x02, 0x49, 0x29, 0x67, 0x64, 0x22,
 0x16, 0xAC, 0xAC, 0x9B, 0x05, 0x02, 0x56, 0x29, 0xB9, 0x27, 0x06, 0x27,
 0xBF, 0xA1, 0xAC, 0x62, 0xA7, 0x03, 0x05, 0x62, 0x3A, 0x02, 0x05, 0x09,
 0x3A, 0x02, 0x05, 0x0A, 0xA7, 0x03, 0x06, 0x76, 0x63, 0x2A, 0x01, 0x81,
 0x00, 0x09, 0x02, 0x05, 0x12, 0x06, 0x02, 0x57, 0x29, 0x76, 0x59, 0x03,
 0x04, 0x04, 0x3A, 0x85, 0x27, 0x06, 0x34, 0x9B, 0x05, 0x02, 0x56, 0x29,
 0x68, 0x27, 0x06, 0x04, 0x01, 0x17, 0x04, 0x12, 0x69, 0x27, 0x06, 0x04,
 0x01, 0x18, 0x04, 0x0A, 0x6A, 0x27, 0x06, 0x04, 0x01, 0x19, 0x04, 0x02,
 0x56, 0x29, 0x03, 0x07, 0x76, 0xA1, 0x26, 0x03, 0x08, 0x26, 0x62, 0x33,
 0x0D, 0x06, 0x02, 0x4F, 0x29, 0xA2, 0x58, 0x03, 0x04, 0x04, 0x02, 0x56,
 0x29, 0x76, 0x02, 0x00, 0x06, 0x21, 0x02, 0x04, 0x59, 0x30, 0x11, 0x06,
 0x08, 0x25, 0x02, 0x05, 0x02, 0x06, 0x1E, 0x04, 0x10, 0x58, 0x30, 0x11,
 0x06, 0x08, 0x25, 0x02, 0x07, 0x02, 0x08, 0x1D, 0x04, 0x03, 0x56, 0x29,
 0x25, 0x04, 0x24, 0x02, 0x04, 0x59, 0x30, 0x11, 0x06, 0x08, 0x25, 0x02,
 0x05, 0x02, 0x06, 0x24, 0x04, 0x10, 0x58, 0x30, 0x11, 0x06, 0x08, 0x25,
 0x02, 0x07, 0x02, 0x08, 0x23, 0x04, 0x03, 0x56, 0x29, 0x25, 0x26, 0x06,
 0x01, 0x29, 0x25, 0x01, 0x00, 0x03, 0x09, 0xB1, 0x01, 0x21, 0x8C, 0x01,
 0x22, 0x8C, 0x26, 0x01, 0x23, 0x11, 0x06, 0x81, 0x26, 0x25, 0x71, 0xAA,
 0xAC, 0x26, 0x06, 0x81, 0x1A, 0x01, 0x00, 0x03, 0x0A, 0xAC, 0x9B, 0x25,
 0xB0, 0x26, 0x01, 0x01, 0x11, 0x06, 0x04, 0xA3, 0x03, 0x0A, 0xB0, 0x01,
 0x04, 0x75, 0xAA, 0x6E, 0x27, 0x06, 0x0F, 0x02, 0x00, 0x06, 0x03, 0xC0,
 0x04, 0x05, 0x96, 0x01, 0x7F, 0x03, 0x09, 0x04, 0x80, 0x6C, 0x8E, 0x27,
 0x06, 0x06, 0x02, 0x00, 0x98, 0x04, 0x80, 0x62, 0xC2, 0x27, 0x06, 0x11,
 0x02, 0x00, 0x06, 0x09, 0x01, 0x00, 0x03, 0x03, 0x95, 0x03, 0x03, 0x04,
 0x01, 0xC0, 0x04, 0x80, 0x4D, 0x70, 0x27, 0x06, 0x0A, 0x02, 0x0A, 0x06,
 0x03, 0x97, 0x04, 0x01, 0xC0, 0x04, 0x3F, 0x6D, 0x27, 0x06, 0x03, 0xC0,
 0x04, 0x38, 0xC5, 0x27, 0x06, 0x03, 0xC0, 0x04, 0x31, 0x8D, 0x27, 0x06,
 0x03, 0xC0, 0x04, 0x2A, 0xC3, 0x27, 0x06, 0x03, 0xC0, 0x04, 0x23, 0x77,
 0x27, 0x06, 0x03, 0xC0, 0x04, 0x1C, 0x82, 0x27, 0x06, 0x03, 0xC0, 0x04,
 0x15, 0x6C, 0x27, 0x06, 0x03, 0xC0, 0x04, 0x0E, 0xC4, 0x27, 0x06, 0x03,
 0xC0, 0x04, 0x07, 0x02, 0x0A, 0x06, 0x02, 0x48, 0x29, 0xC0, 0x76, 0x76,
 0x04, 0xFE, 0x62, 0x76, 0x76, 0x04, 0x08, 0x01, 0x7F, 0x11, 0x05, 0x02,
 0x55, 0x29, 0x25, 0x76, 0x39, 0x02, 0x00, 0x06, 0x08, 0x02, 0x03, 0x3B,
 0x2F, 0x05, 0x02, 0x44, 0x29, 0x02, 0x00, 0x06, 0x01, 0x17, 0x02, 0x00,
 0x02, 0x09, 0x2F, 0x05, 0x02, 0x50, 0x29, 0xB0, 0x73, 0xAA, 0x9B, 0x06,
 0x80, 0x77, 0xBA, 0x27, 0x06, 0x07, 0x01, 0x02, 0x59, 0x87, 0x04, 0x80,
 0x5E, 0xBB, 0x27, 0x06, 0x07, 0x01, 0x03, 0x59, 0x88, 0x04, 0x80, 0x53,
 0xBC, 0x27, 0x06, 0x07, 0x01, 0x04, 0x59, 0x89, 0x04, 0x80, 0x48, 0xBD,
 0x27, 0x06, 0x06, 0x01, 0x05, 0x59, 0x8A, 0x04, 0x3E, 0xBE, 0x27, 0x06,
 0x06, 0x01, 0x06, 0x59, 0x8B, 0x04, 0x34, 0x7C, 0x27, 0x06, 0x06, 0x01,
 0x02, 0x58, 0x87, 0x04, 0x2A, 0x7D, 0x27, 0x06, 0x06, 0x01, 0x03, 0x58,
 0x88, 0x04, 0x20, 0x7E, 0x27, 0x06, 0x06, 0x01, 0x04, 0x58, 0x89, 0x04,
 0x16, 0x7F, 0x27, 0x06, 0x06, 0x01, 0x05, 0x58, 0x8A, 0x04, 0x0C, 0x80,
 0x27, 0x06, 0x06, 0x01, 0x06, 0x58, 0x8B, 0x04, 0x02, 0x56, 0x29, 0x5D,
 0x34, 0x5F, 0x36, 0x1C, 0x26, 0x05, 0x02, 0x56, 0x29, 0x5C, 0x36, 0x04,
 0x02, 0x56, 0x29, 0xBF, 0xA1, 0x26, 0x01, (unsigned char)((((uint32_t)(512) >> (7)) & 0x7F) | 0x80), (unsigned char)(((uint32_t)(512) >> (0)) & 0x7F),
 0x12, 0x06, 0x02, 0x4F, 0x29, 0x26, 0x5E, 0x34, 0x5B, 0xA2, 0x76, 0x76,
 0x01, 0x00, 0x5A, 0x35, 0x18, 0x00, 0x00, 0x01, 0x30, 0x0A, 0x26, 0x01,
 0x00, 0x01, 0x09, 0x6F, 0x05, 0x02, 0x47, 0x29, 0x00, 0x00, 0x30, 0x30,
 0x00, 0x00, 0x01, 0x81, 0x08, 0x00, 0x00, 0x01, 0x81, 0x10, 0x00, 0x00,
 0x01, 0x81, 0x19, 0x00, 0x00, 0x01, 0x81, 0x22, 0x00, 0x00, 0x01, 0x81,
 0x2B, 0x00, 0x01, 0x7B, 0x01, 0x01, 0x11, 0x3A, 0x01, 0x83, 0xFD, 0x7F,
 0x11, 0x15, 0x06, 0x03, 0x3A, 0x25, 0x00, 0x3A, 0x26, 0x03, 0x00, 0x26,
 0xC6, 0x05, 0x04, 0x41, 0x01, 0x00, 0x00, 0x26, 0x01, 0x81, 0x00, 0x0D,
 0x06, 0x04, 0x93, 0x04, 0x80, 0x49, 0x26, 0x01, 0x90, 0x00, 0x0D, 0x06,
 0x0F, 0x01, 0x06, 0x14, 0x01, 0x81, 0x40, 0x2F, 0x93, 0x02, 0x00, 0x01,
 0x00, 0x94, 0x04, 0x33, 0x26, 0x01, 0x83, 0xFF, 0x7F, 0x0D, 0x06, 0x14,
 0x01, 0x0C, 0x14, 0x01, 0x81, 0x60, 0x2F, 0x93, 0x02, 0x00, 0x01, 0x06,
 0x94, 0x02, 0x00, 0x01, 0x00, 0x94, 0x04, 0x17, 0x01, 0x12, 0x14, 0x01,
 0x81, 0x70, 0x2F, 0x93, 0x02, 0x00, 0x01, 0x0C, 0x94, 0x02, 0x00, 0x01,
 0x06, 0x94, 0x02, 0x00, 0x01, 0x00, 0x94, 0x00, 0x00, 0x01, 0x82, 0x15,
 0x00, 0x00, 0x26, 0x01, 0x83, 0xB0, 0x00, 0x01, 0x83, 0xB7, 0x7F, 0x6F,
 0x00, 0x00, 0x01, 0x81, 0x34, 0x00, 0x00, 0x01, 0x80, 0x6B, 0x00, 0x00,
 0x01, 0x81, 0x78, 0x00, 0x00, 0x01, 0x3D, 0x00, 0x00, 0x01, 0x80, 0x43,
 0x00, 0x00, 0x01, 0x80, 0x4D, 0x00, 0x00, 0x01, 0x80, 0x57, 0x00, 0x00,
 0x01, 0x80, 0x61, 0x00, 0x00, 0x30, 0x11, 0x06, 0x04, 0x41, 0xAA, 0xBF,
 0xB1, 0x00, 0x00, 0x01, 0x82, 0x09, 0x00, 0x00, 0x01, 0x81, 0x6C, 0x00,
 0x00, 0x26, 0x01, 0x83, 0xB8, 0x00, 0x01, 0x83, 0xBF, 0x7F, 0x6F, 0x00,
 0x00, 0x01, 0x30, 0x61, 0x36, 0x01, 0x7F, 0x79, 0x1A, 0x01, 0x00, 0x79,
 0x1A, 0x04, 0x7A, 0x00, 0x01, 0x81, 0x38, 0x00, 0x01, 0x7B, 0x0D, 0x06,
 0x02, 0x4E, 0x29, 0x26, 0x03, 0x00, 0x0A, 0x02, 0x00, 0x00, 0x00, 0x30,
 0x26, 0x3E, 0x3A, 0x01, 0x82, 0x00, 0x13, 0x2F, 0x06, 0x04, 0x41, 0x01,
 0x00, 0x00, 0x30, 0x66, 0x09, 0x36, 0x3F, 0x00, 0x00, 0x14, 0x01, 0x3F,
 0x15, 0x01, 0x81, 0x00, 0x2F, 0x93, 0x00, 0x02, 0x01, 0x00, 0x03, 0x00,
 0xAC, 0x26, 0x06, 0x80, 0x59, 0xB0, 0x01, 0x20, 0x30, 0x11, 0x06, 0x17,
 0x25, 0x71, 0xAA, 0x9B, 0x25, 0x01, 0x7F, 0x2E, 0x03, 0x01, 0xB0, 0x01,
 0x20, 0x74, 0xAA, 0xAF, 0x02, 0x01, 0x20, 0x76, 0x76, 0x04, 0x38, 0x01,
 0x21, 0x30, 0x11, 0x06, 0x08, 0x25, 0x72, 0xB3, 0x01, 0x01, 0x1F, 0x04,
 0x2A, 0x01, 0x22, 0x30, 0x11, 0x06, 0x11, 0x25, 0x72, 0xB3, 0x26, 0x06,
 0x06, 0x2C, 0x02, 0x00, 0x2F, 0x03, 0x00, 0x01, 0x02, 0x1F, 0x04, 0x13,
 0x01, 0x26, 0x30, 0x11, 0x06, 0x08, 0x25, 0x72, 0xB3, 0x01, 0x06, 0x1F,
 0x04, 0x05, 0x41, 0xAB, 0x01, 0x00, 0x25, 0x04, 0xFF, 0x23, 0x76, 0x02,
 0x00, 0x00, 0x00, 0xAC, 0xB1, 0x26, 0x01, 0x01, 0x11, 0x06, 0x08, 0xA3,
 0x05, 0x02, 0x50, 0x29, 0xB1, 0x04, 0x02, 0x50, 0x29, 0x26, 0x01, 0x02,
 0x11, 0x06, 0x0C, 0x25, 0x72, 0xAD, 0x65, 0x2B, 0x40, 0x0D, 0x06, 0x02,
 0x50, 0x29, 0xB1, 0x01, 0x7F, 0x10, 0x06, 0x02, 0x55, 0x29, 0x25, 0x76,
 0x00, 0x00, 0xAC, 0x26, 0x06, 0x1A, 0xAC, 0x9B, 0x25, 0x26, 0x06, 0x11,
 0xAC, 0x26, 0x06, 0x0C, 0xAC, 0x9B, 0x25, 0x86, 0x27, 0x05, 0x02, 0x48,
 0x29, 0xBF, 0x04, 0x71, 0x76, 0x76, 0x04, 0x63, 0x76, 0x00, 0x02, 0x03,
 0x00, 0xB0, 0x01, 0x03, 0x75, 0xAA, 0xB7, 0x03, 0x01, 0x02, 0x01, 0x01,
 0x07, 0x12, 0x06, 0x02, 0x55, 0x29, 0x26, 0x01, 0x00, 0x30, 0x11, 0x06,
 0x05, 0x25, 0x4C, 0x29, 0x04, 0x15, 0x01, 0x01, 0x30, 0x11, 0x06, 0x0A,
 0x25, 0xB7, 0x02, 0x01, 0x14, 0x02, 0x01, 0x0E, 0x04, 0x05, 0x25, 0xB7,
 0x01, 0x00, 0x25, 0x02, 0x00, 0x06, 0x19, 0x01, 0x00, 0x30, 0x01, 0x38,
 0x15, 0x06, 0x03, 0x01, 0x10, 0x2F, 0x3A, 0x01, 0x81, 0x40, 0x15, 0x06,
 0x03, 0x01, 0x20, 0x2F, 0x61, 0x36, 0x04, 0x07, 0x01, 0x04, 0x15, 0x05,
 0x02, 0x4C, 0x29, 0xBF, 0x00, 0x00, 0x37, 0xAC, 0xBF, 0x1B, 0x00, 0x03,
 0x01, 0x00, 0x03, 0x00, 0x37, 0xAC, 0x26, 0x06, 0x30, 0xB0, 0x01, 0x11,
 0x74, 0xAA, 0x26, 0x05, 0x02, 0x43, 0x29, 0x26, 0x06, 0x20, 0xAC, 0x9B,
 0x25, 0x84, 0x27, 0x03, 0x01, 0x01, 0x00, 0x2E, 0x03, 0x02, 0xAF, 0x26,
 0x02, 0x01, 0x15, 0x06, 0x07, 0x2C, 0x06, 0x04, 0x01, 0x7F, 0x03, 0x00,
 0x02, 0x02, 0x20, 0x76, 0x04, 0x5D, 0x76, 0x04, 0x4D, 0x76, 0x1B, 0x02,
 0x00, 0x00, 0x00, 0xB0, 0x01, 0x06, 0x75, 0xAE, 0x00, 0x00, 0xB5, 0x83,
 0x06, 0x0E, 0x3A, 0x26, 0x05, 0x06, 0x41, 0x01, 0x00, 0x01, 0x00, 0x00,
 0xB5, 0x6B, 0x04, 0x08, 0x8F, 0x06, 0x05, 0x25, 0x01, 0x00, 0x04, 0x00,
 0x00, 0x00, 0xB6, 0x83, 0x06, 0x0E, 0x3A, 0x26, 0x05, 0x06, 0x41, 0x01,
 0x00, 0x01, 0x00, 0x00, 0xB6, 0x6B, 0x04, 0x08, 0x8F, 0x06, 0x05, 0x25,
 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0xB7, 0x26, 0x01, 0x81, 0x00, 0x0D,
 0x06, 0x04, 0x00, 0x04, 0x80, 0x55, 0x26, 0x01, 0x81, 0x40, 0x0D, 0x06,
 0x07, 0x25, 0x01, 0x00, 0x00, 0x04, 0x80, 0x47, 0x26, 0x01, 0x81, 0x60,
 0x0D, 0x06, 0x0E, 0x01, 0x1F, 0x15, 0x01, 0x01, 0xA0, 0x01, 0x81, 0x00,
 0x01, 0x8F, 0x7F, 0x04, 0x32, 0x26, 0x01, 0x81, 0x70, 0x0D, 0x06, 0x0F,
 0x01, 0x0F, 0x15, 0x01, 0x02, 0xA0, 0x01, 0x90, 0x00, 0x01, 0x83, 0xFF,
 0x7F, 0x04, 0x1C, 0x26, 0x01, 0x81, 0x78, 0x0D, 0x06, 0x11, 0x01, 0x07,
 0x15, 0x01, 0x03, 0xA0, 0x01, 0x84, 0x80, 0x00, 0x01, 0x80, 0xC3, 0xFF,
 0x7F, 0x04, 0x04, 0x25, 0x01, 0x00, 0x00, 0x6F, 0x05, 0x03, 0x25, 0x01,
 0x00, 0x00, 0x00, 0x3A, 0x26, 0x05, 0x06, 0x41, 0x01, 0x00, 0x01, 0x7F,
 0x00, 0xB7, 0x33, 0x26, 0x3C, 0x06, 0x03, 0x3A, 0x25, 0x00, 0x01, 0x06,
 0x0E, 0x3A, 0x26, 0x01, 0x06, 0x14, 0x01, 0x02, 0x10, 0x06, 0x04, 0x41,
 0x01, 0x7F, 0x00, 0x01, 0x3F, 0x15, 0x09, 0x00, 0x00, 0x26, 0x06, 0x06,
 0x0B, 0x9F, 0x33, 0x40, 0x04, 0x77, 0x25, 0x26, 0x00, 0x00, 0xB0, 0x01,
 0x03, 0x75, 0xAA, 0xB7, 0x06, 0x02, 0x54, 0x29, 0x00, 0x00, 0x3A, 0x26,
 0x06, 0x07, 0x31, 0x26, 0x06, 0x01, 0x1A, 0x04, 0x76, 0x41, 0x00, 0x00,
 0x01, 0x01, 0x75, 0xA9, 0x01, 0x01, 0x10, 0x06, 0x02, 0x42, 0x29, 0xB7,
 0x3D, 0x00, 0x04, 0xB0, 0x26, 0x01, 0x17, 0x01, 0x18, 0x6F, 0x05, 0x02,
 0x47, 0x29, 0x01, 0x18, 0x11, 0x03, 0x00, 0x72, 0xAA, 0xA5, 0x02, 0x00,
 0x06, 0x0C, 0x01, 0x80, 0x64, 0x08, 0x03, 0x01, 0xA5, 0x02, 0x01, 0x09,
 0x04, 0x0E, 0x26, 0x01, 0x32, 0x0D, 0x06, 0x04, 0x01, 0x80, 0x64, 0x09,
 0x01, 0x8E, 0x6C, 0x09, 0x03, 0x01, 0x02, 0x01, 0x01, 0x82, 0x6D, 0x08,
 0x02, 0x01, 0x01, 0x03, 0x09, 0x01, 0x04, 0x0C, 0x09, 0x02, 0x01, 0x01,
 0x80, 0x63, 0x09, 0x01, 0x80, 0x64, 0x0C, 0x0A, 0x02, 0x01, 0x01, 0x83,
 0x0F, 0x09, 0x01, 0x83, 0x10, 0x0C, 0x09, 0x03, 0x03, 0x01, 0x01, 0x01,
 0x0C, 0xA6, 0x40, 0x01, 0x01, 0x0E, 0x02, 0x01, 0x01, 0x04, 0x07, 0x3E,
 0x02, 0x01, 0x01, 0x80, 0x64, 0x07, 0x3D, 0x02, 0x01, 0x01, 0x83, 0x10,
 0x07, 0x3E, 0x2F, 0x15, 0x06, 0x03, 0x01, 0x18, 0x09, 0x91, 0x09, 0x78,
 0x26, 0x01, 0x05, 0x14, 0x02, 0x03, 0x09, 0x03, 0x03, 0x01, 0x1F, 0x15,
 0x01, 0x01, 0x3A, 0xA6, 0x02, 0x03, 0x09, 0x40, 0x03, 0x03, 0x01, 0x00,
 0x01, 0x17, 0xA6, 0x01, 0x9C, 0x10, 0x08, 0x03, 0x02, 0x01, 0x00, 0x01,
 0x3B, 0xA6, 0x01, 0x3C, 0x08, 0x02, 0x02, 0x09, 0x03, 0x02, 0x01, 0x00,
 0x01, 0x3C, 0xA6, 0x02, 0x02, 0x09, 0x03, 0x02, 0xB7, 0x26, 0x01, 0x2E,
 0x11, 0x06, 0x0D, 0x25, 0xB7, 0x26, 0x01, 0x30, 0x01, 0x39, 0x6F, 0x06,
 0x03, 0x25, 0x04, 0x74, 0x01, 0x80, 0x5A, 0x10, 0x06, 0x02, 0x47, 0x29,
 0x76, 0x02, 0x03, 0x02, 0x02, 0x00, 0x01, 0xB7, 0x7A, 0x01, 0x0A, 0x08,
 0x03, 0x00, 0xB7, 0x7A, 0x02, 0x00, 0x09, 0x00, 0x02, 0x03, 0x00, 0x03,
 0x01, 0xA5, 0x26, 0x02, 0x01, 0x02, 0x00, 0x6F, 0x05, 0x02, 0x47, 0x29,
 0x00, 0x00, 0x33, 0xB0, 0x01, 0x02, 0x75, 0x0B, 0xA8, 0x00, 0x03, 0x26,
 0x03, 0x00, 0x03, 0x01, 0x03, 0x02, 0xAA, 0xB7, 0x26, 0x01, 0x81, 0x00,
 0x13, 0x06, 0x02, 0x53, 0x29, 0x26, 0x01, 0x00, 0x11, 0x06, 0x0B, 0x25,
 0x26, 0x05, 0x04, 0x25, 0x01, 0x00, 0x00, 0xB7, 0x04, 0x6F, 0x02, 0x01,
 0x26, 0x05, 0x02, 0x4F, 0x29, 0x40, 0x03, 0x01, 0x02, 0x02, 0x36, 0x02,
 0x02, 0x3F, 0x03, 0x02, 0x26, 0x06, 0x03, 0xB7, 0x04, 0x68, 0x25, 0x02,
 0x00, 0x02, 0x01, 0x0A, 0x00, 0x01, 0xB7, 0x26, 0x01, 0x81, 0x00, 0x0D,
 0x06, 0x01, 0x00, 0x01, 0x81, 0x00, 0x0A, 0x26, 0x05, 0x02, 0x4D, 0x29,
 0x03, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x12, 0x06, 0x19, 0x02,
 0x00, 0x40, 0x03, 0x00, 0x26, 0x01, 0x83, 0xFF, 0xFF, 0x7F, 0x12, 0x06,
 0x02, 0x4E, 0x29, 0x01, 0x08, 0x0E, 0x3A, 0xB7, 0x33, 0x09, 0x04, 0x60,
 0x00, 0x00, 0xA9, 0x92, 0x00, 0x00, 0xAA, 0xBF, 0x00, 0x00, 0xB0, 0x73,
 0xAA, 0x00, 0x01, 0xAA, 0x26, 0x05, 0x02, 0x53, 0x29, 0xB7, 0x26, 0x01,
 0x81, 0x00, 0x13, 0x06, 0x02, 0x53, 0x29, 0x03, 0x00, 0x26, 0x06, 0x16,
 0xB7, 0x02, 0x00, 0x26, 0x01, 0x87, 0xFF, 0xFF, 0x7F, 0x13, 0x06, 0x02,
 0x53, 0x29, 0x01, 0x08, 0x0E, 0x09, 0x03, 0x00, 0x04, 0x67, 0x25, 0x02,
 0x00, 0x00, 0x00, 0xAA, 0x26, 0x01, 0x81, 0x7F, 0x12, 0x06, 0x08, 0xBF,
 0x01, 0x00, 0x66, 0x36, 0x01, 0x00, 0x00, 0x26, 0x66, 0x36, 0x66, 0x3F,
 0xA2, 0x01, 0x7F, 0x00, 0x00, 0xB0, 0x01, 0x0C, 0x30, 0x11, 0x06, 0x05,
 0x25, 0x72, 0xB3, 0x04, 0x3E, 0x01, 0x12, 0x30, 0x11, 0x06, 0x05, 0x25,
 0x72, 0xB4, 0x04, 0x33, 0x01, 0x13, 0x30, 0x11, 0x06, 0x05, 0x25, 0x72,
 0xB4, 0x04, 0x28, 0x01, 0x14, 0x30, 0x11, 0x06, 0x05, 0x25, 0x72, 0xB4,
 0x04, 0x1D, 0x01, 0x16, 0x30, 0x11, 0x06, 0x05, 0x25, 0x72, 0xB4, 0x04,
 0x12, 0x01, 0x1E, 0x30, 0x11, 0x06, 0x05, 0x25, 0x72, 0xB2, 0x04, 0x07,
 0x41, 0xAB, 0x01, 0x00, 0x01, 0x00, 0x25, 0x00, 0x01, 0xB7, 0x03, 0x00,
 0x02, 0x00, 0x01, 0x05, 0x14, 0x01, 0x01, 0x15, 0x2D, 0x02, 0x00, 0x01,
 0x06, 0x14, 0x26, 0x01, 0x01, 0x15, 0x06, 0x02, 0x45, 0x29, 0x01, 0x04,
 0x0E, 0x02, 0x00, 0x01, 0x1F, 0x15, 0x26, 0x01, 0x1F, 0x11, 0x06, 0x02,
 0x46, 0x29, 0x09, 0x00, 0x00, 0x26, 0x05, 0x05, 0x01, 0x00, 0x01, 0x7F,
 0x00, 0xB0, 0x00, 0x01, 0xAA, 0x26, 0x05, 0x05, 0x66, 0x36, 0x01, 0x7F,
 0x00, 0x01, 0x01, 0x03, 0x00, 0x9C, 0x26, 0x01, 0x83, 0xFF, 0x7E, 0x11,
 0x06, 0x16, 0x25, 0x26, 0x06, 0x10, 0x9D, 0x26, 0x05, 0x05, 0x25, 0xBF,
 0x01, 0x00, 0x00, 0x02, 0x00, 0x81, 0x03, 0x00, 0x04, 0x6D, 0x04, 0x1B,
 0x26, 0x05, 0x05, 0x25, 0xBF, 0x01, 0x00, 0x00, 0x02, 0x00, 0x81, 0x03,
 0x00, 0x26, 0x06, 0x0B, 0x9C, 0x26, 0x05, 0x05, 0x25, 0xBF, 0x01, 0x00,
 0x00, 0x04, 0x6D, 0x25, 0x02, 0x00, 0x26, 0x05, 0x01, 0x00, 0x40, 0x66,
 0x36, 0x01, 0x7F, 0x00, 0x01, 0xAA, 0x01, 0x01, 0x03, 0x00, 0x26, 0x06,
 0x10, 0x9E, 0x26, 0x05, 0x05, 0x25, 0xBF, 0x01, 0x00, 0x00, 0x02, 0x00,
 0x81, 0x03, 0x00, 0x04, 0x6D, 0x25, 0x02, 0x00, 0x26, 0x05, 0x01, 0x00,
 0x40, 0x66, 0x36, 0x01, 0x7F, 0x00, 0x01, 0xAA, 0x01, 0x01, 0x03, 0x00,
 0x26, 0x06, 0x10, 0xB7, 0x26, 0x05, 0x05, 0x25, 0xBF, 0x01, 0x00, 0x00,
 0x02, 0x00, 0x81, 0x03, 0x00, 0x04, 0x6D, 0x25, 0x02, 0x00, 0x26, 0x05,
 0x01, 0x00, 0x40, 0x66, 0x36, 0x01, 0x7F, 0x00, 0x00, 0xB7, 0x01, 0x08,
 0x0E, 0x3A, 0xB7, 0x33, 0x09, 0x00, 0x00, 0xB7, 0x3A, 0xB7, 0x01, 0x08,
 0x0E, 0x33, 0x09, 0x00, 0x00, 0x26, 0x05, 0x02, 0x4E, 0x29, 0x40, 0xB8,
 0x00, 0x00, 0x32, 0x26, 0x01, 0x00, 0x13, 0x06, 0x01, 0x00, 0x25, 0x1A,
 0x04, 0x74, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x0B, 0x00, 0x00, 0x01,
 0x15, 0x00, 0x00, 0x01, 0x1F, 0x00, 0x00, 0x01, 0x29, 0x00, 0x00, 0x01,
 0x33, 0x00, 0x00, 0xC0, 0x25, 0x00, 0x00, 0x26, 0x06, 0x07, 0xC1, 0x26,
 0x06, 0x01, 0x1A, 0x04, 0x76, 0x00, 0x00, 0x01, 0x00, 0x30, 0x31, 0x0B,
 0x41, 0x00, 0x00, 0x01, 0x81, 0x70, 0x00, 0x00, 0x01, 0x82, 0x0D, 0x00,
 0x00, 0x01, 0x82, 0x22, 0x00, 0x00, 0x01, 0x82, 0x05, 0x00, 0x00, 0x26,
 0x01, 0x83, 0xFB, 0x50, 0x01, 0x83, 0xFB, 0x6F, 0x6F, 0x06, 0x04, 0x25,
 0x01, 0x00, 0x00, 0x26, 0x01, 0x83, 0xB0, 0x00, 0x01, 0x83, 0xBF, 0x7F,
 0x6F, 0x06, 0x04, 0x25, 0x01, 0x00, 0x00, 0x01, 0x83, 0xFF, 0x7F, 0x15,
 0x01, 0x83, 0xFF, 0x7E, 0x0D, 0x00
};
static const uint16_t t0_x509_minimal_caddr[] = {
 0,
 5,
 10,
 15,
 20,
 25,
 29,
 33,
 37,
 41,
 45,
 49,
 53,
 57,
 61,
 65,
 69,
 73,
 77,
 81,
 85,
 89,
 93,
 97,
 101,
 105,
 109,
 113,
 117,
 121,
 125,
 130,
 135,
 140,
 145,
 150,
 155,
 160,
 165,
 173,
 178,
 183,
 188,
 193,
 198,
 203,
 208,
 213,
 234,
 239,
 244,
 249,
 264,
 269,
 275,
 281,
 286,
 294,
 302,
 308,
 313,
 324,
 960,
 975,
 979,
 984,
 989,
 994,
 999,
 1004,
 1118,
 1123,
 1135,
 1140,
 1145,
 1150,
 1154,
 1159,
 1164,
 1169,
 1174,
 1184,
 1189,
 1194,
 1206,
 1221,
 1226,
 1240,
 1262,
 1273,
 1376,
 1423,
 1456,
 1547,
 1553,
 1616,
 1623,
 1651,
 1679,
 1784,
 1826,
 1839,
 1851,
 1865,
 1880,
 2100,
 2114,
 2131,
 2140,
 2207,
 2263,
 2267,
 2271,
 2276,
 2324,
 2350,
 2426,
 2470,
 2481,
 2566,
 2604,
 2642,
 2652,
 2662,
 2671,
 2684,
 2688,
 2692,
 2696,
 2700,
 2704,
 2708,
 2712,
 2724,
 2732,
 2737,
 2742,
 2747,
 2752
};
void br_x509_minimal_init_main(void *ctx) { t0_context *t0ctx = ctx; t0ctx->ip = &t0_codeblock_x509_minimal_decoder[0]; do { const unsigned char *t0_newip; uint32_t t0_lnum; t0_newip = &t0_codeblock_x509_minimal_decoder[t0_x509_minimal_caddr[(144) - 60]]; t0_lnum = t0_parse7E_unsigned(&t0_newip); (t0ctx->rp) += t0_lnum; *((t0ctx->rp) ++) = (uint32_t)((t0ctx->ip) - &t0_codeblock_x509_minimal_decoder[0]) + (t0_lnum << 16); (t0ctx->ip) = t0_newip; } while (0); }
void
br_x509_minimal_run(void *t0ctx)
{
 uint32_t *dp, *rp;
 const unsigned char *ip;
 dp = ((t0_context *)t0ctx)->dp;
 rp = ((t0_context *)t0ctx)->rp;
 ip = ((t0_context *)t0ctx)->ip;
 goto t0_next;
 for (;;) {
  uint32_t t0x;
 t0_next:
  t0x = (*(*(&ip)) ++);
  if (t0x < 60) {
   switch (t0x) {
    int32_t t0off;
   case 0:
    t0x = (*-- rp);
    rp -= (t0x >> 16);
    t0x &= 0xFFFF;
    if (t0x == 0) {
     ip = ((void*)0);
     goto t0_exit;
    }
    ip = &t0_codeblock_x509_minimal_decoder[t0x];
    break;
   case 1:
    do { *(int32_t *)dp = (t0_parse7E_signed(&ip)); dp ++; } while (0);
    break;
   case 2:
    do { *dp = ((*(rp - 2 - (t0_parse7E_unsigned(&ip))))); dp ++; } while (0);
    break;
   case 3:
    (*(rp - 2 - (t0_parse7E_unsigned(&ip)))) = (*-- dp);
    break;
   case 4:
    t0off = t0_parse7E_signed(&ip);
    ip += t0off;
    break;
   case 5:
    t0off = t0_parse7E_signed(&ip);
    if ((*-- dp)) {
     ip += t0off;
    }
    break;
   case 6:
    t0off = t0_parse7E_signed(&ip);
    if (!(*-- dp)) {
     ip += t0off;
    }
    break;
   case 7: {
 int32_t b = (*(int32_t *)(-- dp));
 int32_t a = (*(int32_t *)(-- dp));
 do { *(int32_t *)dp = (a % b); dp ++; } while (0);
    }
    break;
   case 8: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (a * b); dp ++; } while (0);
    }
    break;
   case 9: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (a + b); dp ++; } while (0);
    }
    break;
   case 10: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (a - b); dp ++; } while (0);
    }
    break;
   case 11: {
 do { uint32_t t0tmp = *(dp - 1); *(dp - 1) = *(dp - 2); *(dp - 2) = *(dp - 3); *(dp - 3) = t0tmp; } while (0);
    }
    break;
   case 12: {
 int32_t b = (*(int32_t *)(-- dp));
 int32_t a = (*(int32_t *)(-- dp));
 do { *(int32_t *)dp = (a / b); dp ++; } while (0);
    }
    break;
   case 13: {
 int32_t b = (*(int32_t *)(-- dp));
 int32_t a = (*(int32_t *)(-- dp));
 do { *dp = (-(uint32_t)(a < b)); dp ++; } while (0);
    }
    break;
   case 14: {
 int c = (int)(*(int32_t *)(-- dp));
 uint32_t x = (*-- dp);
 do { *dp = (x << c); dp ++; } while (0);
    }
    break;
   case 15: {
 int32_t b = (*(int32_t *)(-- dp));
 int32_t a = (*(int32_t *)(-- dp));
 do { *dp = (-(uint32_t)(a <= b)); dp ++; } while (0);
    }
    break;
   case 16: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (-(uint32_t)(a != b)); dp ++; } while (0);
    }
    break;
   case 17: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (-(uint32_t)(a == b)); dp ++; } while (0);
    }
    break;
   case 18: {
 int32_t b = (*(int32_t *)(-- dp));
 int32_t a = (*(int32_t *)(-- dp));
 do { *dp = (-(uint32_t)(a > b)); dp ++; } while (0);
    }
    break;
   case 19: {
 int32_t b = (*(int32_t *)(-- dp));
 int32_t a = (*(int32_t *)(-- dp));
 do { *dp = (-(uint32_t)(a >= b)); dp ++; } while (0);
    }
    break;
   case 20: {
 int c = (int)(*(int32_t *)(-- dp));
 int32_t x = (*(int32_t *)(-- dp));
 do { *(int32_t *)dp = (x >> c); dp ++; } while (0);
    }
    break;
   case 21: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (a & b); dp ++; } while (0);
    }
    break;
   case 22: {
 size_t len = (*-- dp);
 unsigned char *src = (unsigned char *)((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))) + (*-- dp);
 unsigned char *dst = (unsigned char *)((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))) + (*-- dp);
 memcpy(dst, src, len);
    }
    break;
   case 23: {
 size_t u;
 for (u = 0; u < ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->trust_anchors_num; u ++) {
  const br_x509_trust_anchor *ta;
  unsigned char hashed_DN[64];
  int kt;
  ta = &((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->trust_anchors[u];
  if (ta->flags & 0x0001) {
   continue;
  }
  hash_dn(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))), ta->dn.data, ta->dn.len, hashed_DN);
  if (g_memcmp(hashed_DN, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->current_dn_hash, ((((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->dn_hash_impl->desc >> 8) & 0x7F))) {
   continue;
  }
  kt = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key_type;
  if ((ta->pkey.key_type & 0x0F) != kt) {
   continue;
  }
  switch (kt) {
  case 1:
   if (!eqbigint(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.rsa.n,
    ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.rsa.nlen,
    ta->pkey.key.rsa.n,
    ta->pkey.key.rsa.nlen)
    || !eqbigint(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.rsa.e,
    ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.rsa.elen,
    ta->pkey.key.rsa.e,
    ta->pkey.key.rsa.elen))
   {
    continue;
   }
   break;
  case 2:
   if (((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.ec.curve != ta->pkey.key.ec.curve
    || ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.ec.qlen != ta->pkey.key.ec.qlen
    || g_memcmp(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.ec.q,
     ta->pkey.key.ec.q,
     ta->pkey.key.ec.qlen) != 0)
   {
    continue;
   }
   break;
  default:
   continue;
  }
  ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->err = 32;
  do { goto t0_exit; } while (0);
 }
    }
    break;
   case 24: {
 size_t u;
 for (u = 0; u < ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->trust_anchors_num; u ++) {
  const br_x509_trust_anchor *ta;
  unsigned char hashed_DN[64];
  ta = &((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->trust_anchors[u];
  if (!(ta->flags & 0x0001)) {
   continue;
  }
  hash_dn(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))), ta->dn.data, ta->dn.len, hashed_DN);
  if (g_memcmp(hashed_DN, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->saved_dn_hash, ((((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->dn_hash_impl->desc >> 8) & 0x7F))) {
   continue;
  }
  if (verify_signature(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))), &ta->pkey) == 0) {
   ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->err = 32;
   do { goto t0_exit; } while (0);
  }
 }
    }
    break;
   case 25: {
 uint32_t nbs = (*-- dp);
 uint32_t nbd = (*-- dp);
 uint32_t nas = (*-- dp);
 uint32_t nad = (*-- dp);
 int r;
 if (((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->itime != 0) {
  r = g_time(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->itime, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->itime_ctx, nbd, nbs, nad, nas);
  if (r < -1 || r > 1) {
   ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->err = 53;
   do { goto t0_exit; } while (0);
  }
 } else {
  uint32_t vd = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->days;
  uint32_t vs = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->seconds;
  if (vd == 0 && vs == 0) {
   time_t x = time(((void*)0));
   vd = (uint32_t)(x / 86400) + 719528;
   vs = (uint32_t)(x % 86400);
  }
  if (vd < nbd || (vd == nbd && vs < nbs)) {
   r = -1;
  } else if (vd > nad || (vd == nad && vs > nas)) {
   r = 1;
  } else {
   r = 0;
  }
 }
 do { *(int32_t *)dp = (r); dp ++; } while (0);
    }
    break;
   case 26: {
 do { goto t0_exit; } while (0);
    }
    break;
   case 27: {
 br_hash_dn_out(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->dn_hash_impl->out, &((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->dn_hash.vtable, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->current_dn_hash);
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->do_dn_hash = 0;
    }
    break;
   case 28: {
 int id = (*(int32_t *)(-- dp));
 size_t len;
 len = br_multihash_out(&((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->mhash, id, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->tbs_hash);
 do { *dp = (len); dp ++; } while (0);
    }
    break;
   case 29: {
 size_t qlen = (*-- dp);
 uint32_t curve = (*-- dp);
 memcpy(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->ee_pkey_data, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey_data, qlen);
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key_type = 2;
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.ec.curve = curve;
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.ec.q = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->ee_pkey_data;
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.ec.qlen = qlen;
    }
    break;
   case 30: {
 size_t elen = (*-- dp);
 size_t nlen = (*-- dp);
 memcpy(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->ee_pkey_data, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey_data, nlen + elen);
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key_type = 1;
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.rsa.n = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->ee_pkey_data;
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.rsa.nlen = nlen;
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.rsa.e = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->ee_pkey_data + nlen;
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey.key.rsa.elen = elen;
    }
    break;
   case 31: {
 unsigned tag = (*-- dp);
 unsigned ok = (*-- dp);
 size_t u, len;
 len = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad[0];
 for (u = 0; u < ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->num_name_elts; u ++) {
  br_name_element *ne;
  ne = &((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->name_elts[u];
  if (ne->status == 0 && ne->oid[0] == 0 && ne->oid[1] == tag) {
   if (ok && ne->len > len) {
    memcpy(ne->buf, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad + 1, len);
    ne->buf[len] = 0;
    ne->status = 1;
   } else {
    ne->status = -1;
   }
   break;
  }
 }
    }
    break;
   case 32: {
 size_t len;
 int32_t off = (*(int32_t *)(-- dp));
 int ok = (*(int32_t *)(-- dp));
 if (off >= 0) {
  br_name_element *ne = &((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->name_elts[off];
  if (ok) {
   len = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad[0];
   if (len < ne->len) {
    memcpy(ne->buf, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad + 1, len);
    ne->buf[len] = 0;
    ne->status = 1;
   } else {
    ne->status = -1;
   }
  } else {
   ne->status = -1;
  }
 }
    }
    break;
   case 33: {
 size_t addr = (*-- dp);
 do { *dp = (t0_datablock_x509_minimal_decoder[addr]); dp ++; } while (0);
    }
    break;
   case 34: {
 do { *dp = (((((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->dn_hash_impl->desc >> 8) & 0x7F)); dp ++; } while (0);
    }
    break;
   case 35: {
 size_t qlen = (*-- dp);
 int curve = (*-- dp);
 br_x509_pkey pk;
 pk.key_type = 2;
 pk.key.ec.curve = curve;
 pk.key.ec.q = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey_data;
 pk.key.ec.qlen = qlen;
 do { *dp = (verify_signature(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))), &pk)); dp ++; } while (0);
    }
    break;
   case 36: {
 size_t elen = (*-- dp);
 size_t nlen = (*-- dp);
 br_x509_pkey pk;
 pk.key_type = 1;
 pk.key.rsa.n = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey_data;
 pk.key.rsa.nlen = nlen;
 pk.key.rsa.e = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pkey_data + nlen;
 pk.key.rsa.elen = elen;
 do { *dp = (verify_signature(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))), &pk)); dp ++; } while (0);
    }
    break;
   case 37: {
 (void)(*-- dp);
    }
    break;
   case 38: {
 do { *dp = ((*(dp - 1 - (0)))); dp ++; } while (0);
    }
    break;
   case 39: {
 const unsigned char *a2 = &t0_datablock_x509_minimal_decoder[(*-- dp)];
 const unsigned char *a1 = &((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad[0];
 size_t len = a1[0];
 int x;
 if (len == a2[0]) {
  x = -(g_memcmp(a1 + 1, a2 + 1, len) == 0);
 } else {
  x = 0;
 }
 do { *dp = ((uint32_t)x); dp ++; } while (0);
    }
    break;
   case 40: {
 size_t len = (*-- dp);
 const unsigned char *a2 = (const unsigned char *)((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))) + (*-- dp);
 const unsigned char *a1 = (const unsigned char *)((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))) + (*-- dp);
 do { *(int32_t *)dp = (-(g_memcmp(a1, a2, len) == 0)); dp ++; } while (0);
    }
    break;
   case 41: {
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->err = (*(int32_t *)(-- dp));
 do { goto t0_exit; } while (0);
    }
    break;
   case 42: {
 uint32_t addr = (*-- dp);
 do { *dp = (*(uint16_t *)(void *)((unsigned char *)((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))) + addr)); dp ++; } while (0);
    }
    break;
   case 43: {
 uint32_t addr = (*-- dp);
 do { *dp = (*(uint32_t *)(void *)((unsigned char *)((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))) + addr)); dp ++; } while (0);
    }
    break;
   case 44: {
 size_t n1, n2;
 if (((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->server_name == ((void*)0)) {
  do { *dp = (0); dp ++; } while (0);
  goto t0_next;
 }
 n1 = g_strlen(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->server_name);
 n2 = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad[0];
 if (n1 == n2 && eqnocase(&((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad[1], ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->server_name, n1)) {
  do { *(int32_t *)dp = (-1); dp ++; } while (0);
  goto t0_next;
 }
 if (n2 >= 2 && ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad[1] == '*' && ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad[2] == '.') {
  size_t u;
  u = 0;
  while (u < n1 && ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->server_name[u] != '.') {
   u ++;
  }
  u ++;
  n1 -= u;
  if ((n2 - 2) == n1
   && eqnocase(&((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad[3], ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->server_name + u, n1))
  {
   do { *(int32_t *)dp = (-1); dp ++; } while (0);
   goto t0_next;
  }
 }
 do { *dp = (0); dp ++; } while (0);
    }
    break;
   case 45: {
 uint32_t a = (*-- dp);
 do { *dp = (-a); dp ++; } while (0);
    }
    break;
   case 46: {
 unsigned san = (*-- dp);
 size_t u;
 for (u = 0; u < ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->num_name_elts; u ++) {
  if (((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->name_elts[u].status == 0) {
   const unsigned char *oid;
   size_t len, off;
   oid = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->name_elts[u].oid;
   if (san) {
    if (oid[0] != 0 || oid[1] != 0) {
     continue;
    }
    off = 2;
   } else {
    off = 0;
   }
   len = oid[off];
   if (len != 0 && len == ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad[0]
    && g_memcmp(oid + off + 1,
     ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->pad + 1, len) == 0)
   {
    do { *dp = (u); dp ++; } while (0);
    goto t0_next;
   }
  }
 }
 do { *(int32_t *)dp = (-1); dp ++; } while (0);
    }
    break;
   case 47: {
 uint32_t b = (*-- dp);
 uint32_t a = (*-- dp);
 do { *dp = (a | b); dp ++; } while (0);
    }
    break;
   case 48: {
 do { *dp = ((*(dp - 1 - (1)))); dp ++; } while (0);
    }
    break;
   case 49: {
 uint32_t len = (*-- dp);
 uint32_t addr = (*-- dp);
 size_t clen = ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->hlen;
 if (clen > len) {
  clen = (size_t)len;
 }
 if (addr != 0) {
  memcpy((unsigned char *)((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))) + addr, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->hbuf, clen);
 }
 if (((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->do_mhash) {
  br_multihash_update(&((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->mhash, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->hbuf, clen);
 }
 if (((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->do_dn_hash) {
  br_hash_dn_update(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->dn_hash_impl->update, &((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->dn_hash.vtable, ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->hbuf, clen);
 }
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->hbuf += clen;
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->hlen -= clen;
 do { *dp = (addr + clen); dp ++; } while (0);
 do { *dp = (len - clen); dp ++; } while (0);
    }
    break;
   case 50: {
 if (((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->hlen == 0) {
  do { *(int32_t *)dp = (-1); dp ++; } while (0);
 } else {
  unsigned char x = *((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->hbuf ++;
  if (((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->do_mhash) {
   br_multihash_update(&((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->mhash, &x, 1);
  }
  if (((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->do_dn_hash) {
   br_hash_dn_update(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->dn_hash_impl->update, &((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->dn_hash.vtable, &x, 1);
  }
  ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->hlen --;
  do { *dp = (x); dp ++; } while (0);
 }
    }
    break;
   case 51: {
 do { uint32_t t0tmp = *(dp - 3); *(dp - 3) = *(dp - 2); *(dp - 2) = *(dp - 1); *(dp - 1) = t0tmp; } while (0);
    }
    break;
   case 52: {
 uint32_t addr = (*-- dp);
 *(uint16_t *)(void *)((unsigned char *)((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))) + addr) = (*-- dp);
    }
    break;
   case 53: {
 uint32_t addr = (*-- dp);
 *(uint32_t *)(void *)((unsigned char *)((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))) + addr) = (*-- dp);
    }
    break;
   case 54: {
 uint32_t addr = (*-- dp);
 *((unsigned char *)((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu))) + addr) = (unsigned char)(*-- dp);
    }
    break;
   case 55: {
 br_hash_dn_init(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->dn_hash_impl->init, &((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->dn_hash.vtable);
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->do_dn_hash = 1;
    }
    break;
   case 56: {
 br_multihash_init(&((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->mhash);
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->do_mhash = 1;
    }
    break;
   case 57: {
 ((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->do_mhash = 0;
    }
    break;
   case 58: {
 do { uint32_t t0tmp = *(dp - 2); *(dp - 2) = *(dp - 1); *(dp - 1) = t0tmp; } while (0);
    }
    break;
   case 59: {
 do { *(int32_t *)dp = (-(((br_x509_minimal_context *)(void *)((unsigned char *)t0ctx - __builtin_offsetof(br_x509_minimal_context, cpu)))->server_name == ((void*)0))); dp ++; } while (0);
    }
    break;
   }
  } else {
   do { const unsigned char *t0_newip; uint32_t t0_lnum; t0_newip = &t0_codeblock_x509_minimal_decoder[t0_x509_minimal_caddr[(t0x) - 60]]; t0_lnum = t0_parse7E_unsigned(&t0_newip); (rp) += t0_lnum; *((rp) ++) = (uint32_t)((ip) - &t0_codeblock_x509_minimal_decoder[0]) + (t0_lnum << 16); (ip) = t0_newip; } while (0);
  }
 }
t0_exit:
 ((t0_context *)t0ctx)->dp = dp;
 ((t0_context *)t0ctx)->rp = rp;
 ((t0_context *)t0ctx)->ip = ip;
}
static int
verify_signature(br_x509_minimal_context *ctx, const br_x509_pkey *pk)
{
 int kt;
 kt = ctx->cert_signer_key_type;
 if ((pk->key_type & 0x0F) != kt) {
  return 51;
 }
 switch (kt) {
  unsigned char tmp[64];
 case 1:
  if (ctx->irsa == 0) {
   return 49;
  }
  if (!g_irsa(ctx->irsa, ctx->cert_sig, ctx->cert_sig_len,
   &t0_datablock_x509_minimal_decoder[ctx->cert_sig_hash_oid],
   ctx->cert_sig_hash_len, &pk->key.rsa, tmp))
  {
   return 52;
  }
  if (g_memcmp(ctx->tbs_hash, tmp, ctx->cert_sig_hash_len) != 0) {
   return 52;
  }
  return 0;
 case 2:
  if (ctx->iecdsa == 0) {
   return 49;
  }
  if (!g_iecdsa(ctx->iecdsa, ctx->iec, ctx->tbs_hash,
   ctx->cert_sig_hash_len, &pk->key.ec,
   ctx->cert_sig, ctx->cert_sig_len))
  {
   return 52;
  }
  return 0;
 default:
  return 49;
 }
}
extern int *__errno_location (void) __attribute__ ((__nothrow__ )) __attribute__ ((__const__));
const char *host = "localhost";
static const unsigned char TA0_DN[] = {
 0x30, 0x1C, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13,
 0x02, 0x43, 0x41, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03,
 0x13, 0x04, 0x52, 0x6F, 0x6F, 0x74
};
static const unsigned char TA0_RSA_N[] = {
 0xB6, 0xD9, 0x34, 0xD4, 0x50, 0xFD, 0xB3, 0xAF, 0x7A, 0x73, 0xF1, 0xCE,
 0x38, 0xBF, 0x5D, 0x6F, 0x45, 0xE1, 0xFD, 0x4E, 0xB1, 0x98, 0xC6, 0x60,
 0x83, 0x26, 0xD2, 0x17, 0xD1, 0xC5, 0xB7, 0x9A, 0xA3, 0xC1, 0xDE, 0x63,
 0x39, 0x97, 0x9C, 0xF0, 0x5E, 0x5C, 0xC8, 0x1C, 0x17, 0xB9, 0x88, 0x19,
 0x6D, 0xF0, 0xB6, 0x2E, 0x30, 0x50, 0xA1, 0x54, 0x6E, 0x93, 0xC0, 0xDB,
 0xCF, 0x30, 0xCB, 0x9F, 0x1E, 0x27, 0x79, 0xF1, 0xC3, 0x99, 0x52, 0x35,
 0xAA, 0x3D, 0xB6, 0xDF, 0xB0, 0xAD, 0x7C, 0xCB, 0x49, 0xCD, 0xC0, 0xED,
 0xE7, 0x66, 0x10, 0x2A, 0xE9, 0xCE, 0x28, 0x1F, 0x21, 0x50, 0xFA, 0x77,
 0x4C, 0x2D, 0xDA, 0xEF, 0x3C, 0x58, 0xEB, 0x4E, 0xBF, 0xCE, 0xE9, 0xFB,
 0x1A, 0xDA, 0xA3, 0x83, 0xA3, 0xCD, 0xA3, 0xCA, 0x93, 0x80, 0xDC, 0xDA,
 0xF3, 0x17, 0xCC, 0x7A, 0xAB, 0x33, 0x80, 0x9C, 0xB2, 0xD4, 0x7F, 0x46,
 0x3F, 0xC5, 0x3C, 0xDC, 0x61, 0x94, 0xB7, 0x27, 0x29, 0x6E, 0x2A, 0xBC,
 0x5B, 0x09, 0x36, 0xD4, 0xC6, 0x3B, 0x0D, 0xEB, 0xBE, 0xCE, 0xDB, 0x1D,
 0x1C, 0xBC, 0x10, 0x6A, 0x71, 0x71, 0xB3, 0xF2, 0xCA, 0x28, 0x9A, 0x77,
 0xF2, 0x8A, 0xEC, 0x42, 0xEF, 0xB1, 0x4A, 0x8E, 0xE2, 0xF2, 0x1A, 0x32,
 0x2A, 0xCD, 0xC0, 0xA6, 0x46, 0x2C, 0x9A, 0xC2, 0x85, 0x37, 0x91, 0x7F,
 0x46, 0xA1, 0x93, 0x81, 0xA1, 0x74, 0x66, 0xDF, 0xBA, 0xB3, 0x39, 0x20,
 0x91, 0x93, 0xFA, 0x1D, 0xA1, 0xA8, 0x85, 0xE7, 0xE4, 0xF9, 0x07, 0xF6,
 0x10, 0xF6, 0xA8, 0x27, 0x01, 0xB6, 0x7F, 0x12, 0xC3, 0x40, 0xC3, 0xC9,
 0xE2, 0xB0, 0xAB, 0x49, 0x18, 0x3A, 0x64, 0xB6, 0x59, 0xB7, 0x95, 0xB5,
 0x96, 0x36, 0xDF, 0x22, 0x69, 0xAA, 0x72, 0x6A, 0x54, 0x4E, 0x27, 0x29,
 0xA3, 0x0E, 0x97, 0x15
};
static const unsigned char TA0_RSA_E[] = {
 0x01, 0x00, 0x01
};
static const unsigned char TA1_DN[] = {
 0x30, 0x1C, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13,
 0x02, 0x43, 0x41, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03,
 0x13, 0x04, 0x52, 0x6F, 0x6F, 0x74
};
static const unsigned char TA1_EC_Q[] = {
 0x04, 0x71, 0x74, 0xBA, 0xAB, 0xB9, 0x30, 0x2E, 0x81, 0xD5, 0xE5, 0x57,
 0xF9, 0xF3, 0x20, 0x68, 0x0C, 0x9C, 0xF9, 0x64, 0xDB, 0xB4, 0x20, 0x0D,
 0x6D, 0xEA, 0x40, 0xD0, 0x4A, 0x6E, 0x42, 0xFD, 0xB6, 0x9A, 0x68, 0x25,
 0x44, 0xF6, 0xDF, 0x7B, 0xC4, 0xFC, 0xDE, 0xDD, 0x7B, 0xBB, 0xC5, 0xDB,
 0x7C, 0x76, 0x3F, 0x41, 0x66, 0x40, 0x6E, 0xDB, 0xA7, 0x87, 0xC2, 0xE5,
 0xD8, 0xC5, 0xF3, 0x7F, 0x8D
};
unsigned char tls_blob[] = {
    0x16, 0x03, 0x03, 0x08, 0x06, 0x02, 0x00, 0x00, 0x4D, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x29,
    0xF6, 0xE4, 0x07, 0xE2, 0x10, 0xB3, 0x2E, 0x2A, 0xB7, 0xB0, 0x0B, 0x23, 0x8D, 0x8A, 0xEC, 0x9F,
    0x50, 0xB0, 0xC5, 0x74, 0x49, 0x4E, 0x01, 0xD2, 0xE4, 0xDC, 0xE4, 0x20, 0x53, 0xA9, 0x38, 0xEE,
    0x74, 0x7A, 0xE1, 0x57, 0xD8, 0x12, 0x3E, 0xC1, 0x52, 0xB6, 0x1F, 0x2D, 0xB2, 0x27, 0x60, 0xDD,
    0x78, 0xB8, 0xFE, 0x55, 0x56, 0x14, 0xE9, 0x3F, 0xE8, 0xBC, 0xB8, 0x1C, 0xCC, 0xA8, 0x00, 0x00,
    0x05, 0xFF, 0x01, 0x00, 0x01, 0x00, 0x0B, 0x00, 0x06, 0x81, 0x00, 0x06, 0x7E, 0x00, 0x03, 0x40,
    0x30, 0x82, 0x03, 0x3C, 0x30, 0x82, 0x02, 0x24, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x58,
    0xDA, 0xBA, 0x36, 0xCD, 0xED, 0xA0, 0xDA, 0x5C, 0x10, 0x33, 0x73, 0x8E, 0x0C, 0x64, 0x92, 0x79,
    0x92, 0xAF, 0x03, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
    0x05, 0x00, 0x30, 0x27, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x43,
    0x41, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0F, 0x49, 0x6E, 0x74, 0x65,
    0x72, 0x6D, 0x65, 0x64, 0x69, 0x61, 0x74, 0x65, 0x20, 0x43, 0x41, 0x30, 0x1E, 0x17, 0x0D, 0x31,
    0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x17, 0x0D, 0x33, 0x37,
    0x31, 0x32, 0x33, 0x31, 0x32, 0x33, 0x35, 0x39, 0x35, 0x39, 0x5A, 0x30, 0x21, 0x31, 0x0B, 0x30,
    0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x43, 0x41, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03,
    0x55, 0x04, 0x03, 0x13, 0x09, 0x6C, 0x6F, 0x63, 0x61, 0x6C, 0x68, 0x6F, 0x73, 0x74, 0x30, 0x82,
    0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05,
    0x00, 0x03, 0x82, 0x01, 0x0F, 0x00, 0x30, 0x82, 0x01, 0x0A, 0x02, 0x82, 0x01, 0x01, 0x00, 0xD4,
    0x7A, 0x1D, 0x27, 0xBA, 0x2B, 0x3A, 0x67, 0xB2, 0x91, 0x6A, 0xFB, 0xE7, 0x83, 0x44, 0xCA, 0xED,
    0x1C, 0x75, 0xAD, 0xDD, 0x4D, 0x83, 0x62, 0xD6, 0xAA, 0x68, 0x95, 0xB2, 0x24, 0x21, 0x7B, 0x15,
    0xAE, 0x2A, 0x99, 0x68, 0x15, 0xED, 0x66, 0xF0, 0xB8, 0x58, 0xE7, 0xD3, 0xF5, 0x2E, 0xC6, 0xD9,
    0x2A, 0x5E, 0xE7, 0x0E, 0x2E, 0xE7, 0xFC, 0x67, 0x59, 0xC0, 0xC8, 0x61, 0x7D, 0x4B, 0xA4, 0x6F,
    0xDD, 0x9F, 0xD9, 0xC8, 0x85, 0x87, 0x64, 0xC7, 0xBA, 0x1A, 0x0F, 0x29, 0xD4, 0x96, 0xA8, 0x78,
    0x9A, 0x6B, 0x62, 0x20, 0xA9, 0x32, 0xD0, 0xEE, 0xA9, 0x8C, 0x28, 0x61, 0x47, 0xA2, 0x50, 0x2A,
    0x63, 0xF6, 0x21, 0xDE, 0xDA, 0xD8, 0xD5, 0xF0, 0x7F, 0xC5, 0x00, 0x82, 0x70, 0xE6, 0xA3, 0xBF,
    0x5C, 0x89, 0x27, 0x4F, 0x51, 0x92, 0x77, 0x03, 0xC3, 0xB0, 0xCC, 0x2E, 0x3B, 0xEC, 0x23, 0xF2,
    0x2F, 0x53, 0x41, 0xAF, 0x89, 0x93, 0xFF, 0xD2, 0x80, 0xB1, 0x43, 0x97, 0xDE, 0xD6, 0x19, 0xA0,
    0x92, 0x12, 0x7A, 0x3D, 0x66, 0x79, 0xE1, 0xC1, 0xBC, 0xE1, 0x77, 0x70, 0xA2, 0x8B, 0x3D, 0x46,
    0x84, 0x53, 0x3F, 0xE4, 0x4E, 0x42, 0x41, 0x37, 0x92, 0x1E, 0x1F, 0xFD, 0x38, 0xB3, 0xF7, 0xEF,
    0x87, 0x39, 0x80, 0xD3, 0x56, 0xCF, 0xF4, 0xE0, 0x13, 0xDE, 0x64, 0xB0, 0x72, 0xA4, 0x03, 0x84,
    0xC4, 0x41, 0xED, 0x6F, 0xFA, 0x3E, 0xE2, 0xCA, 0x04, 0x20, 0xD2, 0xD7, 0xDC, 0x2C, 0x82, 0x2B,
    0x7A, 0xE2, 0x6D, 0xA1, 0x1C, 0x48, 0xDB, 0xCF, 0x89, 0x4F, 0x34, 0x97, 0x3D, 0x28, 0xA8, 0x53,
    0xDA, 0xE7, 0xC1, 0xE1, 0x73, 0x15, 0xA3, 0x30, 0x76, 0x7F, 0x8F, 0x23, 0x42, 0x14, 0x3D, 0x51,
    0x34, 0xD2, 0x5A, 0xAD, 0x3C, 0x9B, 0xCB, 0xC8, 0xFE, 0x7F, 0x6E, 0x8E, 0x40, 0xF3, 0xBD, 0x02,
    0x03, 0x01, 0x00, 0x01, 0xA3, 0x66, 0x30, 0x64, 0x30, 0x1F, 0x06, 0x03, 0x55, 0x1D, 0x23, 0x04,
    0x18, 0x30, 0x16, 0x80, 0x14, 0xC5, 0x01, 0xAD, 0x7C, 0xE6, 0x63, 0xC9, 0x9C, 0x17, 0x5F, 0xC5,
    0xA2, 0xA7, 0xE1, 0x50, 0x5F, 0xE8, 0xF5, 0xA8, 0xC6, 0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x0E,
    0x04, 0x16, 0x04, 0x14, 0xC5, 0x01, 0xAD, 0x7C, 0xE6, 0x63, 0xC9, 0x9C, 0x17, 0x5F, 0xC5, 0xA2,
    0xA7, 0xE1, 0x50, 0x5F, 0xE8, 0xF5, 0xA8, 0xC6, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01,
    0x01, 0xFF, 0x04, 0x02, 0x30, 0x00, 0x30, 0x14, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x04, 0x0D, 0x30,
    0x0B, 0x82, 0x09, 0x6C, 0x6F, 0x63, 0x61, 0x6C, 0x68, 0x6F, 0x73, 0x74, 0x30, 0x0D, 0x06, 0x09,
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00,
    0x71, 0xB3, 0x5D, 0x21, 0xC2, 0x0E, 0xD7, 0xD0, 0xC6, 0xF8, 0x4A, 0x73, 0x87, 0x4D, 0x22, 0x02,
    0x27, 0xD0, 0xC7, 0xF8, 0xFD, 0x1A, 0x6D, 0x62, 0x58, 0x82, 0x08, 0x76, 0x20, 0x07, 0xC0, 0x48,
    0x92, 0xF3, 0xE9, 0x98, 0x5A, 0xEB, 0x0D, 0x4E, 0x56, 0x95, 0x63, 0x68, 0x4D, 0xAB, 0xD4, 0x00,
    0x76, 0xE0, 0x37, 0xCF, 0x0B, 0x11, 0x61, 0x59, 0x5C, 0xDE, 0xF6, 0xA5, 0x14, 0x59, 0xD9, 0x25,
    0x9F, 0x59, 0xD9, 0xD3, 0x5E, 0x86, 0xAC, 0x1D, 0xA6, 0x2C, 0x32, 0x42, 0x19, 0x32, 0x13, 0x40,
    0x0B, 0x54, 0xCD, 0x67, 0x26, 0xB6, 0xBD, 0xB4, 0x96, 0xA4, 0xCA, 0x1F, 0x7F, 0x37, 0xD6, 0xA8,
    0x75, 0xEB, 0x3A, 0x81, 0x51, 0x30, 0xB9, 0xF9, 0x4A, 0x01, 0x6F, 0xD1, 0xD6, 0xED, 0x4F, 0xDF,
    0x3F, 0x30, 0x60, 0x06, 0x67, 0x92, 0x8E, 0x61, 0x85, 0x5F, 0x1A, 0xB5, 0x8C, 0xB3, 0x0F, 0x61,
    0xA9, 0xFA, 0xDF, 0x5D, 0xC4, 0x64, 0x00, 0xEA, 0x87, 0xB1, 0x33, 0x5F, 0x7D, 0xCB, 0xA3, 0x85,
    0x24, 0x6E, 0x2C, 0x65, 0x3B, 0xEA, 0x73, 0x3F, 0x86, 0xD3, 0xFD, 0xE8, 0xE4, 0x02, 0xC6, 0x61,
    0x6A, 0x26, 0x17, 0x52, 0x01, 0x25, 0x5C, 0x7F, 0xA8, 0xCE, 0x69, 0x1F, 0xAC, 0x61, 0x2C, 0xB7,
    0x04, 0xAF, 0xFD, 0xA4, 0x7A, 0x99, 0xCB, 0x26, 0x15, 0x4C, 0xFF, 0x74, 0xD4, 0x73, 0x0C, 0x57,
    0x0C, 0x26, 0xEB, 0xD7, 0x2A, 0xDC, 0x5C, 0xC3, 0x41, 0xBB, 0xC2, 0xF3, 0xCE, 0x16, 0xBD, 0x8E,
    0x7B, 0xFB, 0xE9, 0xDF, 0xAB, 0x21, 0x0D, 0x91, 0xB3, 0x8D, 0xD8, 0xCF, 0xC8, 0xF4, 0x49, 0xB9,
    0xD0, 0xE3, 0x16, 0x70, 0x3F, 0xB3, 0xDE, 0xD4, 0x07, 0x25, 0xFA, 0x46, 0x44, 0x52, 0x89, 0x4D,
    0x89, 0xC8, 0xE2, 0xCA, 0xB5, 0x33, 0x7F, 0xC7, 0x21, 0xBD, 0x28, 0xEF, 0xFE, 0x66, 0x74, 0x03,
    0x00, 0x03, 0x38, 0x30, 0x82, 0x03, 0x34, 0x30, 0x82, 0x02, 0x1C, 0xA0, 0x03, 0x02, 0x01, 0x02,
    0x02, 0x14, 0x70, 0x0F, 0x60, 0xEE, 0xF0, 0x07, 0x9A, 0x9C, 0x69, 0xAC, 0x97, 0x62, 0x26, 0x4F,
    0x5D, 0x05, 0xB6, 0xF9, 0x8F, 0x48, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
    0x01, 0x01, 0x0B, 0x05, 0x00, 0x30, 0x1C, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06,
    0x13, 0x02, 0x43, 0x41, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x04, 0x52,
    0x6F, 0x6F, 0x74, 0x30, 0x1E, 0x17, 0x0D, 0x31, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x5A, 0x17, 0x0D, 0x33, 0x37, 0x31, 0x32, 0x33, 0x31, 0x32, 0x33, 0x35, 0x39,
    0x35, 0x39, 0x5A, 0x30, 0x27, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
    0x43, 0x41, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0F, 0x49, 0x6E, 0x74,
    0x65, 0x72, 0x6D, 0x65, 0x64, 0x69, 0x61, 0x74, 0x65, 0x20, 0x43, 0x41, 0x30, 0x82, 0x01, 0x22,
    0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03,
    0x82, 0x01, 0x0F, 0x00, 0x30, 0x82, 0x01, 0x0A, 0x02, 0x82, 0x01, 0x01, 0x00, 0xB3, 0xE8, 0x6B,
    0xAF, 0x9C, 0x16, 0x52, 0xE3, 0x81, 0x0C, 0x50, 0xAB, 0x25, 0xCE, 0xCC, 0x0D, 0xC7, 0xF2, 0x1F,
    0x7F, 0x50, 0xDF, 0x2C, 0x5C, 0x35, 0xD6, 0x62, 0x2E, 0x63, 0x27, 0x41, 0xA7, 0xE4, 0x53, 0xA8,
    0x4B, 0x27, 0xFA, 0x13, 0x91, 0xA3, 0xFA, 0x09, 0x4A, 0x2F, 0x3B, 0x5E, 0xCF, 0x77, 0xB3, 0x8A,
    0xC1, 0xCD, 0x49, 0x95, 0x9C, 0x75, 0x0D, 0x64, 0x74, 0xEF, 0xE4, 0xD7, 0x4B, 0xB9, 0xA1, 0x9B,
    0x68, 0xD2, 0x30, 0x71, 0x48, 0xEA, 0xF7, 0x4B, 0x14, 0xDF, 0x3F, 0x47, 0xA9, 0xD8, 0xBB, 0xEC,
    0x8F, 0x28, 0xCC, 0xFA, 0xDF, 0xB4, 0x1F, 0x94, 0x7C, 0x96, 0xFC, 0x08, 0x05, 0x28, 0xF9, 0xE8,
    0xF4, 0x2F, 0x2F, 0xEE, 0x62, 0x9C, 0x8A, 0x3A, 0xE0, 0x85, 0x58, 0x60, 0xB6, 0x0F, 0x2D, 0x30,
    0xB4, 0xC0, 0x41, 0x54, 0x91, 0x4C, 0x1F, 0x5F, 0xAD, 0xF1, 0x19, 0xF0, 0xC0, 0x22, 0xA6, 0x7D,
    0xD8, 0x3F, 0x79, 0x34, 0x59, 0x42, 0x7B, 0x5B, 0xB5, 0x41, 0xC4, 0x64, 0x7F, 0x52, 0xCF, 0x3C,
    0x37, 0x22, 0xA1, 0x2F, 0x79, 0x25, 0x94, 0x24, 0x41, 0xC2, 0x3F, 0xFA, 0xC7, 0x75, 0xFB, 0x48,
    0xB5, 0x0D, 0x18, 0xA7, 0xF4, 0x54, 0xF3, 0x2E, 0x6E, 0xD8, 0x43, 0x58, 0xC4, 0xAB, 0x50, 0xE8,
    0x05, 0xAD, 0x91, 0xB6, 0x1E, 0x01, 0x75, 0xB3, 0x54, 0x9C, 0xDE, 0xA0, 0x99, 0x15, 0xFB, 0xAC,
    0xF1, 0x5C, 0x97, 0x49, 0x51, 0xCC, 0xEF, 0x58, 0x12, 0x6F, 0x73, 0x6B, 0xB3, 0x34, 0x14, 0x01,
    0x0F, 0x5A, 0x9D, 0xFA, 0xAA, 0xD6, 0x93, 0xD3, 0xE2, 0xEA, 0xC3, 0xAB, 0xBC, 0x4E, 0xED, 0xCC,
    0x51, 0xA1, 0xB8, 0xF8, 0x94, 0xB6, 0xB4, 0x2C, 0xA8, 0x86, 0x2B, 0x1F, 0xF6, 0x51, 0x43, 0x29,
    0x52, 0x5E, 0x13, 0x89, 0xB3, 0x6A, 0x78, 0x60, 0x4E, 0x4E, 0xC0, 0x1B, 0xA5, 0x02, 0x03, 0x01,
    0x00, 0x01, 0xA3, 0x63, 0x30, 0x61, 0x30, 0x1F, 0x06, 0x03, 0x55, 0x1D, 0x23, 0x04, 0x18, 0x30,
    0x16, 0x80, 0x14, 0xC3, 0x0A, 0xBC, 0xB4, 0x90, 0x63, 0x96, 0x92, 0x45, 0xBC, 0x27, 0xA0, 0xF0,
    0x58, 0x89, 0x2A, 0xD5, 0x78, 0x00, 0x12, 0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x16,
    0x04, 0x14, 0x7C, 0xCF, 0xA3, 0xC6, 0x29, 0xF7, 0xF3, 0xC5, 0xAA, 0x19, 0xD0, 0xC0, 0x16, 0xEB,
    0xE0, 0x40, 0x0F, 0xCE, 0x44, 0xA7, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF,
    0x04, 0x04, 0x03, 0x02, 0x00, 0x86, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF,
    0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
    0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x54, 0x3B, 0xF4, 0xEA, 0xC6,
    0xE4, 0xE8, 0xC0, 0x5B, 0x12, 0xB2, 0xAD, 0xFA, 0xBD, 0xA9, 0xF4, 0x62, 0x03, 0xAD, 0x57, 0x4C,
    0x6F, 0x07, 0xA7, 0x47, 0x35, 0x75, 0x3E, 0x48, 0xA2, 0x5B, 0x71, 0x10, 0x01, 0x8F, 0x93, 0x99,
    0x9D, 0xA7, 0x47, 0xE3, 0x8E, 0x3E, 0xAF, 0x2D, 0xBA, 0x06, 0xFE, 0xD4, 0xE4, 0x97, 0xBC, 0x10,
    0x8D, 0xA6, 0xA5, 0x3A, 0x3C, 0xE6, 0x21, 0xCB, 0x3B, 0xDA, 0x13, 0xE3, 0x4A, 0x23, 0xEB, 0xBC,
    0xBA, 0xA5, 0x90, 0x91, 0xAD, 0x55, 0x6E, 0xD5, 0xDD, 0x85, 0x4B, 0x6B, 0x27, 0xD2, 0x39, 0x76,
    0x06, 0x2E, 0xD4, 0x23, 0x5B, 0xBB, 0x55, 0xB5, 0x49, 0x3F, 0x7D, 0x2F, 0x21, 0xCB, 0x96, 0x75,
    0x19, 0x99, 0xA9, 0x99, 0xF1, 0x0B, 0xBB, 0x3E, 0xC7, 0x10, 0xA7, 0x8B, 0x7A, 0x52, 0xB9, 0x49,
    0xE4, 0x14, 0x08, 0x78, 0xE7, 0x3D, 0xD9, 0x98, 0x57, 0xDA, 0xFF, 0xDA, 0xB9, 0x8D, 0x66, 0x75,
    0x80, 0xB5, 0x5D, 0xB9, 0xDF, 0x69, 0x65, 0xDB, 0x16, 0xE7, 0x1E, 0xC4, 0x40, 0xE4, 0x46, 0x8A,
    0x1E, 0x76, 0x32, 0x16, 0xE7, 0x83, 0x67, 0xDA, 0x78, 0x56, 0xAB, 0x0F, 0x4C, 0x5C, 0xF1, 0x70,
    0xDA, 0x66, 0x20, 0xF4, 0xF8, 0x0F, 0xF6, 0xDC, 0x2F, 0x72, 0x97, 0x6B, 0x78, 0x40, 0x79, 0x9D,
    0x5B, 0x6D, 0xBE, 0x03, 0xCE, 0x70, 0x42, 0xA8, 0x2A, 0x71, 0x11, 0xDF, 0x2E, 0x81, 0x01, 0xEA,
    0x86, 0x12, 0x91, 0x4F, 0xD0, 0x18, 0xED, 0x84, 0xA4, 0x48, 0x30, 0xB9, 0xB9, 0x7B, 0x56, 0x3E,
    0xEF, 0x8D, 0xE1, 0x1F, 0xFD, 0x90, 0xB2, 0x44, 0x85, 0x58, 0x6F, 0xA7, 0x30, 0x74, 0x7C, 0xF1,
    0xAE, 0x8C, 0x99, 0x3F, 0xF1, 0x4D, 0x57, 0xC5, 0x95, 0x68, 0xC2, 0x36, 0xB2, 0xEC, 0xC2, 0x68,
    0x7A, 0xC0, 0x81, 0xA9, 0x55, 0x05, 0xE7, 0xCF, 0xAF, 0x50, 0xAC, 0x0C, 0x00, 0x01, 0x28, 0x03,
    0x00, 0x1D, 0x20, 0x04, 0xBE, 0x74, 0xEC, 0x56, 0x1B, 0xD6, 0x63, 0xC1, 0x3D, 0x12, 0xBE, 0x0E,
    0xB9, 0xC5, 0xCD, 0x4D, 0x72, 0x9C, 0xC5, 0x42, 0x59, 0x5F, 0x54, 0x6C, 0xF7, 0x49, 0x06, 0x36,
    0x8F, 0xF9, 0x7C, 0x04, 0x01, 0x01, 0x00, 0xAC, 0xB6, 0x2B, 0xB1, 0xCC, 0x63, 0x0E, 0xD5, 0xDD,
    0xCF, 0x2F, 0xF3, 0x21, 0x38, 0xE4, 0x15, 0xA9, 0xC1, 0xE3, 0x40, 0x94, 0xFA, 0x49, 0xA2, 0x7A,
    0x28, 0x04, 0x82, 0xC0, 0x24, 0xCE, 0x27, 0x80, 0x87, 0xE6, 0xF3, 0xF7, 0x6F, 0x75, 0x2D, 0x7D,
    0xAB, 0x73, 0xC7, 0xCA, 0x4B, 0x8E, 0x7D, 0x2F, 0xAD, 0x73, 0xBE, 0x99, 0x59, 0xE4, 0x6F, 0x16,
    0xEF, 0x7E, 0x29, 0xBB, 0x97, 0x58, 0xE0, 0x42, 0x1B, 0x39, 0xC8, 0xC3, 0xB8, 0xAB, 0xD1, 0x56,
    0x29, 0x17, 0xC6, 0xFC, 0x4F, 0x46, 0xA7, 0x4C, 0x0A, 0x29, 0xD2, 0xB3, 0xBB, 0xAD, 0xB4, 0x16,
    0xC5, 0xF5, 0xBC, 0x60, 0x3D, 0xAD, 0x62, 0xD4, 0x15, 0x0A, 0x8A, 0xE8, 0xD6, 0xDE, 0x6B, 0xC6,
    0x59, 0xBE, 0x20, 0x30, 0x8A, 0xAB, 0xE8, 0x18, 0xF6, 0x35, 0x65, 0xAF, 0x5A, 0xFC, 0x12, 0x40,
    0xF5, 0x40, 0x52, 0x5F, 0x8D, 0x9B, 0x00, 0x60, 0xA8, 0x21, 0xEB, 0x53, 0x02, 0x9E, 0xFD, 0x28,
    0x5D, 0x51, 0x38, 0x7B, 0xD6, 0x82, 0x44, 0x47, 0x48, 0x3B, 0x59, 0x0F, 0x3C, 0x01, 0xAB, 0x63,
    0x02, 0xA3, 0xA3, 0x10, 0x1D, 0x85, 0x6D, 0x7A, 0x3F, 0xBE, 0x2A, 0x92, 0xC3, 0xFB, 0x9E, 0x61,
    0xE2, 0x0A, 0xD1, 0xBD, 0xE6, 0x7C, 0xAA, 0xBA, 0x2B, 0xB2, 0xB7, 0xDB, 0x3E, 0x12, 0xC8, 0x45,
    0x6B, 0xED, 0x61, 0x4A, 0x36, 0x76, 0x82, 0x7A, 0xCE, 0x13, 0x04, 0x27, 0x96, 0x17, 0xCF, 0x89,
    0xED, 0x77, 0xD5, 0xCC, 0x8D, 0xBC, 0x3C, 0x68, 0x6A, 0x70, 0xF4, 0x1B, 0xC7, 0x7C, 0xB5, 0xC8,
    0x5B, 0x47, 0x94, 0x5C, 0x53, 0xBD, 0xC3, 0x7B, 0xD5, 0xE7, 0x28, 0xC0, 0x03, 0xF7, 0xD3, 0x20,
    0xEF, 0xF6, 0xF2, 0xEF, 0xDB, 0xD7, 0x40, 0x0B, 0x30, 0xD8, 0x10, 0xBE, 0xB8, 0xE1, 0xF9, 0x88,
    0x0C, 0xA0, 0x14, 0x35, 0x37, 0x99, 0xEF, 0x0E, 0x00, 0x00, 0x00, 0x14, 0x03, 0x03, 0x00, 0x01,
    0x01, 0x16, 0x03, 0x03, 0x00, 0x20, 0xAA, 0x68, 0x8B, 0xE3, 0x39, 0xB5, 0x68, 0x80, 0x2D, 0x6D,
    0xF1, 0x0D, 0x34, 0xF2, 0x75, 0xC2, 0x76, 0xB7, 0x66, 0x80, 0xC0, 0x1C, 0x59, 0x6A, 0xFC, 0xAE,
    0xB6, 0x49, 0xC3, 0xA5, 0x55, 0xEE, 0x17, 0x03, 0x03, 0x00, 0xA7, 0xB0, 0x4C, 0x4D, 0x46, 0x98,
    0xF9, 0xF5, 0x5D, 0x8A, 0xCF, 0x15, 0x35, 0xB9, 0xC0, 0x6C, 0x5C, 0xD4, 0x67, 0x7C, 0xB3, 0x22,
    0xE6, 0x20, 0x6E, 0x28, 0x35, 0x99, 0x14, 0x88, 0xCF, 0x55, 0x2B, 0x81, 0xFC, 0xC4, 0xBD, 0x62,
    0x74, 0xD3, 0xD2, 0x4C, 0x44, 0x1B, 0x6A, 0x82, 0x83, 0x75, 0xFF, 0x48, 0xEF, 0xDA, 0x22, 0xD1,
    0xE5, 0xC8, 0x91, 0x9D, 0x22, 0xD6, 0xE1, 0x5D, 0xF3, 0x12, 0x37, 0xE9, 0x19, 0x41, 0x85, 0x88,
    0xF9, 0x29, 0x3E, 0xF8, 0xA0, 0x10, 0xD9, 0x25, 0x50, 0x62, 0xF6, 0xFD, 0xEE, 0xF8, 0xC0, 0x50,
    0xFF, 0xFF, 0xBE, 0x17, 0x2F, 0x99, 0x55, 0x6A, 0x8F, 0x41, 0x7E, 0xAE, 0xC6, 0x61, 0xFB, 0xE3,
    0xAF, 0x50, 0x4B, 0xE6, 0x45, 0x91, 0xD5, 0x88, 0x8F, 0x2E, 0xF4, 0x4A, 0x15, 0xB2, 0x39, 0x51,
    0x56, 0x6D, 0x1D, 0x0E, 0x50, 0x98, 0x7C, 0x2C, 0x6A, 0x52, 0x7F, 0xD2, 0xE9, 0x9C, 0xB8, 0xDA,
    0xFF, 0xE5, 0xEA, 0x76, 0x35, 0x5D, 0x42, 0x35, 0xEC, 0x4E, 0x32, 0x27, 0xAA, 0x6A, 0x31, 0x18,
    0xC0, 0xC2, 0x5D, 0xFA, 0x88, 0x76, 0xC1, 0xCE, 0xD4, 0x15, 0x55, 0xF5, 0x9B, 0xC7, 0x12, 0xC6,
    0x56, 0x68, 0x15, 0x03, 0x03, 0x00, 0x12, 0xAD, 0xFC, 0xE2, 0x08, 0xCF, 0xD0, 0x81, 0x63, 0x4F,
    0x27, 0xBB, 0xE0, 0x78, 0x49, 0x08, 0xFE, 0x6C, 0xF4,
};
static const size_t canned_len = sizeof(tls_blob);
static size_t canned_off = 0;
static int mem_recv(void *ctx, unsigned char *buf, size_t len)
{
    size_t left = canned_len - canned_off;
    if (left == 0)
        return 0;
    if (len > left)
        len = left;
    memcpy(buf, tls_blob + canned_off, len);
    canned_off += len;
    return (int)len;
}
static const br_x509_trust_anchor TAs[2] = {
 {
  { (unsigned char *)TA0_DN, 30UL },
  0x0001,
  {
   1,
   { .rsa = {
    (unsigned char *)TA0_RSA_N, sizeof TA0_RSA_N,
    (unsigned char *)TA0_RSA_E, sizeof TA0_RSA_E,
   } }
  }
 },
 {
  { (unsigned char *)TA1_DN, 30UL },
  0x0001,
  {
   2,
   { .ec = {
    23,
    (unsigned char *)TA1_EC_Q, sizeof TA1_EC_Q,
   } }
  }
 }
};
unsigned char iobuf[((16384 + 325) + (16384 + 85))];
int fd = 0;
int
sock_read(void *ctx, unsigned char *buf, size_t len)
{
 for (;;) {
  ssize_t rlen;
  rlen = mem_recv(ctx, buf, len);
  if (rlen <= 0) {
   if (rlen < 0 && (*__errno_location ()) == 4) {
    continue;
   }
   return -1;
  }
  return (int)rlen;
 }
}
int
sock_write(void *ctx, const unsigned char *buf, size_t len)
{
 for (;;) {
  ssize_t wlen;
  wlen = write(*(int *)ctx, buf, len);
  if (wlen <= 0) {
   if (wlen < 0 && (*__errno_location ()) == 4) {
    continue;
   }
   return -1;
  }
  return (int)wlen;
 }
}
int br_sslio_write_all_wrapper(
   unsigned char *ioc,
   unsigned char *xc,
   unsigned char *sc,
   unsigned char *src,
   unsigned long long len) {
    public_in(__SMACK_value(ioc));
    public_in(__SMACK_value(xc));
    public_in(__SMACK_value(sc));
    public_in(__SMACK_value(src));
    public_in(__SMACK_value(len));
    public_in(__SMACK_values(ioc, 40));
    public_in(__SMACK_values(sc, 3720));
    public_in(__SMACK_values(xc, 3176));
    public_in(__SMACK_values(src, 30));
    br_ssl_client_init_full(sc, xc, TAs, 2);
    br_ssl_engine_set_buffer(&((br_ssl_client_context *)sc)->eng, iobuf, sizeof iobuf, 1);
    br_ssl_client_reset(sc, host, 0);
    br_sslio_init(ioc, &((br_ssl_client_context *)sc)->eng, sock_read, &fd, sock_write, &fd);
    return br_sslio_write_all(ioc, src, len);
}


int main() {
  return 0;
}