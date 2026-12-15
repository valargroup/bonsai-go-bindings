/*
 * The C ABI of the valar-bindings static library. ffi/src/lib.rs documents the
 * conventions that every function follows, and each function's Rust source documents
 * the function.
 *
 * Every function returns VB_OK or a negative code; vb_last_error() then holds the
 * message on the calling thread. Inputs are pointer and length pairs. A list of byte
 * strings is one concatenated buffer and an array of lengths. Variable-size outputs
 * are vb_buffer values that the caller frees with vb_buffer_free. Handles are opaque
 * and safe to share between threads; free each with its _free function.
 *
 * Networks: 0 Mainnet, 1 Testnet, 2 Regtest. Bonsai modes and key profiles: 0 regular,
 * 1 custody (high-volume). Transaction IDs are in internal byte order.
 */
#ifndef VALAR_BINDINGS_H
#define VALAR_BINDINGS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The version of this ABI. A binding refuses a library whose version differs. */
#define VB_ABI_VERSION 1

/* Return codes. */
#define VB_OK 0
#define VB_ERR_INVALID_ARGUMENT (-1)
#define VB_ERR_PANIC (-2)
#define VB_ERR_REFUSED (-3)

/* Sizes. */
#define VB_PUBLIC_KEY_BYTES 40
#define VB_SIGNATURE_BYTES 7812
#define VB_KEY_MATERIAL_BYTES 60

/* A byte buffer that the library allocated. Free it with vb_buffer_free. */
typedef struct {
    uint8_t *ptr;
    size_t len;
} vb_buffer;

/* Handles. */
typedef struct vb_signing_key vb_signing_key;
typedef struct vb_seed vb_seed;
typedef struct vb_policy vb_policy;
typedef struct vb_guardian vb_guardian;
typedef struct vb_prepared vb_prepared;

/* What a key batch holds, without its keys. */
typedef struct {
    uint8_t seed_fingerprint[32];
    uint32_t account;
    uint32_t start;
    uint32_t count;
    uint8_t profile;
} vb_batch_info;

/* What a policy holds. It defines the indices defined_start to defined_end - 1. */
typedef struct {
    uint8_t threshold;
    uint8_t network;
    uint32_t cosigners;
    uint32_t defined_start;
    uint32_t defined_end;
} vb_policy_info;

/* A coin a withdrawal spends: a PQ output paying the policy address at policy_index. */
typedef struct {
    uint8_t txid[32];
    uint64_t value;
    uint32_t output;
    uint32_t policy_index;
} vb_coin;

/* A signature a guardian plans to make. */
typedef struct {
    uint8_t public_key[40];
    uint8_t digest[32];
    uint32_t input;
    uint32_t policy_index;
} vb_planned;

/* Conventions. */
uint32_t vb_abi_version(void);
const char *vb_last_error(void);
void vb_buffer_free(vb_buffer buffer);
int32_t vb_version(vb_buffer *out);

/* Bonsai. */
int32_t vb_bonsai_revision(vb_buffer *out);
int32_t vb_bonsai_key_new(uint8_t mode, uint8_t *material, vb_signing_key **out);
int32_t vb_bonsai_key_public_key(const vb_signing_key *key, uint8_t *out);
int32_t vb_bonsai_key_mode(const vb_signing_key *key, uint8_t *out);
int32_t vb_bonsai_sign(const vb_signing_key *key, const uint8_t *message, size_t message_len,
                       const uint8_t *context, size_t context_len, uint8_t *out);
int32_t vb_bonsai_verify(const uint8_t *public_key, size_t public_key_len,
                         const uint8_t *message, size_t message_len,
                         const uint8_t *context, size_t context_len,
                         const uint8_t *signature, size_t signature_len, uint8_t *out);
int32_t vb_bonsai_is_canonical(const uint8_t *public_key, size_t public_key_len,
                               const uint8_t *message, size_t message_len,
                               const uint8_t *context, size_t context_len,
                               const uint8_t *signature, size_t signature_len,
                               uint8_t *out);
void vb_bonsai_key_free(vb_signing_key *key);

/* Seeds and key batches (ZIP 48 Revision 1, zcash/zips#1579 encodings). */
int32_t vb_seed_import(uint8_t *seed, size_t len, vb_seed **out);
int32_t vb_seed_generate(vb_seed **out);
int32_t vb_seed_export(const vb_seed *seed, vb_buffer *out);
int32_t vb_seed_fingerprint(const vb_seed *seed, uint8_t *out);
int32_t vb_seed_export_batch(const vb_seed *seed, uint8_t network, uint32_t account,
                             uint8_t profile, uint32_t start, uint32_t count,
                             vb_buffer *out);
void vb_seed_free(vb_seed *seed);
int32_t vb_batch_describe(uint8_t network, const uint8_t *batch, size_t len,
                      vb_batch_info *out);

/* Policies. */
int32_t vb_policy_new(uint8_t network, uint8_t threshold, const uint8_t *batches,
                      const size_t *lens, size_t count, vb_policy **out);
int32_t vb_policy_decode(uint8_t network, const uint8_t *policy, size_t len,
                         vb_policy **out);
int32_t vb_policy_encode(const vb_policy *policy, vb_buffer *out);
int32_t vb_policy_hash(const vb_policy *policy, uint8_t *out);
int32_t vb_policy_describe(const vb_policy *policy, vb_policy_info *out);
int32_t vb_policy_batch(const vb_policy *policy, uint32_t cosigner, vb_buffer *out);
int32_t vb_policy_body(const vb_policy *policy, uint32_t index, vb_buffer *out);
int32_t vb_policy_commitment(const vb_policy *policy, uint32_t index, uint8_t *out);
int32_t vb_policy_address(const vb_policy *policy, uint32_t index, vb_buffer *out);
int32_t vb_policy_update(const vb_policy *policy, const uint8_t *batches,
                         const size_t *lens, size_t count, vb_buffer *out);
int32_t vb_policy_apply_update(const vb_policy *policy, const uint8_t *update, size_t len,
                               vb_policy **out);
void vb_policy_free(vb_policy *policy);

/* Guardians: a seed and the policy it accepted. */
int32_t vb_guardian_accept(const vb_seed *seed, const vb_policy *policy,
                           vb_guardian **out);
int32_t vb_guardian_accept_update(const vb_guardian *guardian, const uint8_t *update,
                                  size_t len, vb_guardian **out);
int32_t vb_guardian_policy(const vb_guardian *guardian, vb_policy **out);
int32_t vb_guardian_position(const vb_guardian *guardian, uint32_t *out);
void vb_guardian_free(vb_guardian *guardian);

/* Addresses. */
int32_t vb_address_parse(uint8_t network, const uint8_t *address, size_t len,
                         uint8_t *scheme, uint8_t *commitment);

/* Withdrawals (PCZT v3, ZIP 374). */
int32_t vb_withdrawal_new(const vb_policy *policy, uint32_t target_height,
                          const vb_coin *coins, size_t coin_count,
                          const uint8_t *addresses, const size_t *address_lens,
                          const uint64_t *amounts, size_t payment_count,
                          uint32_t change_index, vb_buffer *out);
int32_t vb_prepare(const vb_guardian *guardian, uint32_t target_height,
                   const uint8_t *pczt, size_t pczt_len, const uint8_t *funding,
                   const size_t *funding_lens, size_t funding_count, vb_prepared **out);
int32_t vb_prepared_review(const vb_prepared *prepared, vb_buffer *out);
int32_t vb_prepared_sign(const vb_prepared *prepared, const vb_planned *approved,
                         size_t approved_count, vb_buffer *out);
void vb_prepared_free(vb_prepared *prepared);
int32_t vb_pczt_combine(uint8_t network, const uint8_t *pczts, const size_t *lens,
                        size_t count, vb_buffer *out);
int32_t vb_pczt_finalize(uint8_t network, uint32_t target_height, const uint8_t *pczt,
                         size_t pczt_len, const uint8_t *funding,
                         const size_t *funding_lens, size_t funding_count,
                         vb_buffer *tx_out, uint8_t *txid_out);

/* Transaction parsing. Writes a JSON description to out. */
int32_t vb_transaction_parse(uint8_t network, uint32_t height, const uint8_t *raw, size_t len,
                             vb_buffer *out);

#ifdef VB_TESTING
/* Test support. Only a library built with the testing feature defines it. */
int32_t vb_testing_funding(uint8_t network, uint32_t target_height, uint32_t nonce,
                           const uint8_t *commitments, const uint64_t *values_ptr,
                           size_t count, vb_buffer *tx_out, uint8_t *txid_out);
#endif

#ifdef __cplusplus
}
#endif

#endif /* VALAR_BINDINGS_H */
