// Copyright (c) 2024-2026, The Monero Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//paired header
#include "enote_utils.h"

//local headers
#include "jamtis_core/core_types.h"
#include "config.h"
#include "crypto/crypto.h"
#include "curve_ops.h"
#include "exceptions.h"
#include "hash_functions.h"
#include "int-util.h"
#include "misc_log_ex.h"
#include "transcript.h"

//third party headers

//standard headers
#include <cstring>

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "jamtis"

namespace jamtis
{
namespace
{
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
/**
 * @brief encrypt and encode 64-bit amount with given encryption XOR mask
 */
static encrypted_amount_t enc_amount(const xmr_amount amount, const encrypted_amount_t &mask)
{
    static_assert(sizeof(xmr_amount) == sizeof(encrypted_amount_t), "");

    // little_endian(amount) XOR H_8(q, Ko)
    encrypted_amount_t amount_LE;
    memcpy_swap64le(amount_LE.bytes, &amount, 1);
    return amount_LE ^ mask;
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
/**
 * @brief decode and decrypt 64-bit amount with given encryption XOR mask
 */
static xmr_amount dec_amount(const encrypted_amount_t &encrypted_amount, const encrypted_amount_t &mask)
{
    static_assert(sizeof(xmr_amount) == sizeof(encrypted_amount_t), "");

    // system_endian(encrypted_amount XOR H_8(q, Ko))
    const encrypted_amount_t decrypted_amount{encrypted_amount ^ mask};
    xmr_amount amount;
    memcpy_swap64le(&amount, &decrypted_amount, 1);
    return amount;
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
/**
 * @brief calculate x G + y T
 */
static helios_point_t scalar_mult_gt(const helios_scalar_t &x, const helios_scalar_t &y)
{
    helios_point_t x_G;
    helios_point_t y_T;
    helios_point_t P;
    JAMTIS_CHECK_AND_THROW(helios_scalarmult_G(x, x_G) && helios_scalarmult_T(y, y_T) && helios_add(x_G, y_T, P),
        crypto_function_failed, "scalar_mult_gt: curve operation failed");
    return P;
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
/**
 * @brief create a coinbase FCMP++ onetime address extension pubkey
 *    K^o_ext = k^o_g G + k^o_t T
 * @param s_sender_receiver_ctx - s^ctx_sr
 * @param amount - a
 * @param address_spend_pubkey - K^j_1
 * @param[out] sender_extension_pubkey_out - K^o_ext
 */
static void make_jamtis_sender_extension_pubkey_coinbase(const crypto::hash &s_sender_receiver_ctx,
    const xmr_amount amount,
    const helios_point_t &address_spend_pubkey,
    helios_point_t &sender_extension_pubkey_out)
{
    // k^o_g = KeyDeriveW("..g.." || s^ctx_sr || a || K^j_1)
    helios_secret_key_t sender_extension_g;
    make_jamtis_sender_extension_g_coinbase(s_sender_receiver_ctx, amount, address_spend_pubkey,
        sender_extension_g);

    // k^o_t = KeyDeriveW("..t.." || s^ctx_sr || a || K^j_1)
    helios_secret_key_t sender_extension_t;
    make_jamtis_sender_extension_t_coinbase(s_sender_receiver_ctx, amount, address_spend_pubkey,
        sender_extension_t);

    // K^o_ext = k^o_g G + k^o_t T
    sender_extension_pubkey_out = scalar_mult_gt(sender_extension_g, sender_extension_t);
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
/**
 * @brief create a non-coinbase FCMP++ onetime address extension pubkey
 *    K^o_ext = k^o_g G + k^o_t T
 * @param s_sender_receiver_ctx - s^ctx_sr
 * @param amount_commitment - C_a
 * @param[out] sender_extension_pubkey_out - K^o_ext
 */
static void make_jamtis_sender_extension_pubkey(const crypto::hash &s_sender_receiver_ctx,
    const amount_commitment_t &amount_commitment,
    helios_point_t &sender_extension_pubkey_out)
{
    // k^o_g = KeyDeriveW("..g.." || s^ctx_sr || C_a)
    helios_secret_key_t sender_extension_g;
    make_jamtis_sender_extension_g(s_sender_receiver_ctx, amount_commitment, sender_extension_g);

    // k^o_t = KeyDeriveW("..t.." || s^ctx_sr || C_a)
    helios_secret_key_t sender_extension_t;
    make_jamtis_sender_extension_t(s_sender_receiver_ctx, amount_commitment, sender_extension_t);

    // K^o_ext = k^o_g G + k^o_t T
    sender_extension_pubkey_out = scalar_mult_gt(sender_extension_g, sender_extension_t);
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
} //anonymous namespace
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
shared_secret_span_t to_shared_secret_span(const x383_pubkey_t &s_sender_receiver)
{
    return {s_sender_receiver.data, sizeof(s_sender_receiver.data)};
}
//-------------------------------------------------------------------------------------------------------------------
shared_secret_span_t to_shared_secret_span(const crypto::secret_key &s_sender_receiver)
{
    return {to_bytes(s_sender_receiver), sizeof(crypto::ec_scalar)};
}
//-------------------------------------------------------------------------------------------------------------------
bool try_make_jamtis_enote_ephemeral_pubkey(const x383_scalar_t &enote_ephemeral_privkey,
    const x383_pubkey_t &address_unlock_pubkey,
    x383_pubkey_t &enote_ephemeral_pubkey_out)
{
    // D_e = d_e D^j_2
    if (!x383_scalarmult(enote_ephemeral_privkey, address_unlock_pubkey, enote_ephemeral_pubkey_out))
        return false;

    // if D_e == 0 (D^j_2 is invalid), then FAIL
    return enote_ephemeral_pubkey_out != x383_pubkey_t{};
}
//-------------------------------------------------------------------------------------------------------------------
bool try_make_jamtis_enote_ephemeral_pubkey_internal(const x383_scalar_t &enote_ephemeral_privkey,
    x383_pubkey_t &enote_ephemeral_pubkey_out)
{
    // D_e = d_e B
    return x383_scalarmult_base(enote_ephemeral_privkey, enote_ephemeral_pubkey_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool try_make_jamtis_shared_keys_sender(const x383_scalar_t &enote_ephemeral_privkey,
    const x383_pubkey_t &address_find_pubkey,
    x383_pubkey_t &s_sender_receiver_1_out,
    x383_pubkey_t &s_sender_receiver_2_out)
{
    // s^1_sr = d_e D^j_3
    if (!x383_scalarmult(enote_ephemeral_privkey, address_find_pubkey, s_sender_receiver_1_out))
        return false;

    // if s^1_sr == 0 (D^j_3 is invalid), then FAIL
    if (s_sender_receiver_1_out == x383_pubkey_t{})
        return false;

    // s^2_sr = d_e B
    return x383_scalarmult_base(enote_ephemeral_privkey, s_sender_receiver_2_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool try_make_jamtis_shared_key_1_receiver(const x383_scalar_t &d_find_received,
    const x383_pubkey_t &enote_ephemeral_pubkey,
    x383_pubkey_t &s_sender_receiver_1_out)
{
    // s^1_sr = d_fr D_e
    if (!x383_scalarmult(d_find_received, enote_ephemeral_pubkey, s_sender_receiver_1_out))
        return false;

    // if s^1_sr == 0 (D_e has small order), then FAIL
    return s_sender_receiver_1_out != x383_pubkey_t{};
}
//-------------------------------------------------------------------------------------------------------------------
bool try_make_jamtis_shared_key_2_receiver(const x383_scalar_t &address_dh_inverse_blinder,
    const x383_scalar_t &d_unlock_received,
    const x383_pubkey_t &enote_ephemeral_pubkey,
    x383_pubkey_t &s_sender_receiver_2_out)
{
    // d^j_ab / d_ur = 8 * (d^j_ab * (8 * d_ur)^-1 mod l)
    x383_secret_key_t dh_scalar;
    if (!x383_scalar_div(address_dh_inverse_blinder, d_unlock_received, dh_scalar))
        return false;

    // s^2_sr = (d^j_ab / d_ur) D_e
    return x383_scalarmult(dh_scalar, enote_ephemeral_pubkey, s_sender_receiver_2_out);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_view_tag(const shared_secret_span_t s_sender_receiver_1,
    const input_context_t &input_context,
    const helios_point_t &onetime_address,
    view_tag_t &view_tag_out)
{
    // vt = H_3("..." || s^1_sr || input_context || Ko)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_VIEW_TAG>(s_sender_receiver_1,
        input_context, onetime_address);
    derive_bytes_3(transcript.data(), transcript.size(), &view_tag_out);
}
//-------------------------------------------------------------------------------------------------------------------
input_context_t make_jamtis_input_context_coinbase(const std::uint64_t block_index)
{
    // input_context = "C" || IntToBytes384(block_index)
    input_context_t input_context{};
    input_context.bytes[0] = JAMTIS_DOMAIN_SEP_INPUT_CONTEXT_COINBASE;
    memcpy_swap64le(input_context.bytes + 1, &block_index, 1);
    return input_context;
}
//-------------------------------------------------------------------------------------------------------------------
input_context_t make_jamtis_input_context(const crypto::key_image_384 &first_rct_key_image)
{
    // input_context = "R" || KI_1
    input_context_t input_context{};
    input_context.bytes[0] = JAMTIS_DOMAIN_SEP_INPUT_CONTEXT_RINGCT;
    memcpy(input_context.bytes + 1, first_rct_key_image.data, sizeof(crypto::key_image_384));
    return input_context;
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_contextualized_sender_receiver_secret(const shared_secret_span_t s_sender_receiver_1,
    const shared_secret_span_t s_sender_receiver_2,
    const x383_pubkey_t &enote_ephemeral_pubkey,
    const input_context_t &input_context,
    const JamtisEnoteType enote_type,
    crypto::hash &s_sender_receiver_ctx_out)
{
    // s^ctx_sr = H_32("..." || s^1_sr || s^2_sr || D_e || input_context || enote_type)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_SENDER_RECEIVER_SECRET>(s_sender_receiver_1,
        s_sender_receiver_2, enote_ephemeral_pubkey, input_context, enote_type);
    derive_bytes_32(transcript.data(), transcript.size(), &s_sender_receiver_ctx_out);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_sender_extension_g_coinbase(const crypto::hash &s_sender_receiver_ctx,
    const xmr_amount amount,
    const helios_point_t &address_spend_pubkey,
    helios_secret_key_t &sender_extension_out)
{
    // k^o_g = KeyDeriveW("..g.." || s^ctx_sr || a || K^j_1)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_ONETIME_EXTENSION_G_COINBASE>(s_sender_receiver_ctx,
        amount, address_spend_pubkey);
    derive_scalar_w(transcript.data(), transcript.size(), to_bytes(sender_extension_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_sender_extension_t_coinbase(const crypto::hash &s_sender_receiver_ctx,
    const xmr_amount amount,
    const helios_point_t &address_spend_pubkey,
    helios_secret_key_t &sender_extension_out)
{
    // k^o_t = KeyDeriveW("..t.." || s^ctx_sr || a || K^j_1)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_ONETIME_EXTENSION_T_COINBASE>(s_sender_receiver_ctx,
        amount, address_spend_pubkey);
    derive_scalar_w(transcript.data(), transcript.size(), to_bytes(sender_extension_out));
}
//-------------------------------------------------------------------------------------------------------------------
bool try_make_jamtis_onetime_address_coinbase(const helios_point_t &address_spend_pubkey,
    const crypto::hash &s_sender_receiver_ctx,
    const xmr_amount amount,
    helios_point_t &onetime_address_out)
{
    // K^o_ext = k^o_g G + k^o_t T
    helios_point_t sender_extension_pubkey;
    make_jamtis_sender_extension_pubkey_coinbase(s_sender_receiver_ctx, amount, address_spend_pubkey,
        sender_extension_pubkey);

    // Ko = K^j_1 + K^o_ext
    return helios_add(address_spend_pubkey, sender_extension_pubkey, onetime_address_out);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_sender_extension_g(const crypto::hash &s_sender_receiver_ctx,
    const amount_commitment_t &amount_commitment,
    helios_secret_key_t &sender_extension_out)
{
    // k^o_g = KeyDeriveW("..g.." || s^ctx_sr || C_a)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_ONETIME_EXTENSION_G>(s_sender_receiver_ctx,
        amount_commitment);
    derive_scalar_w(transcript.data(), transcript.size(), to_bytes(sender_extension_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_sender_extension_t(const crypto::hash &s_sender_receiver_ctx,
    const amount_commitment_t &amount_commitment,
    helios_secret_key_t &sender_extension_out)
{
    // k^o_t = KeyDeriveW("..t.." || s^ctx_sr || C_a)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_ONETIME_EXTENSION_T>(s_sender_receiver_ctx,
        amount_commitment);
    derive_scalar_w(transcript.data(), transcript.size(), to_bytes(sender_extension_out));
}
//-------------------------------------------------------------------------------------------------------------------
bool try_make_jamtis_onetime_address(const helios_point_t &address_spend_pubkey,
    const crypto::hash &s_sender_receiver_ctx,
    const amount_commitment_t &amount_commitment,
    helios_point_t &onetime_address_out)
{
    // K^o_ext = k^o_g G + k^o_t T
    helios_point_t sender_extension_pubkey;
    make_jamtis_sender_extension_pubkey(s_sender_receiver_ctx, amount_commitment, sender_extension_pubkey);

    // Ko = K^j_1 + K^o_ext
    return helios_add(address_spend_pubkey, sender_extension_pubkey, onetime_address_out);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_amount_blinding_factor(const crypto::hash &s_sender_receiver_ctx,
    const xmr_amount amount,
    const helios_point_t &address_spend_pubkey,
    helios_secret_key_t &amount_blinding_factor_out)
{
    // k_a = KeyDeriveW("..." || s^ctx_sr || a || K^j_1)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_AMOUNT_BLINDING_FACTOR>(s_sender_receiver_ctx,
        amount, address_spend_pubkey);
    derive_scalar_w(transcript.data(), transcript.size(), to_bytes(amount_blinding_factor_out));
}
//-------------------------------------------------------------------------------------------------------------------
amount_commitment_t commit_jamtis_amount(const xmr_amount amount, const helios_scalar_t &amount_blinding_factor)
{
    // C_a = k_a G + a H
    amount_commitment_t commitment;
    JAMTIS_CHECK_AND_THROW(helios_commit(amount, amount_blinding_factor, commitment),
        crypto_function_failed, "commit jamtis amount: curve operation failed");
    return commitment;
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_address_tag_encryption_mask(const shared_secret_span_t s_sender_receiver_1,
    const input_context_t &input_context,
    const helios_point_t &onetime_address,
    encrypted_address_tag_t &address_tag_encryption_mask_out)
{
    // m_j' = H_16("..." || s^1_sr || input_context || Ko)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_ENCRYPTION_MASK_ADDRESS_TAG>(s_sender_receiver_1,
        input_context, onetime_address);
    derive_bytes_16(transcript.data(), transcript.size(), &address_tag_encryption_mask_out);
}
//-------------------------------------------------------------------------------------------------------------------
encrypted_address_tag_t encrypt_jamtis_address_tag(const address_tag_t &address_tag,
    const shared_secret_span_t s_sender_receiver_1,
    const input_context_t &input_context,
    const helios_point_t &onetime_address)
{
    // m_j' = H_16("..." || s^1_sr || input_context || Ko)
    encrypted_address_tag_t mask;
    make_jamtis_address_tag_encryption_mask(s_sender_receiver_1, input_context, onetime_address, mask);

    // j'_enc = j' XOR m_j'
    return address_tag ^ mask;
}
//-------------------------------------------------------------------------------------------------------------------
address_tag_t decrypt_jamtis_address_tag(const encrypted_address_tag_t &encrypted_address_tag,
    const shared_secret_span_t s_sender_receiver_1,
    const input_context_t &input_context,
    const helios_point_t &onetime_address)
{
    // m_j' = H_16("..." || s^1_sr || input_context || Ko)
    encrypted_address_tag_t mask;
    make_jamtis_address_tag_encryption_mask(s_sender_receiver_1, input_context, onetime_address, mask);

    // j' = j'_enc XOR m_j'
    return encrypted_address_tag ^ mask;
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_amount_encryption_mask(const crypto::hash &s_sender_receiver_ctx,
    const helios_point_t &onetime_address,
    encrypted_amount_t &amount_encryption_mask_out)
{
    // m_a = H_8("..." || s^ctx_sr || Ko)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_ENCRYPTION_MASK_AMOUNT>(s_sender_receiver_ctx,
        onetime_address);
    derive_bytes_8(transcript.data(), transcript.size(), &amount_encryption_mask_out);
}
//-------------------------------------------------------------------------------------------------------------------
encrypted_amount_t encrypt_jamtis_amount(const xmr_amount amount,
    const crypto::hash &s_sender_receiver_ctx,
    const helios_point_t &onetime_address)
{
    // m_a = H_8("..." || s^ctx_sr || Ko)
    encrypted_amount_t mask;
    make_jamtis_amount_encryption_mask(s_sender_receiver_ctx, onetime_address, mask);

    // a_enc = a XOR m_a  [paying attention to system endianness]
    return enc_amount(amount, mask);
}
//-------------------------------------------------------------------------------------------------------------------
xmr_amount decrypt_jamtis_amount(const encrypted_amount_t encrypted_amount,
    const crypto::hash &s_sender_receiver_ctx,
    const helios_point_t &onetime_address)
{
    // m_a = H_8("..." || s^ctx_sr || Ko)
    encrypted_amount_t mask;
    make_jamtis_amount_encryption_mask(s_sender_receiver_ctx, onetime_address, mask);

    // a = a_enc XOR m_a  [paying attention to system endianness]
    return dec_amount(encrypted_amount, mask);
}
//-------------------------------------------------------------------------------------------------------------------
bool test_jamtis_view_tag(const shared_secret_span_t s_sender_receiver_1,
    const input_context_t input_context,
    const helios_point_t &onetime_address,
    const view_tag_t view_tag)
{
    // vt' = H_3("..." || s^1_sr || input_context || Ko)
    view_tag_t nominal_view_tag;
    make_jamtis_view_tag(s_sender_receiver_1, input_context, onetime_address, nominal_view_tag);

    // vt' ?= vt
    return nominal_view_tag == view_tag;
}
//-------------------------------------------------------------------------------------------------------------------
bool try_recompute_jamtis_amount_commitment(const crypto::hash &s_sender_receiver_ctx,
    const xmr_amount nominal_amount,
    const helios_point_t &nominal_address_spend_pubkey,
    const amount_commitment_t &amount_commitment,
    helios_secret_key_t &amount_blinding_factor_out)
{
    // k_a' = KeyDeriveW("..." || s^ctx_sr || a' || K^j_1')
    make_jamtis_amount_blinding_factor(s_sender_receiver_ctx,
        nominal_amount,
        nominal_address_spend_pubkey,
        amount_blinding_factor_out);

    // C_a' = k_a' G + a' H
    const amount_commitment_t nominal_amount_commitment = commit_jamtis_amount(nominal_amount,
        amount_blinding_factor_out);

    // C_a' ?= C_a
    return nominal_amount_commitment == amount_commitment;
}
//-------------------------------------------------------------------------------------------------------------------
bool try_get_jamtis_amount(const crypto::hash &s_sender_receiver_ctx,
    const encrypted_amount_t &encrypted_amount,
    const helios_point_t &onetime_address,
    const helios_point_t &address_spend_pubkey,
    const amount_commitment_t &amount_commitment,
    xmr_amount &amount_out,
    helios_secret_key_t &amount_blinding_factor_out)
{
    // a' = a_enc XOR m_a
    amount_out = decrypt_jamtis_amount(encrypted_amount, s_sender_receiver_ctx, onetime_address);

    // if C_a ?= k_a' G + a' H, then PASS
    return try_recompute_jamtis_amount_commitment(s_sender_receiver_ctx,
        amount_out,
        address_spend_pubkey,
        amount_commitment,
        amount_blinding_factor_out);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_onetime_privkey_g(const helios_scalar_t &address_spend_blinder,
    const helios_scalar_t &k_generate_image,
    const helios_scalar_t &sender_extension_g,
    helios_secret_key_t &onetime_privkey_g_out)
{
    // k_g = k^j_ab * k_gi + k^o_g
    JAMTIS_CHECK_AND_THROW(helios_scalar_muladd(address_spend_blinder,
            k_generate_image,
            sender_extension_g,
            onetime_privkey_g_out),
        crypto_function_failed, "make jamtis onetime privkey g: curve operation failed");
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_onetime_privkey_t(const helios_scalar_t &address_spend_blinder,
    const helios_scalar_t &k_prove_spend,
    const helios_scalar_t &sender_extension_t,
    helios_secret_key_t &onetime_privkey_t_out)
{
    // k_t = k^j_ab * k_ps + k^o_t
    JAMTIS_CHECK_AND_THROW(helios_scalar_muladd(address_spend_blinder,
            k_prove_spend,
            sender_extension_t,
            onetime_privkey_t_out),
        crypto_function_failed, "make jamtis onetime privkey t: curve operation failed");
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_key_image(const helios_scalar_t &onetime_privkey_g,
    const helios_point_t &onetime_address,
    crypto::key_image_384 &key_image_out)
{
    // H_p("..." || Ko)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_KEY_IMAGE_BASE>(onetime_address);
    helios_point_t key_image_base;
    JAMTIS_CHECK_AND_THROW(helios_hash_to_point(transcript.data(), transcript.size(), key_image_base),
        crypto_function_failed, "make jamtis key image: hash to point failed");

    // Ko^link = k_g H_p("..." || Ko)
    JAMTIS_CHECK_AND_THROW(helios_scalarmult(onetime_privkey_g, key_image_base, key_image_out),
        crypto_function_failed, "make jamtis key image: curve operation failed");
}
//-------------------------------------------------------------------------------------------------------------------
} //namespace jamtis
