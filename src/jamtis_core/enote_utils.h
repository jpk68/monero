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

/// @file Utilities for making and handling enotes with Jamtis

#pragma once

//local headers
#include "core_types.h"
#include "crypto/crypto.h"
#include "crypto/hash.h"
#include "span.h"

//third party headers

//standard headers
#include <cstdint>

//forward declarations


namespace jamtis
{

/// s^1_sr and s^2_sr: M-383 Diffie-Hellman outputs for external enotes, or 32-byte secrets for internal enotes
using shared_secret_span_t = epee::span<const unsigned char>;
/// view an external shared secret as bytes
shared_secret_span_t to_shared_secret_span(const x383_pubkey_t &s_sender_receiver);
/// view an internal shared secret as bytes
shared_secret_span_t to_shared_secret_span(const crypto::secret_key &s_sender_receiver);

/**
 * @brief Derive enote ephemeral pubkey D_e
 *   D_e = d_e D^j_2
 * @param enote_ephemeral_privkey d_e
 * @param address_unlock_pubkey D^j_2
 * @param[out] enote_ephemeral_pubkey_out D_e
 * @return true on success, false if D_e is zero (D^j_2 is invalid)
 */
bool try_make_jamtis_enote_ephemeral_pubkey(const x383_scalar_t &enote_ephemeral_privkey,
    const x383_pubkey_t &address_unlock_pubkey,
    x383_pubkey_t &enote_ephemeral_pubkey_out);
/**
 * @brief Derive enote ephemeral pubkey D_e for internal enotes that don't share D_e with an external enote
 *   D_e = d_e B
 * @param enote_ephemeral_privkey d_e
 * @param[out] enote_ephemeral_pubkey_out D_e
 * @return true on success, false if the curve backend failed
 */
bool try_make_jamtis_enote_ephemeral_pubkey_internal(const x383_scalar_t &enote_ephemeral_privkey,
    x383_pubkey_t &enote_ephemeral_pubkey_out);
/**
 * @brief Perform the sender-side ECDH exchanges for external Jamtis enotes
 *   s^1_sr = d_e D^j_3
 *   s^2_sr = d_e B
 * @param enote_ephemeral_privkey d_e
 * @param address_find_pubkey D^j_3
 * @param[out] s_sender_receiver_1_out s^1_sr
 * @param[out] s_sender_receiver_2_out s^2_sr
 * @return true on success, false if s^1_sr is zero (D^j_3 is invalid)
 */
bool try_make_jamtis_shared_keys_sender(const x383_scalar_t &enote_ephemeral_privkey,
    const x383_pubkey_t &address_find_pubkey,
    x383_pubkey_t &s_sender_receiver_1_out,
    x383_pubkey_t &s_sender_receiver_2_out);
/**
 * @brief Perform the receiver-side ECDH exchange for finding external Jamtis enotes
 *   s^1_sr = d_fr D_e
 * @param d_find_received d_fr
 * @param enote_ephemeral_pubkey D_e
 * @param[out] s_sender_receiver_1_out s^1_sr
 * @return true on success, false if s^1_sr is zero (D_e has small order)
 */
bool try_make_jamtis_shared_key_1_receiver(const x383_scalar_t &d_find_received,
    const x383_pubkey_t &enote_ephemeral_pubkey,
    x383_pubkey_t &s_sender_receiver_1_out);
/**
 * @brief Perform the receiver-side ECDH exchange for unlocking external Jamtis enotes
 *   s^2_sr = (d^j_ab / d_ur) D_e, where d^j_ab / d_ur = 8 * (d^j_ab * (8 * d_ur)^-1 mod l)
 * @param address_dh_inverse_blinder d^j_ab
 * @param d_unlock_received d_ur
 * @param enote_ephemeral_pubkey D_e
 * @param[out] s_sender_receiver_2_out s^2_sr
 * @return true on success, false if the curve backend failed
 */
bool try_make_jamtis_shared_key_2_receiver(const x383_scalar_t &address_dh_inverse_blinder,
    const x383_scalar_t &d_unlock_received,
    const x383_pubkey_t &enote_ephemeral_pubkey,
    x383_pubkey_t &s_sender_receiver_2_out);
/**
 * @brief Derive view tag, used for optimized identification of enotes
 *   vt = H_3("..." || s^1_sr || input_context || Ko)
 * @param s_sender_receiver_1 s^1_sr
 * @param input_context input_context
 * @param onetime_address Ko
 * @param[out] view_tag_out vt
 */
void make_jamtis_view_tag(const shared_secret_span_t s_sender_receiver_1,
    const input_context_t &input_context,
    const helios_point_t &onetime_address,
    view_tag_t &view_tag_out);
/**
 * @brief Make input context for a sender-receiver secret (coinbase txs)
 *   input_context = "C" || IntToBytes384(block_index)
 * @param block_index block index of the coinbase tx
 * @return input_context
 */
input_context_t make_jamtis_input_context_coinbase(const std::uint64_t block_index);
/**
 * @brief Make input context for a sender-receiver secret (standard RingCT txs)
 *    input_context = "R" || KI_1
 * @param first_rct_key_image KI_1, the first spent RingCT key image in a tx
 * @return input_context
 */
input_context_t make_jamtis_input_context(const crypto::key_image_384 &first_rct_key_image);
/**
 * @brief Derive contextualized sender-receiver secret s^ctx_sr
 *   s^ctx_sr = H_32("..." || s^1_sr || s^2_sr || D_e || input_context || enote_type)
 * @param s_sender_receiver_1 s^1_sr
 * @param s_sender_receiver_2 s^2_sr
 * @param enote_ephemeral_pubkey D_e
 * @param input_context [standard: KI_1] [coinbase: block index]
 * @param enote_type enote_type
 * @param[out] s_sender_receiver_ctx_out s^ctx_sr
 *   - note: this is 'crypto::hash' instead of 'crypto::secret_key' for better performance in multithreaded environments
 */
void make_jamtis_contextualized_sender_receiver_secret(const shared_secret_span_t s_sender_receiver_1,
    const shared_secret_span_t s_sender_receiver_2,
    const x383_pubkey_t &enote_ephemeral_pubkey,
    const input_context_t &input_context,
    const JamtisEnoteType enote_type,
    crypto::hash &s_sender_receiver_ctx_out);
/**
 * @brief Derive extension over G for transforming a receiver's spendkey into a coinbase one-time address
 *   k^o_g = KeyDeriveW("..g.." || s^ctx_sr || a || K^j_1)
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param amount a
 * @param address_spend_pubkey K^j_1
 * @param[out] sender_extension_out k^o_g
 */
void make_jamtis_sender_extension_g_coinbase(const crypto::hash &s_sender_receiver_ctx,
    const xmr_amount amount,
    const helios_point_t &address_spend_pubkey,
    helios_secret_key_t &sender_extension_out);
/**
 * @brief Derive extension over T for transforming a receiver's spendkey into a coinbase one-time address
 *   k^o_t = KeyDeriveW("..t.." || s^ctx_sr || a || K^j_1)
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param amount a
 * @param address_spend_pubkey K^j_1
 * @param[out] sender_extension_out k^o_t
 */
void make_jamtis_sender_extension_t_coinbase(const crypto::hash &s_sender_receiver_ctx,
    const xmr_amount amount,
    const helios_point_t &address_spend_pubkey,
    helios_secret_key_t &sender_extension_out);
/**
 * @brief Derive a FCMP++ coinbase onetime address
 *   Ko = K^j_1 + K^o_ext = K^j_1 + (k^o_g G + k^o_t T)
 * @param address_spend_pubkey K^j_1
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param amount a
 * @param[out] onetime_address_out Ko
 * @return true if address_spend_pubkey is a valid point, false otherwise
 */
bool try_make_jamtis_onetime_address_coinbase(const helios_point_t &address_spend_pubkey,
    const crypto::hash &s_sender_receiver_ctx,
    const xmr_amount amount,
    helios_point_t &onetime_address_out);
/**
 * @brief Derive extension over G for transforming a receiver's spendkey into a non-coinbase one-time address
 *   k^o_g = KeyDeriveW("..g.." || s^ctx_sr || C_a)
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param amount_commitment C_a
 * @param[out] sender_extension_out k^o_g
 */
void make_jamtis_sender_extension_g(const crypto::hash &s_sender_receiver_ctx,
    const amount_commitment_t &amount_commitment,
    helios_secret_key_t &sender_extension_out);
/**
 * @brief Derive extension over T for transforming a receiver's spendkey into a non-coinbase one-time address
 *   k^o_t = KeyDeriveW("..t.." || s^ctx_sr || C_a)
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param amount_commitment C_a
 * @param[out] sender_extension_out k^o_t
 */
void make_jamtis_sender_extension_t(const crypto::hash &s_sender_receiver_ctx,
    const amount_commitment_t &amount_commitment,
    helios_secret_key_t &sender_extension_out);
/**
 * @brief Derive a FCMP++ non-coinbase onetime address
 *   Ko = K^j_1 + K^o_ext = K^j_1 + (k^o_g G + k^o_t T)
 * @param address_spend_pubkey K^j_1
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param amount_commitment C_a
 * @param[out] onetime_address_out Ko
 * @return true if address_spend_pubkey is a valid point, false otherwise
 */
bool try_make_jamtis_onetime_address(const helios_point_t &address_spend_pubkey,
    const crypto::hash &s_sender_receiver_ctx,
    const amount_commitment_t &amount_commitment,
    helios_point_t &onetime_address_out);
/**
 * @brief Derive blinding factor for enote's amount commitment C_a
 *   k_a = KeyDeriveW("..." || s^ctx_sr || a || K^j_1)
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param amount a
 * @param address_spend_pubkey K^j_1
 * @param[out] amount_blinding_factor_out k_a
 */
void make_jamtis_amount_blinding_factor(const crypto::hash &s_sender_receiver_ctx,
    const xmr_amount amount,
    const helios_point_t &address_spend_pubkey,
    helios_secret_key_t &amount_blinding_factor_out);
/**
 * @brief Derive a FCMP++ amount commitment to given amount and blidning factor
 *   C_a = k_a G + a H
 * @param amount a
 * @param amount_blinding_factor k_a
 * @return C_a
 */
amount_commitment_t commit_jamtis_amount(const xmr_amount amount, const helios_scalar_t &amount_blinding_factor);
/**
 * @brief Derive XOR encryption mask for enote's address tag
 *   m_j' = H_16("..." || s^1_sr || input_context || Ko)
 * @param s_sender_receiver_1 s^1_sr
 * @param input_context input_context
 * @param onetime_address Ko
 * @param[out] address_tag_encryption_mask_out m_j'
 */
void make_jamtis_address_tag_encryption_mask(const shared_secret_span_t s_sender_receiver_1,
    const input_context_t &input_context,
    const helios_point_t &onetime_address,
    encrypted_address_tag_t &address_tag_encryption_mask_out);
/**
 * @brief Encrypt an address tag for an enote
 *   j'_enc = j' XOR m_j'
 * @param address_tag j'
 * @param s_sender_receiver_1 s^1_sr
 * @param input_context input_context
 * @param onetime_address Ko
 * @return j'_enc
 */
encrypted_address_tag_t encrypt_jamtis_address_tag(const address_tag_t &address_tag,
    const shared_secret_span_t s_sender_receiver_1,
    const input_context_t &input_context,
    const helios_point_t &onetime_address);
/**
 * @brief Decrypt an address tag from an enote
 *   j' = j'_enc XOR m_j'
 * @param encrypted_address_tag j'_enc
 * @param s_sender_receiver_1 s^1_sr
 * @param input_context input_context
 * @param onetime_address Ko
 * @return j'
 */
address_tag_t decrypt_jamtis_address_tag(const encrypted_address_tag_t &encrypted_address_tag,
    const shared_secret_span_t s_sender_receiver_1,
    const input_context_t &input_context,
    const helios_point_t &onetime_address);
/**
 * @brief Derive XOR encryption mask for enote's amount
 *   m_a = H_8("..." || s^ctx_sr || Ko)
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param onetime_address Ko
 * @param[out] amount_encryption_mask_out m_a
 */
void make_jamtis_amount_encryption_mask(const crypto::hash &s_sender_receiver_ctx,
    const helios_point_t &onetime_address,
    encrypted_amount_t &amount_encryption_mask_out);
/**
 * @brief Encrypt an amount for an enote
 *   a_enc = a XOR m_a
 * @param amount a
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param onetime_address Ko
 * @return a_enc
 */
encrypted_amount_t encrypt_jamtis_amount(const xmr_amount amount,
    const crypto::hash &s_sender_receiver_ctx,
    const helios_point_t &onetime_address);
/**
 * @brief Decrypt an amount from an enote
 *   a = a_enc XOR m_a
 * @param encrypted_amount a_enc
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param onetime_address Ko
 * @return a
 */
xmr_amount decrypt_jamtis_amount(const encrypted_amount_t encrypted_amount,
    const crypto::hash &s_sender_receiver_ctx,
    const helios_point_t &onetime_address);
/**
 * @brief Test jamtis view tag
 * @param s_sender_receiver_1 s^1_sr
 * @param input_context -
 * @param onetime_address Ko
 * @param view_tag vt
 * @return true if successfully recomputed the view tag
 */
bool test_jamtis_view_tag(const shared_secret_span_t s_sender_receiver_1,
    const input_context_t input_context,
    const helios_point_t &onetime_address,
    const view_tag_t view_tag);
/**
 * @brief Test recreating the amount commitment for given amount
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param nominal_amount a'
 * @param nominal_address_spend_pubkey K^j_1'
 * @param amount_commitment C_a
 * @param[out] amount_blinding_factor_out k_a' = KeyDeriveW("..." || s^ctx_sr || a' || K^j_1')
 * @return true if successfully recomputed the amount commitment (C_a ?= k_a' G + a' H)
 */
bool try_recompute_jamtis_amount_commitment(const crypto::hash &s_sender_receiver_ctx,
    const xmr_amount nominal_amount,
    const helios_point_t &nominal_address_spend_pubkey,
    const amount_commitment_t &amount_commitment,
    helios_secret_key_t &amount_blinding_factor_out);
/**
 * @brief Test decrypting the amount and recomputing the amount commitment
 * @param s_sender_receiver_ctx s^ctx_sr
 * @param encrypted_amount a_enc
 * @param onetime_address Ko
 * @param address_spend_pubkey K^j_1
 * @param amount_commitment C_a
 * @param[out] amount_out a' = a_enc XOR m_a
 * @param[out] amount_blinding_factor_out k_a' = KeyDeriveW("..." || s^ctx_sr || a' || K^j_1)
 * @return true if successfully recomputed the amount commitment (C_a ?= k_a' G + a' H)
 */
bool try_get_jamtis_amount(const crypto::hash &s_sender_receiver_ctx,
    const encrypted_amount_t &encrypted_amount,
    const helios_point_t &onetime_address,
    const helios_point_t &address_spend_pubkey,
    const amount_commitment_t &amount_commitment,
    xmr_amount &amount_out,
    helios_secret_key_t &amount_blinding_factor_out);

/**
 * @brief Derive the private key of an enote's onetime address over G
 *   k_g = k^j_ab * k_gi + k^o_g
 * @param address_spend_blinder k^j_ab
 * @param k_generate_image k_gi
 * @param sender_extension_g k^o_g
 * @param[out] onetime_privkey_g_out k_g
 */
void make_jamtis_onetime_privkey_g(const helios_scalar_t &address_spend_blinder,
    const helios_scalar_t &k_generate_image,
    const helios_scalar_t &sender_extension_g,
    helios_secret_key_t &onetime_privkey_g_out);
/**
 * @brief Derive the private key of an enote's onetime address over T
 *   k_t = k^j_ab * k_ps + k^o_t
 * @param address_spend_blinder k^j_ab
 * @param k_prove_spend k_ps
 * @param sender_extension_t k^o_t
 * @param[out] onetime_privkey_t_out k_t
 */
void make_jamtis_onetime_privkey_t(const helios_scalar_t &address_spend_blinder,
    const helios_scalar_t &k_prove_spend,
    const helios_scalar_t &sender_extension_t,
    helios_secret_key_t &onetime_privkey_t_out);
/**
 * @brief Derive the key image of an enote
 *   Ko^link = k_g H_p("..." || Ko)
 * @param onetime_privkey_g k_g
 * @param onetime_address Ko
 * @param[out] key_image_out Ko^link
 */
void make_jamtis_key_image(const helios_scalar_t &onetime_privkey_g,
    const helios_point_t &onetime_address,
    crypto::key_image_384 &key_image_out);

} //namespace jamtis
