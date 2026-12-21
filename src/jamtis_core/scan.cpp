// Copyright (c) 2025-2026, The Monero Project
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

// Utilities for scanning jamtis enotes

//paired header
#include "scan.h"

//local headers
#include "address_utils.h"
#include "destination.h"
#include "enote_utils.h"

//third party headers

//standard headers

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "jamtis.scan"


namespace jamtis
{
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
static bool try_recover_address(const encrypted_address_tag_t &encrypted_address_tag,
    const shared_secret_span_t s_sender_receiver_1,
    const input_context_t &input_context,
    const helios_point_t &onetime_address,
    const JamtisViewReceivedKeys &keys,
    address_index_t &address_index_out,
    helios_point_t &address_spend_pubkey_out,
    x383_secret_key_t &address_dh_inverse_blinder_out)
{
    // j' = j'_enc XOR m_j'
    const address_tag_t address_tag = decrypt_jamtis_address_tag(encrypted_address_tag,
        s_sender_receiver_1,
        input_context,
        onetime_address);

    // j = BlockDec(s_ct, j')
    address_index_out = decrypt_jamtis_address_index(keys.s_cipher_tag, address_tag);

    // k^j_ab, d^j_ab
    helios_secret_key_t address_spend_blinder;
    make_jamtis_address_blinders(keys.s_generate_address,
        address_index_out,
        keys.spend_pubkey,
        keys.unlockreceived_pubkey,
        keys.findreceived_pubkey,
        address_spend_blinder,
        address_dh_inverse_blinder_out);

    // K^j_1 = k^j_ab K_s
    return try_make_jamtis_address_spend_pubkey(address_spend_blinder, keys.spend_pubkey, address_spend_pubkey_out);
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
static bool try_scan_jamtis_non_coinbase_core(const JamtisEnoteV1 &enote,
    const shared_secret_span_t s_sender_receiver_1,
    const shared_secret_span_t s_sender_receiver_2,
    const input_context_t &input_context,
    const JamtisEnoteType enote_type,
    const helios_point_t &address_spend_pubkey,
    helios_secret_key_t &sender_extension_g_out,
    helios_secret_key_t &sender_extension_t_out,
    xmr_amount &amount_out,
    helios_secret_key_t &amount_blinding_factor_out)
{
    // s^ctx_sr = H_32("..." || s^1_sr || s^2_sr || D_e || input_context || enote_type)
    tools::scrubbed<crypto::hash> s_sender_receiver_ctx;
    make_jamtis_contextualized_sender_receiver_secret(s_sender_receiver_1,
        s_sender_receiver_2,
        enote.enote_ephemeral_pubkey,
        input_context,
        enote_type,
        s_sender_receiver_ctx);

    // a = a_enc XOR m_a, C_a ?= k_a G + a H
    if (!try_get_jamtis_amount(s_sender_receiver_ctx,
            enote.amount_enc,
            enote.onetime_address,
            address_spend_pubkey,
            enote.amount_commitment,
            amount_out,
            amount_blinding_factor_out))
        return false;

    // Ko' = K^j_1 + K^o_ext = K^j_1 + (k^o_g G + k^o_t T)
    helios_point_t nominal_onetime_address;
    if (!try_make_jamtis_onetime_address(address_spend_pubkey,
            s_sender_receiver_ctx,
            enote.amount_commitment,
            nominal_onetime_address))
        return false;

    // Ko' ?= Ko
    if (nominal_onetime_address != enote.onetime_address)
        return false;

    // k^o_g = KeyDeriveW("..g.." || s^ctx_sr || C_a)
    make_jamtis_sender_extension_g(s_sender_receiver_ctx, enote.amount_commitment, sender_extension_g_out);

    // k^o_t = KeyDeriveW("..t.." || s^ctx_sr || C_a)
    make_jamtis_sender_extension_t(s_sender_receiver_ctx, enote.amount_commitment, sender_extension_t_out);

    return true;
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
bool test_jamtis_view_tags(const helios_point_t &onetime_address,
    const view_tag_t view_tag,
    const x383_pubkey_t &s_sender_receiver_1,
    const input_context_t &input_context,
    const crypto::secret_key &s_find_received)
{
    // external: s^1_sr = d_fr D_e, skipped if s^1_sr == 0 (D_e has small order)
    if (s_sender_receiver_1 != x383_pubkey_t{} &&
            test_jamtis_view_tag(to_shared_secret_span(s_sender_receiver_1), input_context, onetime_address, view_tag))
        return true;

    // internal: s^1_sr = s_fr
    return test_jamtis_view_tag(to_shared_secret_span(s_find_received), input_context, onetime_address, view_tag);
}
//-------------------------------------------------------------------------------------------------------------------
bool try_scan_jamtis_coinbase_enote_receiver(const JamtisCoinbaseEnoteV1 &enote,
    const x383_pubkey_t &s_sender_receiver_1,
    const JamtisViewReceivedKeys &keys,
    helios_secret_key_t &sender_extension_g_out,
    helios_secret_key_t &sender_extension_t_out,
    helios_point_t &address_spend_pubkey_out,
    address_index_t &address_index_out)
{
    // if s^1_sr == 0 (D_e has small order), then FAIL
    if (s_sender_receiver_1 == x383_pubkey_t{})
        return false;

    // input_context = "C" || IntToBytes384(block_index)
    const input_context_t input_context = make_jamtis_input_context_coinbase(enote.block_index);

    // vt' ?= vt
    if (!test_jamtis_view_tag(to_shared_secret_span(s_sender_receiver_1),
            input_context,
            enote.onetime_address,
            enote.view_tag))
        return false;

    // j, K^j_1, d^j_ab
    x383_secret_key_t address_dh_inverse_blinder;
    if (!try_recover_address(enote.address_tag_enc,
            to_shared_secret_span(s_sender_receiver_1),
            input_context,
            enote.onetime_address,
            keys,
            address_index_out,
            address_spend_pubkey_out,
            address_dh_inverse_blinder))
        return false;

    // s^2_sr = (d^j_ab / d_ur) D_e
    tools::scrubbed<x383_pubkey_t> s_sender_receiver_2;
    if (!try_make_jamtis_shared_key_2_receiver(address_dh_inverse_blinder,
            keys.d_unlock_received,
            enote.enote_ephemeral_pubkey,
            s_sender_receiver_2))
        return false;

    // s^ctx_sr = H_32("..." || s^1_sr || s^2_sr || D_e || input_context || "payment")
    tools::scrubbed<crypto::hash> s_sender_receiver_ctx;
    make_jamtis_contextualized_sender_receiver_secret(to_shared_secret_span(s_sender_receiver_1),
        to_shared_secret_span(s_sender_receiver_2),
        enote.enote_ephemeral_pubkey,
        input_context,
        JamtisEnoteType::PAYMENT,
        s_sender_receiver_ctx);

    // Ko' = K^j_1 + K^o_ext = K^j_1 + (k^o_g G + k^o_t T)
    helios_point_t nominal_onetime_address;
    if (!try_make_jamtis_onetime_address_coinbase(address_spend_pubkey_out,
            s_sender_receiver_ctx,
            enote.amount,
            nominal_onetime_address))
        return false;

    // Ko' ?= Ko
    if (nominal_onetime_address != enote.onetime_address)
        return false;

    // k^o_g = KeyDeriveW("..g.." || s^ctx_sr || a || K^j_1)
    make_jamtis_sender_extension_g_coinbase(s_sender_receiver_ctx,
        enote.amount,
        address_spend_pubkey_out,
        sender_extension_g_out);

    // k^o_t = KeyDeriveW("..t.." || s^ctx_sr || a || K^j_1)
    make_jamtis_sender_extension_t_coinbase(s_sender_receiver_ctx,
        enote.amount,
        address_spend_pubkey_out,
        sender_extension_t_out);

    return true;
}
//-------------------------------------------------------------------------------------------------------------------
bool try_scan_jamtis_enote_external_receiver(const JamtisEnoteV1 &enote,
    const x383_pubkey_t &s_sender_receiver_1,
    const JamtisViewReceivedKeys &keys,
    helios_secret_key_t &sender_extension_g_out,
    helios_secret_key_t &sender_extension_t_out,
    helios_point_t &address_spend_pubkey_out,
    address_index_t &address_index_out,
    xmr_amount &amount_out,
    helios_secret_key_t &amount_blinding_factor_out)
{
    // if s^1_sr == 0 (D_e has small order), then FAIL
    if (s_sender_receiver_1 == x383_pubkey_t{})
        return false;

    // input_context = "R" || KI_1
    const input_context_t input_context = make_jamtis_input_context(enote.tx_first_key_image);

    // vt' ?= vt
    if (!test_jamtis_view_tag(to_shared_secret_span(s_sender_receiver_1),
            input_context,
            enote.onetime_address,
            enote.view_tag))
        return false;

    // j, K^j_1, d^j_ab
    x383_secret_key_t address_dh_inverse_blinder;
    if (!try_recover_address(enote.address_tag_enc,
            to_shared_secret_span(s_sender_receiver_1),
            input_context,
            enote.onetime_address,
            keys,
            address_index_out,
            address_spend_pubkey_out,
            address_dh_inverse_blinder))
        return false;

    // s^2_sr = (d^j_ab / d_ur) D_e
    tools::scrubbed<x383_pubkey_t> s_sender_receiver_2;
    if (!try_make_jamtis_shared_key_2_receiver(address_dh_inverse_blinder,
            keys.d_unlock_received,
            enote.enote_ephemeral_pubkey,
            s_sender_receiver_2))
        return false;

    // a, k_a, k^o_g, k^o_t
    return try_scan_jamtis_non_coinbase_core(enote,
        to_shared_secret_span(s_sender_receiver_1),
        to_shared_secret_span(s_sender_receiver_2),
        input_context,
        JamtisEnoteType::PAYMENT,
        address_spend_pubkey_out,
        sender_extension_g_out,
        sender_extension_t_out,
        amount_out,
        amount_blinding_factor_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool try_scan_jamtis_enote_internal_receiver(const JamtisEnoteV1 &enote,
    const JamtisViewReceivedKeys &keys,
    const crypto::secret_key *s_view_balance,
    helios_secret_key_t &sender_extension_g_out,
    helios_secret_key_t &sender_extension_t_out,
    helios_point_t &address_spend_pubkey_out,
    address_index_t &address_index_out,
    xmr_amount &amount_out,
    helios_secret_key_t &amount_blinding_factor_out,
    JamtisEnoteType &enote_type_out)
{
    // input_context = "R" || KI_1
    const input_context_t input_context = make_jamtis_input_context(enote.tx_first_key_image);

    // s^1_sr = s_fr
    const shared_secret_span_t s_sender_receiver_1 = to_shared_secret_span(keys.s_find_received);

    // vt' ?= vt
    if (!test_jamtis_view_tag(s_sender_receiver_1, input_context, enote.onetime_address, enote.view_tag))
        return false;

    // j, K^j_1
    x383_secret_key_t dummy_address_dh_inverse_blinder;
    if (!try_recover_address(enote.address_tag_enc,
            s_sender_receiver_1,
            input_context,
            enote.onetime_address,
            keys,
            address_index_out,
            address_spend_pubkey_out,
            dummy_address_dh_inverse_blinder))
        return false;

    // set enote_type <- "payment", s^2_sr = s_vr
    enote_type_out = JamtisEnoteType::PAYMENT;
    if (try_scan_jamtis_non_coinbase_core(enote,
            s_sender_receiver_1,
            to_shared_secret_span(keys.s_view_received),
            input_context,
            enote_type_out,
            address_spend_pubkey_out,
            sender_extension_g_out,
            sender_extension_t_out,
            amount_out,
            amount_blinding_factor_out))
        return true;

    // can't scan change enotes without s_vb
    if (s_view_balance == nullptr)
        return false;

    // set enote_type <- "change", s^2_sr = s_vb
    enote_type_out = JamtisEnoteType::CHANGE;
    return try_scan_jamtis_non_coinbase_core(enote,
        s_sender_receiver_1,
        to_shared_secret_span(*s_view_balance),
        input_context,
        enote_type_out,
        address_spend_pubkey_out,
        sender_extension_g_out,
        sender_extension_t_out,
        amount_out,
        amount_blinding_factor_out);
}
//-------------------------------------------------------------------------------------------------------------------
} //namespace jamtis
