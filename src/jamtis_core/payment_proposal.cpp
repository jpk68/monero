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
#include "payment_proposal.h"

//local headers
#include "account_secrets.h"
#include "enote_utils.h"
#include "exceptions.h"
#include "hash_functions.h"
#include "misc_log_ex.h"

//third party headers

//standard headers
#include <cstring>


#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "jamtis.pp"

namespace jamtis
{
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
static void get_normal_proposal_ecdh_parts(const JamtisPaymentProposalV1 &proposal,
    x383_pubkey_t &enote_ephemeral_pubkey_out,
    x383_pubkey_t &s_sender_receiver_1_out,
    x383_pubkey_t &s_sender_receiver_2_out)
{
    // 1. D_e = d_e D^j_2
    enote_ephemeral_pubkey_out = get_enote_ephemeral_pubkey(proposal);

    // 2. s^1_sr = d_e D^j_3, s^2_sr = d_e B
    JAMTIS_CHECK_AND_THROW(try_make_jamtis_shared_keys_sender(proposal.enote_ephemeral_privkey,
            proposal.destination.address_find_pubkey,
            s_sender_receiver_1_out,
            s_sender_receiver_2_out),
        invalid_point, "could not perform ECDH: address find pubkey D^j_3 invalid");
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
static void get_output_proposal_parts(const shared_secret_span_t s_sender_receiver_1,
    const shared_secret_span_t s_sender_receiver_2,
    const JamtisDestinationV1 &destination,
    const xmr_amount amount,
    const JamtisEnoteType enote_type,
    const x383_pubkey_t &enote_ephemeral_pubkey,
    const input_context_t &input_context,
    helios_secret_key_t &amount_blinding_factor_out,
    amount_commitment_t &amount_commitment_out,
    helios_point_t &onetime_address_out,
    encrypted_amount_t &encrypted_amount_out,
    encrypted_address_tag_t &encrypted_address_tag_out,
    view_tag_t &view_tag_out)
{
    // 1. s^ctx_sr = H_32("..." || s^1_sr || s^2_sr || D_e || input_context || enote_type)
    tools::scrubbed<crypto::hash> s_sender_receiver_ctx;
    make_jamtis_contextualized_sender_receiver_secret(s_sender_receiver_1,
        s_sender_receiver_2,
        enote_ephemeral_pubkey,
        input_context,
        enote_type,
        s_sender_receiver_ctx);

    // 2. k_a = KeyDeriveW("..." || s^ctx_sr || a || K^j_1)
    make_jamtis_amount_blinding_factor(s_sender_receiver_ctx,
        amount,
        destination.address_spend_pubkey,
        amount_blinding_factor_out);

    // 3. C_a = k_a G + a H
    amount_commitment_out = commit_jamtis_amount(amount, amount_blinding_factor_out);

    // 4. Ko = K^j_1 + K^o_ext = K^j_1 + (k^o_g G + k^o_t T)
    JAMTIS_CHECK_AND_THROW(try_make_jamtis_onetime_address(destination.address_spend_pubkey,
            s_sender_receiver_ctx,
            amount_commitment_out,
            onetime_address_out),
        invalid_point, "could not make onetime address: address spend pubkey K^j_1 invalid");

    // 5. a_enc = a XOR m_a
    encrypted_amount_out = encrypt_jamtis_amount(amount,
        s_sender_receiver_ctx,
        onetime_address_out);

    // 6. j'_enc = j' XOR m_j'
    encrypted_address_tag_out = encrypt_jamtis_address_tag(destination.address_tag,
        s_sender_receiver_1,
        input_context,
        onetime_address_out);

    // 7. vt = H_3("..." || s^1_sr || input_context || Ko)
    make_jamtis_view_tag(s_sender_receiver_1, input_context, onetime_address_out, view_tag_out);
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
bool operator==(const JamtisPaymentProposalV1 &a, const JamtisPaymentProposalV1 &b)
{
    return a.destination == b.destination &&
           a.amount      == b.amount &&
           memcmp(a.enote_ephemeral_privkey.data, b.enote_ephemeral_privkey.data, X383_BYTES) == 0;
}
//-------------------------------------------------------------------------------------------------------------------
bool operator==(const JamtisPaymentProposalSelfSendV1 &a, const JamtisPaymentProposalSelfSendV1 &b)
{
    return a.destination                      == b.destination &&
           a.amount                           == b.amount &&
           a.enote_type                       == b.enote_type &&
           a.enote_ephemeral_pubkey           == b.enote_ephemeral_pubkey;
}
//-------------------------------------------------------------------------------------------------------------------
x383_pubkey_t get_enote_ephemeral_pubkey(const JamtisPaymentProposalV1 &proposal)
{
    // D_e = d_e D^j_2
    x383_pubkey_t enote_ephemeral_pubkey;
    JAMTIS_CHECK_AND_THROW(try_make_jamtis_enote_ephemeral_pubkey(proposal.enote_ephemeral_privkey,
            proposal.destination.address_unlock_pubkey,
            enote_ephemeral_pubkey),
        invalid_point, "could not make enote ephemeral pubkey: address unlock pubkey D^j_2 invalid");
    return enote_ephemeral_pubkey;
}
//-------------------------------------------------------------------------------------------------------------------
void get_coinbase_enote_v1(const JamtisPaymentProposalV1 &proposal,
    const std::uint64_t block_index,
    JamtisCoinbaseEnoteV1 &output_enote_out)
{
    // 1. coinbase input context
    const input_context_t input_context = make_jamtis_input_context_coinbase(block_index);

    // 2. make D_e and do external ECDH
    tools::scrubbed<x383_pubkey_t> s_sender_receiver_1;
    tools::scrubbed<x383_pubkey_t> s_sender_receiver_2;
    get_normal_proposal_ecdh_parts(proposal,
        output_enote_out.enote_ephemeral_pubkey,
        s_sender_receiver_1,
        s_sender_receiver_2);

    // 3. s^ctx_sr = H_32("..." || s^1_sr || s^2_sr || D_e || input_context || "payment")
    tools::scrubbed<crypto::hash> s_sender_receiver_ctx;
    make_jamtis_contextualized_sender_receiver_secret(to_shared_secret_span(s_sender_receiver_1),
        to_shared_secret_span(s_sender_receiver_2),
        output_enote_out.enote_ephemeral_pubkey,
        input_context,
        JamtisEnoteType::PAYMENT,
        s_sender_receiver_ctx);

    // 4. Ko = K^j_1 + K^o_ext = K^j_1 + (k^o_g G + k^o_t T)
    JAMTIS_CHECK_AND_THROW(try_make_jamtis_onetime_address_coinbase(proposal.destination.address_spend_pubkey,
            s_sender_receiver_ctx,
            proposal.amount,
            output_enote_out.onetime_address),
        invalid_point, "could not make onetime address: address spend pubkey K^j_1 invalid");

    // 5. j'_enc = j' XOR m_j'
    output_enote_out.address_tag_enc = encrypt_jamtis_address_tag(proposal.destination.address_tag,
        to_shared_secret_span(s_sender_receiver_1),
        input_context,
        output_enote_out.onetime_address);

    // 6. vt = H_3("..." || s^1_sr || input_context || Ko)
    make_jamtis_view_tag(to_shared_secret_span(s_sender_receiver_1),
        input_context,
        output_enote_out.onetime_address,
        output_enote_out.view_tag);

    // 7. save the amount and block index
    output_enote_out.amount = proposal.amount;
    output_enote_out.block_index = block_index;
}
//-------------------------------------------------------------------------------------------------------------------
void get_output_proposal_normal_v1(const JamtisPaymentProposalV1 &proposal,
    const crypto::key_image_384 &tx_first_key_image,
    RCTOutputEnoteProposal &output_enote_out)
{
    // 1. input context: input_context = "R" || KI_1
    const input_context_t input_context = make_jamtis_input_context(tx_first_key_image);

    // 2. make D_e and do external ECDH
    tools::scrubbed<x383_pubkey_t> s_sender_receiver_1;
    tools::scrubbed<x383_pubkey_t> s_sender_receiver_2;
    get_normal_proposal_ecdh_parts(proposal,
        output_enote_out.enote.enote_ephemeral_pubkey,
        s_sender_receiver_1,
        s_sender_receiver_2);

    // 3. build the output enote address pieces
    get_output_proposal_parts(to_shared_secret_span(s_sender_receiver_1),
        to_shared_secret_span(s_sender_receiver_2),
        proposal.destination,
        proposal.amount,
        JamtisEnoteType::PAYMENT,
        output_enote_out.enote.enote_ephemeral_pubkey,
        input_context,
        output_enote_out.amount_blinding_factor,
        output_enote_out.enote.amount_commitment,
        output_enote_out.enote.onetime_address,
        output_enote_out.enote.amount_enc,
        output_enote_out.enote.address_tag_enc,
        output_enote_out.enote.view_tag);

    // 4. save the amount and first key image
    output_enote_out.amount                   = proposal.amount;
    output_enote_out.enote.tx_first_key_image = tx_first_key_image;
}
//-------------------------------------------------------------------------------------------------------------------
void get_output_proposal_internal_v1(const JamtisPaymentProposalSelfSendV1 &proposal,
    const crypto::secret_key &s_view_balance,
    const crypto::key_image_384 &tx_first_key_image,
    RCTOutputEnoteProposal &output_enote_out)
{
    // 1. input context: input_context = "R" || KI_1
    const input_context_t input_context = make_jamtis_input_context(tx_first_key_image);

    // 2. s_vr = H_32("..." || s_vb), s_fr = H_32("..." || s_vr)
    crypto::secret_key s_view_received;
    crypto::secret_key s_find_received;
    make_jamtis_viewreceived_secret(s_view_balance, s_view_received);
    make_jamtis_findreceived_secret(s_view_received, s_find_received);

    // 3. s^1_sr = s_fr
    //    [change]  s^2_sr = s_vb
    //    [payment] s^2_sr = s_vr
    const crypto::secret_key &s_sender_receiver_2 = proposal.enote_type == JamtisEnoteType::CHANGE
        ? s_view_balance
        : s_view_received;

    // 4. build the output enote address pieces
    get_output_proposal_parts(to_shared_secret_span(s_find_received),
        to_shared_secret_span(s_sender_receiver_2),
        proposal.destination,
        proposal.amount,
        proposal.enote_type,
        proposal.enote_ephemeral_pubkey,
        input_context,
        output_enote_out.amount_blinding_factor,
        output_enote_out.enote.amount_commitment,
        output_enote_out.enote.onetime_address,
        output_enote_out.enote.amount_enc,
        output_enote_out.enote.address_tag_enc,
        output_enote_out.enote.view_tag);

    // 5. save the amount, D_e, and first key image
    output_enote_out.amount                       = proposal.amount;
    output_enote_out.enote.enote_ephemeral_pubkey = proposal.enote_ephemeral_pubkey;
    output_enote_out.enote.tx_first_key_image     = tx_first_key_image;
}
//-------------------------------------------------------------------------------------------------------------------
JamtisPaymentProposalV1 gen_jamtis_payment_proposal_v1(const xmr_amount amount)
{
    JamtisPaymentProposalV1 proposal{gen_jamtis_address_v1(), amount, {}};
    gen_scalar_m(proposal.enote_ephemeral_privkey);
    return proposal;
}
//-------------------------------------------------------------------------------------------------------------------
} //namespace jamtis
