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

/// @file Utilities for converting payment proposals into Jamtis enotes
/// A 'payment proposal' is a proposal to make an enote sending funds to a Jamtis address.

#pragma once

//local headers
#include "jamtis_enote_types.h"
#include "destination.h"

//third party headers

//standard headers
#include <cstdint>

//forward declarations


namespace jamtis
{


/**
 * @brief Proposal for a normal payment enote to an destination for a specific amount
 */
struct JamtisPaymentProposalV1 final
{
    /// user address
    JamtisDestinationV1 destination;
    /// a
    xmr_amount amount;
    /// enote ephemeral privkey: d_e
    x383_secret_key_t enote_ephemeral_privkey;
};

/**
 * @brief Proposal for an internal enote to one of our own addresses for a specific amount
 */
struct JamtisPaymentProposalSelfSendV1 final
{
    /// one of our own addresses
    JamtisDestinationV1 destination;
    /// a
    xmr_amount amount;

    /// enote_type
    JamtisEnoteType enote_type;
    /// enote ephemeral pubkey D_e
    /// - 2-out tx with one external enote: the D_e of the other enote
    /// - otherwise: d_e B, with a fresh d_e
    x383_pubkey_t enote_ephemeral_pubkey;
};

/**
 * @brief Finalized rerandomizable RingCT enote, and data required to prove range proofs on it
 */
struct RCTOutputEnoteProposal final
{
    JamtisEnoteV1 enote;

    // we need this opening information to make amount range proofs
    xmr_amount amount;
    helios_secret_key_t amount_blinding_factor;
};

/// equality operators
bool operator==(const JamtisPaymentProposalV1 &a, const JamtisPaymentProposalV1 &b);
/// equality operators
bool operator==(const JamtisPaymentProposalSelfSendV1 &a, const JamtisPaymentProposalSelfSendV1 &b);

/**
 * @brief Get normal proposal's enote ephemeral pubkey D_e
 * @param proposal -
 * @return D_e
 */
x383_pubkey_t get_enote_ephemeral_pubkey(const JamtisPaymentProposalV1 &proposal);
/**
 * @brief Convert the jamtis proposal to a coinbase output enote
 * @param proposal -
 * @param block_index index of the coinbase tx's block
 * @param[out] output_enote_out -
 */
void get_coinbase_enote_v1(const JamtisPaymentProposalV1 &proposal,
    const std::uint64_t block_index,
    JamtisCoinbaseEnoteV1 &output_enote_out);
/**
 * @brief Convert the jamtis proposal to an output proposal
 * @param proposal -
 * @param tx_first_key_image -
 * @param[out] output_enote_out -
 */
void get_output_proposal_normal_v1(const JamtisPaymentProposalV1 &proposal,
    const crypto::key_image_384 &tx_first_key_image,
    RCTOutputEnoteProposal &output_enote_out);
/**
 * @brief Convert the jamtis proposal to an output proposal (internal)
 * @param proposal -
 * @param s_view_balance s_vb
 * @param tx_first_key_image -
 * @param[out] output_enote_out -
 */
void get_output_proposal_internal_v1(const JamtisPaymentProposalSelfSendV1 &proposal,
    const crypto::secret_key &s_view_balance,
    const crypto::key_image_384 &tx_first_key_image,
    RCTOutputEnoteProposal &output_enote_out);
/**
 * @brief Generate a random payment proposal
 * @param amount -
 * @return a random proposal
 */
JamtisPaymentProposalV1 gen_jamtis_payment_proposal_v1(const xmr_amount amount);

} //namespace jamtis
