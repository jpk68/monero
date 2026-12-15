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

// Jamtis core types.

#pragma once

//local headers
#include "core_types.h"

//third party headers

//standard headers

//forward declarations


namespace jamtis
{

/**
 * @brief Non-coinbase Jamtis Enote V1
 */
struct JamtisEnoteV1 final
{
    /// K_o
    helios_point_t onetime_address;
    /// C_a
    amount_commitment_t amount_commitment;
    /// a_enc
    encrypted_amount_t amount_enc;
    /// j'_enc
    encrypted_address_tag_t address_tag_enc;
    /// view_tag
    view_tag_t view_tag;
    /// D_e
    x383_pubkey_t enote_ephemeral_pubkey;
    /// L_0
    crypto::key_image_384 tx_first_key_image;
};

/// equality operators
bool operator==(const JamtisEnoteV1 &a, const JamtisEnoteV1 &b);
static inline bool operator!=(const JamtisEnoteV1 &a, const JamtisEnoteV1 &b) { return !(a == b); }

/**
 * @brief Coinbase Jamtis Enote V1
 */
struct JamtisCoinbaseEnoteV1 final
{
    /// K_o
    helios_point_t onetime_address;
    /// a
    xmr_amount amount;
    /// j'_enc
    encrypted_address_tag_t address_tag_enc;
    /// view_tag
    view_tag_t view_tag;
    /// D_e
    x383_pubkey_t enote_ephemeral_pubkey;
    /// block_index
    std::uint64_t block_index;
};

/// equality operators
bool operator==(const JamtisCoinbaseEnoteV1 &a, const JamtisCoinbaseEnoteV1 &b);
static inline bool operator!=(const JamtisCoinbaseEnoteV1 &a, const JamtisCoinbaseEnoteV1 &b) { return !(a == b); }

} //namespace jamtis
