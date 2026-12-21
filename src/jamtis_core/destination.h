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

/// @file Utilties for deriving new key hierarchy addresses of all types

#pragma once

//local headers
#include "account_secrets.h"
#include "core_types.h"
#include "crypto/crypto.h"

//third party headers

//standard headers

//forward declarations


namespace jamtis
{

/**
 * @brief Represents any public Jamtis-compatible address
 */
struct JamtisDestinationV1 final
{
    /// K^j_1 = k^j_ab K_s
    helios_point_t address_spend_pubkey;
    /// D^j_2 = (1 / d^j_ab) D_ur
    x383_pubkey_t address_unlock_pubkey;
    /// D^j_3 = (1 / d^j_ab) D_fr
    x383_pubkey_t address_find_pubkey;
    /// j'
    address_tag_t address_tag;
};

/// equality operators
bool operator==(const JamtisDestinationV1 &a, const JamtisDestinationV1 &b);
static inline bool operator!=(const JamtisDestinationV1 &a, const JamtisDestinationV1 &b) { return !(a == b); }

/**
 * @brief Make an address spend pubkey
 *   K^j_1 = k^j_ab K_s
 * @param address_spend_blinder k^j_ab
 * @param account_spend_pubkey K_s
 * @param[out] address_spend_pubkey_out K^j_1
 * @return true on success, false on failure (K_s was invalid)
 */
bool try_make_jamtis_address_spend_pubkey(const helios_scalar_t &address_spend_blinder,
    const helios_point_t &account_spend_pubkey,
    helios_point_t &address_spend_pubkey_out);
/**
 * @brief Derive an address, given the address index
 * @param account_spend_pubkey - K_s
 * @param unlockreceived_pubkey - D_ur
 * @param findreceived_pubkey - D_fr
 * @param s_generate_address - s_ga
 * @param j address index
 * @param[out] destination_out address
 */
void make_jamtis_address_v1(const helios_point_t &account_spend_pubkey,
    const x383_pubkey_t &unlockreceived_pubkey,
    const x383_pubkey_t &findreceived_pubkey,
    const crypto::secret_key &s_generate_address,
    const address_index_t &j,
    JamtisDestinationV1 &destination_out);
/**
 * @brief Derive an address, given ViewReceived keys and the address index
 * @param keys -
 * @param j address index
 * @param[out] destination_out address
 */
void make_jamtis_address_v1(const JamtisViewReceivedKeys &keys,
    const address_index_t &j,
    JamtisDestinationV1 &destination_out);
/**
 * @brief Check whether an address belongs to our wallet, for deciding whether to send an internal enote
 *   d_fr D^j_2 ?= D^j_3, d^j_ab D^j_2 ?= D_ur, k^j_ab K_s ?= K^j_1, for j = BlockDec(s_ct, j')
 * @param keys -
 * @param destination -
 * @param[out] is_own_out true if all three checks pass
 * @return false if only some of the checks pass (the address is corrupted)
 */
bool try_check_jamtis_address_ownership(const JamtisViewReceivedKeys &keys,
    const JamtisDestinationV1 &destination,
    bool &is_own_out);
/**
 * @brief Generate a random address
 */
JamtisDestinationV1 gen_jamtis_address_v1();

} //namespace jamtis
