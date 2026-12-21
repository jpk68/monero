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

/// @file Utilities for scanning jamtis enotes

/**
 * The "scan process" mentioned in this file is described in Section 8.1 "Enote Scan" of the Jamtis specification:
 *   https://gist.github.com/tevador/8fc1e47ef9bce264a614fad71e335801#81-enote-scan
 */

#pragma once

//local headers
#include "account_secrets.h"
#include "core_types.h"
#include "jamtis_enote_types.h"

//third party headers

//standard headers

//forward declarations


namespace jamtis
{

/**
 * @brief Test whether an enote's view tag matches as either an external or internal enote
 * @param onetime_address Ko
 * @param view_tag vt
 * @param s_sender_receiver_1 s^1_sr = d_fr D_e
 * @param input_context -
 * @param s_find_received s_fr
 * @return true if the enote's view tag matches
 */
bool test_jamtis_view_tags(const helios_point_t &onetime_address,
    const view_tag_t view_tag,
    const x383_pubkey_t &s_sender_receiver_1,
    const input_context_t &input_context,
    const crypto::secret_key &s_find_received);
/**
 * @brief Attempt scan process on coinbase enote
 * @param enote -
 * @param s_sender_receiver_1 s^1_sr = d_fr D_e
 * @param keys -
 * @param[out] sender_extension_g_out k^g_o
 * @param[out] sender_extension_t_out k^t_o
 * @param[out] address_spend_pubkey_out K^j_1
 * @param[out] address_index_out j
 * @return true iff the scan process succeeded
 */
bool try_scan_jamtis_coinbase_enote_receiver(const JamtisCoinbaseEnoteV1 &enote,
    const x383_pubkey_t &s_sender_receiver_1,
    const JamtisViewReceivedKeys &keys,
    helios_secret_key_t &sender_extension_g_out,
    helios_secret_key_t &sender_extension_t_out,
    helios_point_t &address_spend_pubkey_out,
    address_index_t &address_index_out);
/**
 * @brief Attempt scan process on external enote
 * @param enote -
 * @param s_sender_receiver_1 s^1_sr = d_fr D_e
 * @param keys -
 * @param[out] sender_extension_g_out k^g_o
 * @param[out] sender_extension_t_out k^t_o
 * @param[out] address_spend_pubkey_out K^j_1
 * @param[out] address_index_out j
 * @param[out] amount_out a
 * @param[out] amount_blinding_factor_out k_a
 * @return true iff the scan process succeeded
 */
bool try_scan_jamtis_enote_external_receiver(const JamtisEnoteV1 &enote,
    const x383_pubkey_t &s_sender_receiver_1,
    const JamtisViewReceivedKeys &keys,
    helios_secret_key_t &sender_extension_g_out,
    helios_secret_key_t &sender_extension_t_out,
    helios_point_t &address_spend_pubkey_out,
    address_index_t &address_index_out,
    xmr_amount &amount_out,
    helios_secret_key_t &amount_blinding_factor_out);
/**
 * @brief Attempt scan process on internal enote
 * @param enote -
 * @param keys -
 * @param s_view_balance s_vb, or nullptr if unavailable, in which case change enotes cannot be scanned
 * @param[out] sender_extension_g_out k^g_o
 * @param[out] sender_extension_t_out k^t_o
 * @param[out] address_spend_pubkey_out K^j_1
 * @param[out] address_index_out j
 * @param[out] amount_out a
 * @param[out] amount_blinding_factor_out k_a
 * @param[out] enote_type_out enote_type
 * @return true iff the scan process succeeded
 */
bool try_scan_jamtis_enote_internal_receiver(const JamtisEnoteV1 &enote,
    const JamtisViewReceivedKeys &keys,
    const crypto::secret_key *s_view_balance,
    helios_secret_key_t &sender_extension_g_out,
    helios_secret_key_t &sender_extension_t_out,
    helios_point_t &address_spend_pubkey_out,
    address_index_t &address_index_out,
    xmr_amount &amount_out,
    helios_secret_key_t &amount_blinding_factor_out,
    JamtisEnoteType &enote_type_out);

} //namespace jamtis
