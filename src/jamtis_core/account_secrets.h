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

/// @file Utilities for deriving new key hierarchy account components: privkeys, secrets, and pubkeys

#pragma once

//local headers
#include "core_types.h"
#include "crypto/crypto.h"

//third party headers

//standard headers

//forward declarations


namespace jamtis
{

/**
 * @brief Derive prove-spend key, for signing input proofs to spend enotes
 *   k_ps = KeyDeriveW("..." || s_m)
 * @param s_master s_m
 * @param[out] k_prove_spend_out k_ps
 */
void make_jamtis_provespend_key(const crypto::secret_key &s_master,
    helios_secret_key_t &k_prove_spend_out);
/**
 * @brief Derive partial spend pubkey, for deriving the generate-image key
 *   K_ps = k_ps T
 * @param k_prove_spend k_ps
 * @param[out] partial_spend_pubkey_out K_ps
 */
void make_jamtis_partial_spend_pubkey(const helios_scalar_t &k_prove_spend,
    helios_point_t &partial_spend_pubkey_out);
/**
 * @brief Derive view-balance secret, for viewing all balance information
 *   s_vb = H_32("..." || s_m)
 * @param s_master s_m
 * @param[out] s_view_balance_out s_vb
 */
void make_jamtis_viewbalance_secret(const crypto::secret_key &s_master,
    crypto::secret_key &s_view_balance_out);
/**
 * @brief Derive generate-image key preimage, for deriving the generate-image key
 *   s_gp = H_32("..." || s_vb)
 * @param s_view_balance s_vb
 * @param[out] s_generate_image_preimage_out s_gp
 */
void make_jamtis_generateimage_preimage(const crypto::secret_key &s_view_balance,
    crypto::secret_key &s_generate_image_preimage_out);
/**
 * @brief Derive generate-image key, for identifying enote spends
 *   k_gi = KeyDeriveW("..." || s_gp || K_ps)
 * @param s_generate_image_preimage s_gp
 * @param partial_spend_pubkey K_ps
 * @param[out] k_generate_image_out k_gi
 */
void make_jamtis_generateimage_key(const crypto::secret_key &s_generate_image_preimage,
    const helios_point_t &partial_spend_pubkey,
    helios_secret_key_t &k_generate_image_out);
/**
 * @brief Derive view-received secret, for finding and decoding received external enotes
 *   s_vr = H_32("..." || s_vb)
 * @param s_view_balance s_vb
 * @param[out] s_view_received_out s_vr
 */
void make_jamtis_viewreceived_secret(const crypto::secret_key &s_view_balance,
    crypto::secret_key &s_view_received_out);
/**
 * @brief Derive unlock-received key, for deriving sender-receiver secrets
 *   d_ur = KeyDeriveM("..." || s_vr)
 * @param s_view_received s_vr
 * @param[out] d_unlock_received_out d_ur
 */
void make_jamtis_unlockreceived_key(const crypto::secret_key &s_view_received,
    x383_secret_key_t &d_unlock_received_out);
/**
 * @brief Derive find-received secret, for identifying internal enotes with view tags
 *   s_fr = H_32("..." || s_vr)
 * @param s_view_received s_vr
 * @param[out] s_find_received_out s_fr
 */
void make_jamtis_findreceived_secret(const crypto::secret_key &s_view_received,
    crypto::secret_key &s_find_received_out);
/**
 * @brief Derive find-received key, for identifying external enotes with view tags
 *   d_fr = KeyDeriveM("..." || s_fr)
 * @param s_find_received s_fr
 * @param[out] d_find_received_out d_fr
 */
void make_jamtis_findreceived_key(const crypto::secret_key &s_find_received,
    x383_secret_key_t &d_find_received_out);
/**
 * @brief Derive generate-address secret, for generating addresses
 *   s_ga = H_32("..." || s_vr)
 * @param s_view_received - s_vr
 * @param[out] s_generate_address_out - s_ga
 */
void make_jamtis_generateaddress_secret(const crypto::secret_key &s_view_received,
    crypto::secret_key &s_generate_address_out);
/**
 * @brief Derive cipher-tag secret, for encrypting address indices
 *   s_ct = H_24("..." || s_ga)
 * @param s_generate_address s_ga
 * @param[out] s_cipher_tag_out s_ct
 */
void make_jamtis_ciphertag_secret(const crypto::secret_key &s_generate_address,
    cipher_tag_secret_t &s_cipher_tag_out);
/**
 * @brief Derive base public spendkey for rerandomizable RingCT
 *   K_s = k_gi G + K_ps
 * @param k_generate_image k_gi
 * @param partial_spend_pubkey K_ps
 * @param[out] spend_pubkey_out K_s
 */
void make_jamtis_spend_pubkey(const helios_scalar_t &k_generate_image,
    const helios_point_t &partial_spend_pubkey,
    helios_point_t &spend_pubkey_out);
/**
 * @brief Derive public unlock-received key
 *   D_ur = d_ur B
 * @param d_unlock_received d_ur
 * @param[out] unlockreceived_pubkey_out D_ur
 */
void make_jamtis_unlockreceived_pubkey(const x383_scalar_t &d_unlock_received,
    x383_pubkey_t &unlockreceived_pubkey_out);
/**
 * @brief Derive public find-received key
 *   D_fr = d_fr D_ur
 * @param d_find_received d_fr
 * @param unlockreceived_pubkey D_ur
 * @param[out] findreceived_pubkey_out D_fr
 */
void make_jamtis_findreceived_pubkey(const x383_scalar_t &d_find_received,
    const x383_pubkey_t &unlockreceived_pubkey,
    x383_pubkey_t &findreceived_pubkey_out);

/**
 * @brief Keys held by a ViewReceived wallet: s_vr and K_s, plus everything derived from them
 */
struct JamtisViewReceivedKeys final
{
    /// s_vr
    crypto::secret_key s_view_received;
    /// d_ur
    x383_secret_key_t d_unlock_received;
    /// s_fr
    crypto::secret_key s_find_received;
    /// d_fr
    x383_secret_key_t d_find_received;
    /// s_ga
    crypto::secret_key s_generate_address;
    /// s_ct
    cipher_tag_secret_t s_cipher_tag;
    /// K_s
    helios_point_t spend_pubkey;
    /// D_ur
    x383_pubkey_t unlockreceived_pubkey;
    /// D_fr
    x383_pubkey_t findreceived_pubkey;
};

/**
 * @brief Keys held by a ViewAll wallet: s_vb and K_ps, plus everything derived from them
 */
struct JamtisViewAllKeys final
{
    /// s_vb
    crypto::secret_key s_view_balance;
    /// s_gp
    crypto::secret_key s_generate_image_preimage;
    /// k_gi
    helios_secret_key_t k_generate_image;
    /// K_ps
    helios_point_t partial_spend_pubkey;
    /// keys derived from s_vr
    JamtisViewReceivedKeys view_received;
};

/**
 * @brief Derive all ViewReceived keys
 * @param s_view_received s_vr
 * @param spend_pubkey K_s
 * @param[out] keys_out -
 */
void make_jamtis_view_received_keys(const crypto::secret_key &s_view_received,
    const helios_point_t &spend_pubkey,
    JamtisViewReceivedKeys &keys_out);
/**
 * @brief Derive all ViewAll keys
 * @param s_view_balance s_vb
 * @param partial_spend_pubkey K_ps
 * @param[out] keys_out -
 */
void make_jamtis_view_all_keys(const crypto::secret_key &s_view_balance,
    const helios_point_t &partial_spend_pubkey,
    JamtisViewAllKeys &keys_out);
/**
 * @brief Derive the prove-spend key and all ViewAll keys from the master secret
 * @param s_master s_m
 * @param[out] k_prove_spend_out k_ps
 * @param[out] keys_out -
 */
void make_jamtis_keys_from_master(const crypto::secret_key &s_master,
    helios_secret_key_t &k_prove_spend_out,
    JamtisViewAllKeys &keys_out);

} //namespace jamtis
