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

/// @file Crypto operations for building new key hierarchy addresses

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
 * @brief Derive the first address index preimage
 *   s^j_ap1 = H_32("..." || s_ga || j)
 * @param s_generate_address s_ga
 * @param j address index
 * @param[out] address_index_preimage_1_out s^j_ap1
 */
void make_jamtis_address_index_preimage_1(const crypto::secret_key &s_generate_address,
    const address_index_t &j,
    crypto::secret_key &address_index_preimage_1_out);
/**
 * @brief Derive the second address index primage
 *   s^j_ap2 = H_32("..." || s^j_ap1 || j || K_s || D_ur || D_fr)
 * @param address_index_preimage_1 s^j_ap1
 * @param j address index
 * @param account_spend_pubkey K_s
 * @param unlockreceived_pubkey D_ur
 * @param findreceived_pubkey D_fr
 * @param[out] address_index_preimage_2 s^j_ap2
 */
void make_jamtis_address_index_preimage_2(const crypto::secret_key &address_index_preimage_1,
    const address_index_t &j,
    const helios_point_t &account_spend_pubkey,
    const x383_pubkey_t &unlockreceived_pubkey,
    const x383_pubkey_t &findreceived_pubkey,
    crypto::secret_key &address_index_preimage_2_out);
/**
 * @brief Derive the blinder for an address spend pubkey
 *   k^j_ab = KeyDeriveW("..." || s^j_ap2 || K_s)
 * @param address_index_preimage_2 s^j_ap2
 * @param account_spend_pubkey K_s
 * @param[out] address_spend_blinder_out k^j_ab
 */
void make_jamtis_address_spend_blinder(const crypto::secret_key &address_index_preimage_2,
    const helios_point_t &account_spend_pubkey,
    helios_secret_key_t &address_spend_blinder_out);
/**
 * @brief Derive the inverse blinder for address Diffie-Hellman pubkeys
 *   d^j_ab = KeyDeriveM("..." || s^j_ap2 || D_ur || D_fr)
 * @param address_index_preimage_2 s^j_ap2
 * @param unlockreceived_pubkey D_ur
 * @param findreceived_pubkey D_fr
 * @param[out] address_dh_inverse_blinder_out d^j_ab
 */
void make_jamtis_address_dh_inverse_blinder(const crypto::secret_key &address_index_preimage_2,
    const x383_pubkey_t &unlockreceived_pubkey,
    const x383_pubkey_t &findreceived_pubkey,
    x383_secret_key_t &address_dh_inverse_blinder_out);
/**
 * @brief Derive both address blinders, given the address index
 * @param s_generate_address s_ga
 * @param j address index
 * @param account_spend_pubkey K_s
 * @param unlockreceived_pubkey D_ur
 * @param findreceived_pubkey D_fr
 * @param[out] address_spend_blinder_out k^j_ab
 * @param[out] address_dh_inverse_blinder_out d^j_ab
 */
void make_jamtis_address_blinders(const crypto::secret_key &s_generate_address,
    const address_index_t &j,
    const helios_point_t &account_spend_pubkey,
    const x383_pubkey_t &unlockreceived_pubkey,
    const x383_pubkey_t &findreceived_pubkey,
    helios_secret_key_t &address_spend_blinder_out,
    x383_secret_key_t &address_dh_inverse_blinder_out);
/**
 * @brief Encrypt an address index
 *   j' = BlockEnc(s_ct, j)
 * @param s_cipher_tag s_ct
 * @param j address index
 * @return j'
 */
address_tag_t encrypt_jamtis_address_index(const cipher_tag_secret_t &s_cipher_tag, const address_index_t &j);
/**
 * @brief Decrypt an address tag
 *   j = BlockDec(s_ct, j')
 * @param s_cipher_tag s_ct
 * @param address_tag j'
 * @return j
 */
address_index_t decrypt_jamtis_address_index(const cipher_tag_secret_t &s_cipher_tag, const address_tag_t &address_tag);

} //namespace jamtis
