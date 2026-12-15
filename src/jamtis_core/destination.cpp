// Copyright (c) 2024, The Monero Project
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
#include "destination.h"

//local headers
#include "address_utils.h"
#include "crypto/crypto.h"
#include "curve_ops.h"
#include "exceptions.h"
#include "misc_log_ex.h"

//third party headers

//standard headers

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "jamtis.dest"

namespace jamtis
{
//-------------------------------------------------------------------------------------------------------------------
bool operator==(const JamtisDestinationV1 &a, const JamtisDestinationV1 &b)
{
    return a.address_spend_pubkey == b.address_spend_pubkey &&
           a.address_unlock_pubkey == b.address_unlock_pubkey &&
           a.address_find_pubkey  == b.address_find_pubkey &&
           a.address_tag          == b.address_tag;
}
//-------------------------------------------------------------------------------------------------------------------
bool try_make_jamtis_address_spend_pubkey(const helios_scalar_t &address_spend_blinder,
    const helios_point_t &account_spend_pubkey,
    helios_point_t &address_spend_pubkey_out)
{
    // K^j_1 = k^j_ab K_s
    return helios_scalarmult(address_spend_blinder, account_spend_pubkey, address_spend_pubkey_out);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_address_v1(const helios_point_t &account_spend_pubkey,
    const x383_pubkey_t &unlockreceived_pubkey,
    const x383_pubkey_t &findreceived_pubkey,
    const crypto::secret_key &s_generate_address,
    const address_index_t &j,
    JamtisDestinationV1 &destination_out)
{
    // s_ct = H_24("..." || s_ga)
    cipher_tag_secret_t s_cipher_tag;
    make_jamtis_ciphertag_secret(s_generate_address, s_cipher_tag);

    // j' = BlockEnc(s_ct, j)
    destination_out.address_tag = encrypt_jamtis_address_index(s_cipher_tag, j);

    // k^j_ab, d^j_ab
    helios_secret_key_t address_spend_blinder;
    x383_secret_key_t address_dh_inverse_blinder;
    make_jamtis_address_blinders(s_generate_address,
        j,
        account_spend_pubkey,
        unlockreceived_pubkey,
        findreceived_pubkey,
        address_spend_blinder,
        address_dh_inverse_blinder);

    // K^j_1 = k^j_ab K_s
    JAMTIS_CHECK_AND_THROW(try_make_jamtis_address_spend_pubkey(address_spend_blinder,
            account_spend_pubkey,
            destination_out.address_spend_pubkey),
        crypto_function_failed, "make jamtis address: invalid K_s");

    // 1 / d^j_ab
    x383_secret_key_t address_dh_blinder;
    JAMTIS_CHECK_AND_THROW(x383_scalar_invert(address_dh_inverse_blinder, address_dh_blinder),
        crypto_function_failed, "make jamtis address: failed to invert d^j_ab");

    // D^j_2 = (1 / d^j_ab) D_ur
    JAMTIS_CHECK_AND_THROW(x383_scalarmult(address_dh_blinder, unlockreceived_pubkey,
            destination_out.address_unlock_pubkey),
        crypto_function_failed, "make jamtis address: invalid D_ur");

    // D^j_3 = (1 / d^j_ab) D_fr
    JAMTIS_CHECK_AND_THROW(x383_scalarmult(address_dh_blinder, findreceived_pubkey,
            destination_out.address_find_pubkey),
        crypto_function_failed, "make jamtis address: invalid D_fr");
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_address_v1(const JamtisViewReceivedKeys &keys,
    const address_index_t &j,
    JamtisDestinationV1 &destination_out)
{
    make_jamtis_address_v1(keys.spend_pubkey,
        keys.unlockreceived_pubkey,
        keys.findreceived_pubkey,
        keys.s_generate_address,
        j,
        destination_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool try_check_jamtis_address_ownership(const JamtisViewReceivedKeys &keys,
    const JamtisDestinationV1 &destination,
    bool &is_own_out)
{
    // d_fr D^j_2 ?= D^j_3
    x383_pubkey_t nominal_address_find_pubkey;
    JAMTIS_CHECK_AND_THROW(x383_scalarmult(keys.d_find_received,
            destination.address_unlock_pubkey,
            nominal_address_find_pubkey),
        crypto_function_failed, "check jamtis address ownership: d_fr D^j_2 failed");
    const bool find_pubkey_matches = nominal_address_find_pubkey == destination.address_find_pubkey;

    // j = BlockDec(s_ct, j')
    const address_index_t j = decrypt_jamtis_address_index(keys.s_cipher_tag, destination.address_tag);

    // k^j_ab, d^j_ab
    helios_secret_key_t address_spend_blinder;
    x383_secret_key_t address_dh_inverse_blinder;
    make_jamtis_address_blinders(keys.s_generate_address,
        j,
        keys.spend_pubkey,
        keys.unlockreceived_pubkey,
        keys.findreceived_pubkey,
        address_spend_blinder,
        address_dh_inverse_blinder);

    // d^j_ab D^j_2 ?= D_ur
    x383_pubkey_t nominal_unlockreceived_pubkey;
    JAMTIS_CHECK_AND_THROW(x383_scalarmult(address_dh_inverse_blinder,
            destination.address_unlock_pubkey,
            nominal_unlockreceived_pubkey),
        crypto_function_failed, "check jamtis address ownership: d^j_ab D^j_2 failed");
    const bool unlock_pubkey_matches = nominal_unlockreceived_pubkey == keys.unlockreceived_pubkey;

    // k^j_ab K_s ?= K^j_1
    helios_point_t nominal_address_spend_pubkey;
    JAMTIS_CHECK_AND_THROW(try_make_jamtis_address_spend_pubkey(address_spend_blinder,
            keys.spend_pubkey,
            nominal_address_spend_pubkey),
        crypto_function_failed, "check jamtis address ownership: invalid K_s");
    const bool spend_pubkey_matches = nominal_address_spend_pubkey == destination.address_spend_pubkey;

    // all must pass or all must fail
    is_own_out = find_pubkey_matches && unlock_pubkey_matches && spend_pubkey_matches;
    return is_own_out || !(find_pubkey_matches || unlock_pubkey_matches || spend_pubkey_matches);
}
//-------------------------------------------------------------------------------------------------------------------
JamtisDestinationV1 gen_jamtis_address_v1()
{
    return crypto::rand<JamtisDestinationV1>();
}
//-------------------------------------------------------------------------------------------------------------------
} //namespace jamtis
