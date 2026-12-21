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
#include "address_utils.h"

//local headers
#include "block_cipher.h"
#include "config.h"
#include "hash_functions.h"
#include "transcript.h"

//third party headers

//standard headers

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "jamtis"

namespace jamtis
{
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_address_index_preimage_1(const crypto::secret_key &s_generate_address,
    const address_index_t &j,
    crypto::secret_key &address_index_preimage_1_out)
{
    // s^j_ap1 = H_32("..." || s_ga || j)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_ADDRESS_INDEX_PREIMAGE_1>(s_generate_address, j);
    derive_bytes_32(transcript.data(), transcript.size(), to_bytes(address_index_preimage_1_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_address_index_preimage_2(const crypto::secret_key &address_index_preimage_1,
    const address_index_t &j,
    const helios_point_t &account_spend_pubkey,
    const x383_pubkey_t &unlockreceived_pubkey,
    const x383_pubkey_t &findreceived_pubkey,
    crypto::secret_key &address_index_preimage_2_out)
{
    // s^j_ap2 = H_32("..." || s^j_ap1 || j || K_s || D_ur || D_fr)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_ADDRESS_INDEX_PREIMAGE_2>(address_index_preimage_1,
        j, account_spend_pubkey, unlockreceived_pubkey, findreceived_pubkey);
    derive_bytes_32(transcript.data(), transcript.size(), to_bytes(address_index_preimage_2_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_address_spend_blinder(const crypto::secret_key &address_index_preimage_2,
    const helios_point_t &account_spend_pubkey,
    helios_secret_key_t &address_spend_blinder_out)
{
    // k^j_ab = KeyDeriveW("..." || s^j_ap2 || K_s)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_ADDRESS_SPEND_BLINDER>(address_index_preimage_2,
        account_spend_pubkey);
    derive_scalar_w(transcript.data(), transcript.size(), to_bytes(address_spend_blinder_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_address_dh_inverse_blinder(const crypto::secret_key &address_index_preimage_2,
    const x383_pubkey_t &unlockreceived_pubkey,
    const x383_pubkey_t &findreceived_pubkey,
    x383_secret_key_t &address_dh_inverse_blinder_out)
{
    // d^j_ab = KeyDeriveM("..." || s^j_ap2 || D_ur || D_fr)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_ADDRESS_DH_INVERSE_BLINDER>(address_index_preimage_2,
        unlockreceived_pubkey, findreceived_pubkey);
    derive_scalar_m(transcript.data(), transcript.size(), address_dh_inverse_blinder_out.data);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_address_blinders(const crypto::secret_key &s_generate_address,
    const address_index_t &j,
    const helios_point_t &account_spend_pubkey,
    const x383_pubkey_t &unlockreceived_pubkey,
    const x383_pubkey_t &findreceived_pubkey,
    helios_secret_key_t &address_spend_blinder_out,
    x383_secret_key_t &address_dh_inverse_blinder_out)
{
    // s^j_ap1 = H_32("..." || s_ga || j)
    crypto::secret_key address_index_preimage_1;
    make_jamtis_address_index_preimage_1(s_generate_address, j, address_index_preimage_1);

    // s^j_ap2 = H_32("..." || s^j_ap1 || j || K_s || D_ur || D_fr)
    crypto::secret_key address_index_preimage_2;
    make_jamtis_address_index_preimage_2(address_index_preimage_1,
        j,
        account_spend_pubkey,
        unlockreceived_pubkey,
        findreceived_pubkey,
        address_index_preimage_2);

    // k^j_ab = KeyDeriveW("..." || s^j_ap2 || K_s)
    make_jamtis_address_spend_blinder(address_index_preimage_2, account_spend_pubkey, address_spend_blinder_out);

    // d^j_ab = KeyDeriveM("..." || s^j_ap2 || D_ur || D_fr)
    make_jamtis_address_dh_inverse_blinder(address_index_preimage_2,
        unlockreceived_pubkey,
        findreceived_pubkey,
        address_dh_inverse_blinder_out);
}
//-------------------------------------------------------------------------------------------------------------------
address_tag_t encrypt_jamtis_address_index(const cipher_tag_secret_t &s_cipher_tag, const address_index_t &j)
{
    // j' = BlockEnc(s_ct, j)
    static_assert(sizeof(cipher_tag_secret_raw_t) == BLOCK_CIPHER_KEY_BYTES);
    static_assert(sizeof(address_index_t) == BLOCK_CIPHER_BYTES);
    address_tag_t address_tag;
    block_encrypt(s_cipher_tag.bytes, j.bytes, address_tag.bytes);
    return address_tag;
}
//-------------------------------------------------------------------------------------------------------------------
address_index_t decrypt_jamtis_address_index(const cipher_tag_secret_t &s_cipher_tag, const address_tag_t &address_tag)
{
    // j = BlockDec(s_ct, j')
    address_index_t j;
    block_decrypt(s_cipher_tag.bytes, address_tag.bytes, j.bytes);
    return j;
}
//-------------------------------------------------------------------------------------------------------------------
} //namespace jamtis
