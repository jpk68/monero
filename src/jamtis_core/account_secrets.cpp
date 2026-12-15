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
#include "account_secrets.h"

//local headers
#include "config.h"
#include "curve_ops.h"
#include "exceptions.h"
#include "hash_functions.h"
#include "misc_log_ex.h"
#include "transcript.h"

//third party headers

//standard headers

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "jamtis"

namespace jamtis
{
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_provespend_key(const crypto::secret_key &s_master,
    helios_secret_key_t &k_prove_spend_out)
{
    // k_ps = KeyDeriveW("..." || s_m)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_PROVE_SPEND_KEY>(s_master);
    derive_scalar_w(transcript.data(), transcript.size(), to_bytes(k_prove_spend_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_partial_spend_pubkey(const helios_scalar_t &k_prove_spend,
    helios_point_t &partial_spend_pubkey_out)
{
    // K_ps = k_ps T
    JAMTIS_CHECK_AND_THROW(helios_scalarmult_T(k_prove_spend, partial_spend_pubkey_out),
        crypto_function_failed, "make jamtis partial spend pubkey: k_ps T failed");
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_viewbalance_secret(const crypto::secret_key &s_master,
    crypto::secret_key &s_view_balance_out)
{
    // s_vb = H_32("..." || s_m)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_VIEW_BALANCE_SECRET>(s_master);
    derive_bytes_32(transcript.data(), transcript.size(), to_bytes(s_view_balance_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_generateimage_preimage(const crypto::secret_key &s_view_balance,
    crypto::secret_key &s_generate_image_preimage_out)
{
    // s_gp = H_32("..." || s_vb)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_GENERATE_IMAGE_PREIMAGE>(s_view_balance);
    derive_bytes_32(transcript.data(), transcript.size(), to_bytes(s_generate_image_preimage_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_generateimage_key(const crypto::secret_key &s_generate_image_preimage,
    const helios_point_t &partial_spend_pubkey,
    helios_secret_key_t &k_generate_image_out)
{
    // k_gi = KeyDeriveW("..." || s_gp || K_ps)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_GENERATE_IMAGE_KEY>(s_generate_image_preimage,
        partial_spend_pubkey);
    derive_scalar_w(transcript.data(), transcript.size(), to_bytes(k_generate_image_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_viewreceived_secret(const crypto::secret_key &s_view_balance,
    crypto::secret_key &s_view_received_out)
{
    // s_vr = H_32("..." || s_vb)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_VIEW_RECEIVED_SECRET>(s_view_balance);
    derive_bytes_32(transcript.data(), transcript.size(), to_bytes(s_view_received_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_unlockreceived_key(const crypto::secret_key &s_view_received,
    x383_secret_key_t &d_unlock_received_out)
{
    // d_ur = KeyDeriveM("..." || s_vr)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_UNLOCK_RECEIVED_KEY>(s_view_received);
    derive_scalar_m(transcript.data(), transcript.size(), d_unlock_received_out.data);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_findreceived_secret(const crypto::secret_key &s_view_received,
    crypto::secret_key &s_find_received_out)
{
    // s_fr = H_32("..." || s_vr)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_FIND_RECEIVED_SECRET>(s_view_received);
    derive_bytes_32(transcript.data(), transcript.size(), to_bytes(s_find_received_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_findreceived_key(const crypto::secret_key &s_find_received,
    x383_secret_key_t &d_find_received_out)
{
    // d_fr = KeyDeriveM("..." || s_fr)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_FIND_RECEIVED_KEY>(s_find_received);
    derive_scalar_m(transcript.data(), transcript.size(), d_find_received_out.data);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_generateaddress_secret(const crypto::secret_key &s_view_received,
    crypto::secret_key &s_generate_address_out)
{
    // s_ga = H_32("..." || s_vr)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_GENERATE_ADDRESS_SECRET>(s_view_received);
    derive_bytes_32(transcript.data(), transcript.size(), to_bytes(s_generate_address_out));
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_ciphertag_secret(const crypto::secret_key &s_generate_address,
    cipher_tag_secret_t &s_cipher_tag_out)
{
    // s_ct = H_24("..." || s_ga)
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_CIPHER_TAG_SECRET>(s_generate_address);
    derive_bytes_24(transcript.data(), transcript.size(), s_cipher_tag_out.bytes);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_spend_pubkey(const helios_scalar_t &k_generate_image,
    const helios_point_t &partial_spend_pubkey,
    helios_point_t &spend_pubkey_out)
{
    // k_gi G
    helios_point_t k_generate_image_G;
    JAMTIS_CHECK_AND_THROW(helios_scalarmult_G(k_generate_image, k_generate_image_G),
        crypto_function_failed, "make jamtis spend pubkey: k_gi G failed");

    // K_s = k_gi G + K_ps
    JAMTIS_CHECK_AND_THROW(helios_add(k_generate_image_G, partial_spend_pubkey, spend_pubkey_out),
        crypto_function_failed, "make jamtis spend pubkey: invalid K_ps");
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_unlockreceived_pubkey(const x383_scalar_t &d_unlock_received,
    x383_pubkey_t &unlockreceived_pubkey_out)
{
    // D_ur = d_ur B
    JAMTIS_CHECK_AND_THROW(x383_scalarmult_base(d_unlock_received, unlockreceived_pubkey_out),
        crypto_function_failed, "make jamtis unlock-received pubkey: d_ur B failed");
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_findreceived_pubkey(const x383_scalar_t &d_find_received,
    const x383_pubkey_t &unlockreceived_pubkey,
    x383_pubkey_t &findreceived_pubkey_out)
{
    // D_fr = d_fr D_ur
    JAMTIS_CHECK_AND_THROW(x383_scalarmult(d_find_received, unlockreceived_pubkey, findreceived_pubkey_out),
        crypto_function_failed, "make jamtis find-received pubkey: invalid D_ur");
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_view_received_keys(const crypto::secret_key &s_view_received,
    const helios_point_t &spend_pubkey,
    JamtisViewReceivedKeys &keys_out)
{
    // s_vr, K_s
    keys_out.s_view_received = s_view_received;
    keys_out.spend_pubkey = spend_pubkey;

    // d_ur, s_fr, d_fr, s_ga, s_ct
    make_jamtis_unlockreceived_key(s_view_received, keys_out.d_unlock_received);
    make_jamtis_findreceived_secret(s_view_received, keys_out.s_find_received);
    make_jamtis_findreceived_key(keys_out.s_find_received, keys_out.d_find_received);
    make_jamtis_generateaddress_secret(s_view_received, keys_out.s_generate_address);
    make_jamtis_ciphertag_secret(keys_out.s_generate_address, keys_out.s_cipher_tag);

    // D_ur, D_fr
    make_jamtis_unlockreceived_pubkey(keys_out.d_unlock_received, keys_out.unlockreceived_pubkey);
    make_jamtis_findreceived_pubkey(keys_out.d_find_received,
        keys_out.unlockreceived_pubkey,
        keys_out.findreceived_pubkey);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_view_all_keys(const crypto::secret_key &s_view_balance,
    const helios_point_t &partial_spend_pubkey,
    JamtisViewAllKeys &keys_out)
{
    // s_vb, K_ps
    keys_out.s_view_balance = s_view_balance;
    keys_out.partial_spend_pubkey = partial_spend_pubkey;

    // s_gp, k_gi
    make_jamtis_generateimage_preimage(s_view_balance, keys_out.s_generate_image_preimage);
    make_jamtis_generateimage_key(keys_out.s_generate_image_preimage, partial_spend_pubkey, keys_out.k_generate_image);

    // K_s
    helios_point_t spend_pubkey;
    make_jamtis_spend_pubkey(keys_out.k_generate_image, partial_spend_pubkey, spend_pubkey);

    // s_vr
    crypto::secret_key s_view_received;
    make_jamtis_viewreceived_secret(s_view_balance, s_view_received);

    make_jamtis_view_received_keys(s_view_received, spend_pubkey, keys_out.view_received);
}
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_keys_from_master(const crypto::secret_key &s_master,
    helios_secret_key_t &k_prove_spend_out,
    JamtisViewAllKeys &keys_out)
{
    // k_ps, K_ps
    make_jamtis_provespend_key(s_master, k_prove_spend_out);
    helios_point_t partial_spend_pubkey;
    make_jamtis_partial_spend_pubkey(k_prove_spend_out, partial_spend_pubkey);

    // s_vb
    crypto::secret_key s_view_balance;
    make_jamtis_viewbalance_secret(s_master, s_view_balance);

    make_jamtis_view_all_keys(s_view_balance, partial_spend_pubkey, keys_out);
}
//-------------------------------------------------------------------------------------------------------------------
} //namespace jamtis
