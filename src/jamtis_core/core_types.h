// Copyright (c) 2026, The Monero Project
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

//! @file Supporting types for Jamtis (address tag, view tag, etc.).

#pragma once

#include "crypto/crypto.h"

#include <cstdint>
#include <cstddef>

namespace jamtis
{
using xmr_amount = std::uint64_t;

/// Helios-383 point, in compressed-x form
using helios_point_t = crypto::ec_point_384;
/// Helios-383 scalar
using helios_scalar_t = crypto::ec_scalar_384;
using helios_secret_key_t = epee::mlocked<tools::scrubbed<helios_scalar_t>>;

struct amount_commitment_t : public crypto::ec_point_384 {};

/// M-383 point, as its x-coordinate
constexpr std::size_t X383_BYTES{48};
struct x383_pubkey_t
{
    unsigned char data[X383_BYTES];
};

/// M-383 scalar
struct x383_scalar_t
{
    unsigned char data[X383_BYTES];
};
using x383_secret_key_t = epee::mlocked<tools::scrubbed<x383_scalar_t>>;

/// jamtis cipher-tag secret s_ct, the key used to encrypt address indices
constexpr std::size_t CIPHER_TAG_SECRET_BYTES{16};
struct cipher_tag_secret_raw_t
{
    unsigned char bytes[CIPHER_TAG_SECRET_BYTES];
};
using cipher_tag_secret_t = epee::mlocked<tools::scrubbed<cipher_tag_secret_raw_t>>;

/// jamtis address index j
constexpr std::size_t ADDRESS_INDEX_BYTES{16};
struct address_index_t final
{
    unsigned char bytes[ADDRESS_INDEX_BYTES];
};

/// jamtis address tag j' = BlockEnc(s_ct, j)
struct address_tag_t final
{
    unsigned char bytes[ADDRESS_INDEX_BYTES];
};

/// jamtis address tag XORd with a user-defined secret
struct encrypted_address_tag_t final
{
    unsigned char bytes[ADDRESS_INDEX_BYTES];
};

/// jamtis enote types
enum class JamtisEnoteType : unsigned char
{
    PAYMENT = 0,
    CHANGE = 1
};

/// jamtis encrypted amount
constexpr std::size_t ENCRYPTED_AMOUNT_BYTES{8};
struct encrypted_amount_t final
{
    unsigned char bytes[ENCRYPTED_AMOUNT_BYTES];
};

/// jamtis view tags
constexpr std::size_t VIEW_TAG_BYTES{3};
struct view_tag_t final
{
    unsigned char bytes[VIEW_TAG_BYTES];
};

/// jamtis input context
constexpr std::size_t INPUT_CONTEXT_BYTES{1 + 48};
struct input_context_t final
{
    unsigned char bytes[INPUT_CONTEXT_BYTES];
};

/// overloaded operators: amount commitment
bool operator==(const amount_commitment_t &a, const amount_commitment_t &b);
static inline bool operator!=(const amount_commitment_t &a, const amount_commitment_t &b) { return !(a == b); }

/// overloaded operators: M-383 pubkey
bool operator==(const x383_pubkey_t &a, const x383_pubkey_t &b);
static inline bool operator!=(const x383_pubkey_t &a, const x383_pubkey_t &b) { return !(a == b); }

/// overloaded operators: address index
bool operator==(const address_index_t &a, const address_index_t &b);
static inline bool operator!=(const address_index_t &a, const address_index_t &b) { return !(a == b); }

/// overloaded operators: address tag
bool operator==(const address_tag_t &a, const address_tag_t &b);
static inline bool operator!=(const address_tag_t &a, const address_tag_t &b) { return !(a == b); }

/// overloaded operators: encrypted address tag
bool operator==(const encrypted_address_tag_t &a, const encrypted_address_tag_t &b);
static inline bool operator!=(const encrypted_address_tag_t &a, const encrypted_address_tag_t &b) { return !(a == b); }
encrypted_address_tag_t operator^(const encrypted_address_tag_t &a, const encrypted_address_tag_t &b);

/// overloaded operators: encrypted amount
bool operator==(const encrypted_amount_t &a, const encrypted_amount_t &b);
static inline bool operator!=(const encrypted_amount_t &a, const encrypted_amount_t &b) { return !(a == b); }
encrypted_amount_t operator^(const encrypted_amount_t &a, const encrypted_amount_t &b);

/// overloaded operators: input context
bool operator==(const input_context_t &a, const input_context_t &b);
static inline bool operator!=(const input_context_t &a, const input_context_t &b) { return !(a == b); }

/// overloaded operators: view tag
bool operator==(const view_tag_t &a, const view_tag_t &b);
static inline bool operator!=(const view_tag_t &a, const view_tag_t &b) { return !(a == b); }

/// generate a random address index
address_index_t gen_address_index();
/// generate a random encrypted address tag
encrypted_address_tag_t gen_encrypted_address_tag();
/// generate a random encrypted amount
encrypted_amount_t gen_encrypted_amount();
/// generate a random view tag
view_tag_t gen_view_tag();
/// generate a random input context
input_context_t gen_input_context();

} //namespace jamtis
