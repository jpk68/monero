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
#include "hash_functions.h"

//local headers
#include "config.h"
#include "crypto/blake2b.h"
#include "crypto/crypto.h"
#include "exceptions.h"
#include "memwipe.h"
#include "misc_log_ex.h"
#include "transcript.h"

//third party headers

//standard headers
#include <cstdint>
#include <cstring>
#include <limits>

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "jamtis"

namespace jamtis
{
//-------------------------------------------------------------------------------------------------------------------
// H_x(data)
// - the hash is NOT keyed
//-------------------------------------------------------------------------------------------------------------------
static void hash_base(const void *data,
    const std::size_t data_length,
    void *hash_out,
    const std::size_t out_length)
{
    JAMTIS_CHECK_AND_THROW(out_length && out_length <= BLAKE2B_OUTBYTES,
        jamtis_logic_error, "Invalid blake2b digest length");

    // Typical blake2b setup with digest length and key length set
    static_assert(std::has_unique_object_representations_v<blake2b_param>);
    static_assert(static_cast<std::size_t>(BLAKE2B_OUTBYTES) < std::numeric_limits<std::uint8_t>::max());
    blake2b_param b2b_param{};
    b2b_param.digest_length = static_cast<std::uint8_t>(out_length);
    b2b_param.key_length = 0;
    b2b_param.fanout = 1;
    b2b_param.depth = 1;

    // Set personal string!
    static_assert(sizeof(JAMTIS_PERSONAL_STRING) <= BLAKE2B_PERSONALBYTES);
    static_assert(JAMTIS_PERSONAL_STRING[sizeof(JAMTIS_PERSONAL_STRING) - 1] == 0, "str missing null terminator");
    memcpy(b2b_param.personal, JAMTIS_PERSONAL_STRING, sizeof(JAMTIS_PERSONAL_STRING) - 1); // exclude null term

    // init state, wiped on leave (TODO: can be sped up to wipe only on bad leave)
    tools::scrubbed<blake2b_state> state;
    JAMTIS_CHECK_AND_THROW(0 == blake2b_init_param(&state, &b2b_param),
        crypto_function_failed, "jamtis hash base: blake2b init failed");

    // update with data blocks
    JAMTIS_CHECK_AND_THROW(0 == blake2b_update(&state, data, data_length),
        crypto_function_failed, "jamtis hash base: blake2b update failed");

    // finalize
    JAMTIS_CHECK_AND_THROW(0 == blake2b_final(&state, hash_out, out_length),
        crypto_function_failed, "jamtis hash base: blake2b final failed");
}
//-------------------------------------------------------------------------------------------------------------------
// q = 2^383 - 1808448902127852714856929094364657048653495778980745045745, little-endian
//-------------------------------------------------------------------------------------------------------------------
static constexpr std::uint64_t HELIOS_383_ORDER[6] = {
    0x0871b8078482190full, 0x95c413bf422c1841ull, 0xb63ee99829cad5adull,
    0xffffffffffffffffull, 0xffffffffffffffffull, 0x7fffffffffffffffull
};
//-------------------------------------------------------------------------------------------------------------------
// x := (x >= q) ? x - q : x, in constant time
//-------------------------------------------------------------------------------------------------------------------
static void conditional_sub_q(std::uint64_t x[6])
{
    std::uint64_t diff[6];
    std::uint64_t borrow = 0;
    for (std::size_t i = 0; i < 6; ++i)
    {
        const std::uint64_t d1 = x[i] - HELIOS_383_ORDER[i];
        const std::uint64_t b1 = static_cast<std::uint64_t>(x[i] < HELIOS_383_ORDER[i]);
        const std::uint64_t d2 = d1 - borrow;
        const std::uint64_t b2 = static_cast<std::uint64_t>(d1 < borrow);
        diff[i] = d2;
        borrow = b1 | b2;
    }

    // borrow == 0 -> x >= q -> take diff
    const std::uint64_t mask = borrow - 1;
    for (std::size_t i = 0; i < 6; ++i)
        x[i] = (diff[i] & mask) | (x[i] & ~mask);

    memwipe(diff, sizeof(diff));
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
void Transcript::append_bytes(const void *data, const std::size_t length)
{
    JAMTIS_CHECK_AND_THROW(length <= MAX_SIZE - m_size, transcript_overflow, "jamtis transcript overflow");
    memcpy(m_transcript + m_size, data, length);
    m_size += length;
}
//-------------------------------------------------------------------------------------------------------------------
void Transcript::append(const JamtisEnoteType enote_type)
{
    switch (enote_type)
    {
    case JamtisEnoteType::PAYMENT:
        append_bytes(JAMTIS_ENOTE_TYPE_PAYMENT, sizeof(JAMTIS_ENOTE_TYPE_PAYMENT) - 1);
        break;
    case JamtisEnoteType::CHANGE:
        append_bytes(JAMTIS_ENOTE_TYPE_CHANGE, sizeof(JAMTIS_ENOTE_TYPE_CHANGE) - 1);
        break;
    default:
        JAMTIS_THROW(invalid_enote_type, "jamtis transcript: unrecognized enote type");
    }
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
void derive_bytes_3(const void *data, const std::size_t data_length, void *hash_out)
{
    // H_3(x): 3-byte output
    hash_base(data, data_length, hash_out, 3);
}
//-------------------------------------------------------------------------------------------------------------------
void derive_bytes_8(const void *data, const std::size_t data_length, void *hash_out)
{
    // H_8(x): 8-byte output
    hash_base(data, data_length, hash_out, 8);
}
//-------------------------------------------------------------------------------------------------------------------
void derive_bytes_16(const void *data, const std::size_t data_length, void *hash_out)
{
    // H_16(x): 16-byte output
    hash_base(data, data_length, hash_out, 16);
}
//-------------------------------------------------------------------------------------------------------------------
void derive_bytes_24(const void *data, const std::size_t data_length, void *hash_out)
{
    // H_24(x): 24-byte output
    hash_base(data, data_length, hash_out, 24);
}
//-------------------------------------------------------------------------------------------------------------------
void derive_bytes_32(const void *data, const std::size_t data_length, void *hash_out)
{
    // H_32(x): 32-byte output
    hash_base(data, data_length, hash_out, 32);
}
//-------------------------------------------------------------------------------------------------------------------
void derive_bytes_48(const void *data, const std::size_t data_length, void *hash_out)
{
    // H_48(x): 48-byte output
    hash_base(data, data_length, hash_out, 48);
}
//-------------------------------------------------------------------------------------------------------------------
void derive_bytes_64(const void *data, const std::size_t data_length, void *hash_out)
{
    // H_64(x): 64-byte output
    hash_base(data, data_length, hash_out, 64);
}
//-------------------------------------------------------------------------------------------------------------------
void derive_scalar_w(const void *data, const std::size_t data_length, void *hash_out)
{
    // KeyDeriveW(x) = BytesToInt384(H_48(x)) mod q
    hash_base(data, data_length, hash_out, 48);
    reduce_scalar_w(static_cast<unsigned char*>(hash_out));
}
//-------------------------------------------------------------------------------------------------------------------
void derive_scalar_m(const void *data, const std::size_t data_length, void *hash_out)
{
    // KeyDeriveM(x) = KeyClampM(BytesToInt384(H_48(x)))
    hash_base(data, data_length, hash_out, 48);
    clamp_scalar_m(*static_cast<x383_scalar_t*>(hash_out));
}
//-------------------------------------------------------------------------------------------------------------------
void clamp_scalar_m(x383_scalar_t &scalar_inout)
{
    // clear the most significant bit
    scalar_inout.data[47] &= 0x7f;
    // clear the least significant 3 bits, making the key a multiple of the cofactor 8
    scalar_inout.data[0] &= 0xf8;
    // note: bit 382 is not set to 1, in order to support inverted keys
}
//-------------------------------------------------------------------------------------------------------------------
void gen_scalar_m(x383_scalar_t &scalar_out)
{
    // KeyGenM() = KeyClampM(RandBytes(48))
    crypto::rand(sizeof(scalar_out.data), scalar_out.data);
    clamp_scalar_m(scalar_out);
}
//-------------------------------------------------------------------------------------------------------------------
void reduce_scalar_w(unsigned char bytes_inout[48])
{
    std::uint64_t x[6];
    for (std::size_t i = 0; i < 6; ++i)
    {
        x[i] = 0;
        for (std::size_t j = 0; j < 8; ++j)
            x[i] |= static_cast<std::uint64_t>(bytes_inout[8*i + j]) << (8*j);
    }

    // 2^384 < 3q, so at most two subtractions are needed
    conditional_sub_q(x);
    conditional_sub_q(x);

    for (std::size_t i = 0; i < 6; ++i)
        for (std::size_t j = 0; j < 8; ++j)
            bytes_inout[8*i + j] = static_cast<unsigned char>(x[i] >> (8*j));

    memwipe(x, sizeof(x));
}
//-------------------------------------------------------------------------------------------------------------------
} //namespace jamtis
