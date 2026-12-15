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

// Core hash functions for Jamtis.

#pragma once

//local headers
#include "core_types.h"

//third party headers

//standard headers
#include <cstddef>

//forward declarations


namespace jamtis
{

/// H_3(x): 3-byte output
void derive_bytes_3(const void *data, const std::size_t data_length, void *hash_out);
/// H_8(x): 8-byte output
void derive_bytes_8(const void *data, const std::size_t data_length, void *hash_out);
/// H_16(x): 16-byte output
void derive_bytes_16(const void *data, const std::size_t data_length, void *hash_out);
/// H_24(x): 24-byte output
void derive_bytes_24(const void *data, const std::size_t data_length, void *hash_out);
/// H_32(x): 32-byte output
void derive_bytes_32(const void *data, const std::size_t data_length, void *hash_out);
/// H_48(x): 48-byte output
void derive_bytes_48(const void *data, const std::size_t data_length, void *hash_out);
/// H_64(x): 64-byte output
void derive_bytes_64(const void *data, const std::size_t data_length, void *hash_out);
/// KeyDeriveW(x): Helios-383 scalar output, BytesToInt384(H_48(x)) mod q (48 bytes)
void derive_scalar_w(const void *data, const std::size_t data_length, void *hash_out);
/// KeyDeriveM(x): M-383 private key output, KeyClampM(BytesToInt384(H_48(x))) (48 bytes)
void derive_scalar_m(const void *data, const std::size_t data_length, void *hash_out);

/// KeyClampM(i): clear the most significant bit and the 3 least significant bits
void clamp_scalar_m(x383_scalar_t &scalar_inout);
/// KeyGenM(): random M-383 private key
void gen_scalar_m(x383_scalar_t &scalar_out);
/// x mod q for a 384-bit little-endian integer x, where q is the order of Helios-383
void reduce_scalar_w(unsigned char bytes_inout[48]);

} //namespace jamtis
