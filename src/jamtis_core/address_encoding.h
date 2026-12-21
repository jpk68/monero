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

/// @file Utilities for encoding and decoding Jamtis address strings

#pragma once

//local headers
#include "config.h"
#include "destination.h"

//third party headers

//standard headers
#include <string>

//forward declarations


namespace jamtis
{

enum class JamtisNetwork : unsigned char
{
    MAINNET,
    TESTNET,
    STAGENET
};

/**
 * @brief Make the address checksum, which detects corrupted addresses
 *   checksum = H_16("..." || version_char || network_char || K^j_1 || D^j_2 || D^j_3 || j')
 * @param destination -
 * @param network -
 * @param[out] checksum_out checksum
 */
void make_jamtis_address_checksum(const JamtisDestinationV1 &destination,
    const JamtisNetwork network,
    unsigned char checksum_out[JAMTIS_ADDRESS_CHECKSUM_BYTES]);
/**
 * @brief Encode an address
 *   address = "xmr" || version_char || network_char || base58(checksum) || base58(K^j_1 || D^j_2 || D^j_3 || j')
 * @param destination -
 * @param network -
 * @return address string
 */
std::string encode_jamtis_address(const JamtisDestinationV1 &destination, const JamtisNetwork network);
/**
 * @brief Decode an address
 * @param address address string
 * @param[out] destination_out -
 * @param[out] network_out -
 * @return true if the address is well-formed, its checksum matches, and K^j_1 is a valid Helios-383 point
 *   (M-383 points are not validated)
 */
bool try_decode_jamtis_address(const std::string &address,
    JamtisDestinationV1 &destination_out,
    JamtisNetwork &network_out);
/**
 * @brief Get the 30-char visual prefix of an address string, for displaying to users
 * @param address address string
 * @return visual prefix
 */
std::string get_jamtis_address_visual_prefix(const std::string &address);

} //namespace jamtis
