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

//paired header
#include "address_encoding.h"

//local headers
#include "common/base58.h"
#include "config.h"
#include "curve_ops.h"
#include "exceptions.h"
#include "hash_functions.h"
#include "misc_log_ex.h"
#include "transcript.h"

//third party headers

//standard headers
#include <cstring>

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "jamtis"

namespace jamtis
{
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
static char network_to_char(const JamtisNetwork network)
{
    switch (network)
    {
    case JamtisNetwork::MAINNET:  return JAMTIS_ADDRESS_NETWORK_CHAR_MAINNET;
    case JamtisNetwork::TESTNET:  return JAMTIS_ADDRESS_NETWORK_CHAR_TESTNET;
    case JamtisNetwork::STAGENET: return JAMTIS_ADDRESS_NETWORK_CHAR_STAGENET;
    default: JAMTIS_THROW(jamtis_logic_error, "unrecognized jamtis network type");
    }
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
static bool try_char_to_network(const char c, JamtisNetwork &network_out)
{
    switch (c)
    {
    case JAMTIS_ADDRESS_NETWORK_CHAR_MAINNET:  network_out = JamtisNetwork::MAINNET;  return true;
    case JAMTIS_ADDRESS_NETWORK_CHAR_TESTNET:  network_out = JamtisNetwork::TESTNET;  return true;
    case JAMTIS_ADDRESS_NETWORK_CHAR_STAGENET: network_out = JamtisNetwork::STAGENET; return true;
    default: return false;
    }
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
static bool try_decode_base58_exact(const std::string &encoded, const std::size_t expected_size, std::string &decoded_out)
{
    if (!tools::base58::decode(encoded, decoded_out))
        return false;
    if (decoded_out.size() != expected_size)
        return false;

    // reject non-canonical encodings
    return tools::base58::encode(decoded_out) == encoded;
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
void make_jamtis_address_checksum(const JamtisDestinationV1 &destination,
    const JamtisNetwork network,
    unsigned char checksum_out[JAMTIS_ADDRESS_CHECKSUM_BYTES])
{
    // checksum = H_16("..." || version_char || network_char || K^j_1 || D^j_2 || D^j_3 || j')
    const unsigned char header[2] = {
        static_cast<unsigned char>(JAMTIS_ADDRESS_VERSION_CHAR),
        static_cast<unsigned char>(network_to_char(network))
    };
    const auto transcript = make_transcript<JAMTIS_DOMAIN_SEP_ADDRESS_CHECKSUM>(
        epee::span<const unsigned char>(header, sizeof(header)),
        destination.address_spend_pubkey,
        destination.address_unlock_pubkey,
        destination.address_find_pubkey,
        destination.address_tag);
    derive_bytes_16(transcript.data(), transcript.size(), checksum_out);
}
//-------------------------------------------------------------------------------------------------------------------
std::string encode_jamtis_address(const JamtisDestinationV1 &destination, const JamtisNetwork network)
{
    // checksum
    unsigned char checksum[JAMTIS_ADDRESS_CHECKSUM_BYTES];
    make_jamtis_address_checksum(destination, network, checksum);

    // K^j_1 || D^j_2 || D^j_3 || j'
    static_assert(sizeof(JamtisDestinationV1) == JAMTIS_ADDRESS_PAYLOAD_BYTES);
    const std::string payload(reinterpret_cast<const char*>(&destination), sizeof(destination));

    // "xmr" || version_char || network_char || base58(checksum) || base58(payload)
    std::string address;
    address.reserve(JAMTIS_ADDRESS_CHARS);
    address += JAMTIS_ADDRESS_PREFIX;
    address += JAMTIS_ADDRESS_VERSION_CHAR;
    address += network_to_char(network);
    address += tools::base58::encode(std::string(reinterpret_cast<const char*>(checksum), sizeof(checksum)));
    address += tools::base58::encode(payload);

    JAMTIS_CHECK_AND_THROW(address.size() == JAMTIS_ADDRESS_CHARS,
        jamtis_logic_error, "encode jamtis address: unexpected address length");

    return address;
}
//-------------------------------------------------------------------------------------------------------------------
bool try_decode_jamtis_address(const std::string &address,
    JamtisDestinationV1 &destination_out,
    JamtisNetwork &network_out)
{
    if (address.size() != JAMTIS_ADDRESS_CHARS)
        return false;

    // "xmr" || version_char || network_char
    static constexpr std::size_t prefix_size = sizeof(JAMTIS_ADDRESS_PREFIX) - 1;
    if (address.compare(0, prefix_size, JAMTIS_ADDRESS_PREFIX) != 0)
        return false;
    if (address[prefix_size] != JAMTIS_ADDRESS_VERSION_CHAR)
        return false;
    if (!try_char_to_network(address[prefix_size + 1], network_out))
        return false;

    // base58(checksum)
    std::string checksum;
    if (!try_decode_base58_exact(address.substr(JAMTIS_ADDRESS_HEADER_CHARS, JAMTIS_ADDRESS_CHECKSUM_CHARS),
            JAMTIS_ADDRESS_CHECKSUM_BYTES,
            checksum))
        return false;

    // base58(K^j_1 || D^j_2 || D^j_3 || j')
    std::string payload;
    if (!try_decode_base58_exact(address.substr(JAMTIS_ADDRESS_PAYLOAD_OFFSET),
            JAMTIS_ADDRESS_PAYLOAD_BYTES,
            payload))
        return false;
    memcpy(&destination_out, payload.data(), sizeof(destination_out));

    // checksum' ?= checksum
    unsigned char nominal_checksum[JAMTIS_ADDRESS_CHECKSUM_BYTES];
    make_jamtis_address_checksum(destination_out, network_out, nominal_checksum);
    if (memcmp(nominal_checksum, checksum.data(), JAMTIS_ADDRESS_CHECKSUM_BYTES) != 0)
        return false;

    // K^j_1 must be a valid Helios-383 point
    return helios_point_valid(destination_out.address_spend_pubkey);
}
//-------------------------------------------------------------------------------------------------------------------
std::string get_jamtis_address_visual_prefix(const std::string &address)
{
    return address.substr(0, JAMTIS_ADDRESS_VISUAL_PREFIX_CHARS);
}
//-------------------------------------------------------------------------------------------------------------------
} //namespace jamtis
