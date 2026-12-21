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

//! @file Constants used in Jamtis

#pragma once

//local headers

//third party headers

//standard headers
#include <cstddef>

//forward declarations

namespace jamtis
{
// Personalization
static constexpr const unsigned char JAMTIS_PERSONAL_STRING[] = "Monero";

// Jamtis addressing protocol domain separators
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_AMOUNT_BLINDING_FACTOR[] = "Jamtis commitment mask";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_ONETIME_EXTENSION_G_COINBASE[] = "Jamtis coinbase extension G";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_ONETIME_EXTENSION_T_COINBASE[] = "Jamtis coinbase extension T";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_ONETIME_EXTENSION_G[] = "Jamtis key extension G";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_ONETIME_EXTENSION_T[] = "Jamtis key extension T";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_ENCRYPTION_MASK_ADDRESS_TAG[] = "Jamtis encryption mask j'";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_ENCRYPTION_MASK_AMOUNT[] = "Jamtis encryption mask a";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_VIEW_TAG[] = "Jamtis view tag";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_SENDER_RECEIVER_SECRET[] = "Jamtis sender-receiver secret";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_INPUT_CONTEXT_COINBASE = 'C';
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_INPUT_CONTEXT_RINGCT = 'R';
static constexpr const unsigned char JAMTIS_ENOTE_TYPE_PAYMENT[] = "payment";
static constexpr const unsigned char JAMTIS_ENOTE_TYPE_CHANGE[] = "change";

// H_p() domain separators
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_KEY_IMAGE_BASE[] = "Key image base";

// Jamtis account secret domain separators
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_PROVE_SPEND_KEY[] = "Jamtis prove-spend key";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_VIEW_BALANCE_SECRET[] = "Jamtis view-balance secret";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_GENERATE_IMAGE_PREIMAGE[] = "Jamtis generate-image preimage secret";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_GENERATE_IMAGE_KEY[] = "Jamtis generate-image key";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_VIEW_RECEIVED_SECRET[] = "Jamtis view-received secret";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_UNLOCK_RECEIVED_KEY[] = "Jamtis unlock-received key";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_FIND_RECEIVED_SECRET[] = "Jamtis find-received secret";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_FIND_RECEIVED_KEY[] = "Jamtis find-received key";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_GENERATE_ADDRESS_SECRET[] = "Jamtis generate-address secret";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_CIPHER_TAG_SECRET[] = "Jamtis cipher-tag secret";

// Jamtis address domain separators
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_ADDRESS_INDEX_PREIMAGE_1[] = "Jamtis address index preimage 1";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_ADDRESS_INDEX_PREIMAGE_2[] = "Jamtis address index preimage 2";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_ADDRESS_SPEND_BLINDER[] = "Jamtis address K blinder";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_ADDRESS_DH_INVERSE_BLINDER[] = "Jamtis address D inverse blinder";
static constexpr const unsigned char JAMTIS_DOMAIN_SEP_ADDRESS_CHECKSUM[] = "Jamtis address checksum";

// Jamtis address encoding
static constexpr const char JAMTIS_ADDRESS_PREFIX[] = "xmr";
static constexpr const char JAMTIS_ADDRESS_VERSION_CHAR = '1';
static constexpr const char JAMTIS_ADDRESS_NETWORK_CHAR_TESTNET = 't';
static constexpr const char JAMTIS_ADDRESS_NETWORK_CHAR_STAGENET = 's';
static constexpr const char JAMTIS_ADDRESS_NETWORK_CHAR_MAINNET = 'm';
static constexpr const std::size_t JAMTIS_ADDRESS_HEADER_CHARS = 5;
static constexpr const std::size_t JAMTIS_ADDRESS_CHECKSUM_BYTES = 16;
static constexpr const std::size_t JAMTIS_ADDRESS_CHECKSUM_CHARS = 22;
static constexpr const std::size_t JAMTIS_ADDRESS_PAYLOAD_BYTES = 160;
static constexpr const std::size_t JAMTIS_ADDRESS_PAYLOAD_CHARS = 220;
static constexpr const std::size_t JAMTIS_ADDRESS_PAYLOAD_OFFSET = JAMTIS_ADDRESS_HEADER_CHARS + JAMTIS_ADDRESS_CHECKSUM_CHARS;
static constexpr const std::size_t JAMTIS_ADDRESS_CHARS = JAMTIS_ADDRESS_PAYLOAD_OFFSET + JAMTIS_ADDRESS_PAYLOAD_CHARS;
static constexpr const std::size_t JAMTIS_ADDRESS_VISUAL_PREFIX_CHARS = JAMTIS_ADDRESS_PAYLOAD_OFFSET + 3;
static_assert(JAMTIS_ADDRESS_CHARS == 247);
static_assert(JAMTIS_ADDRESS_VISUAL_PREFIX_CHARS == 30);

// Jamtis misc constants
static constexpr const unsigned int JAMTIS_MIN_TX_OUTPUTS = 2;
static constexpr const unsigned int JAMTIS_MIN_TX_INPUTS = 1;
} //namespace jamtis
