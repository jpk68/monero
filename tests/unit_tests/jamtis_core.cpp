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

#include "gtest/gtest.h"

#include "crypto/crypto.h"
#include "hex.h"
#include "jamtis_core/account_secrets.h"
#include "jamtis_core/address_encoding.h"
#include "jamtis_core/address_utils.h"
#include "jamtis_core/block_cipher.h"
#include "jamtis_core/curve_ops.h"
#include "jamtis_core/destination.h"
#include "jamtis_core/enote_utils.h"
#include "jamtis_core/exceptions.h"
#include "jamtis_core/hash_functions.h"
#include "jamtis_core/payment_proposal.h"
#include "jamtis_core/scan.h"
#include "jamtis_reference_backend.h"
#include "misc_log_ex.h"
#include "string_tools.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>

using namespace jamtis;

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "unit_tests.jamtis"

namespace
{
//----------------------------------------------------------------------------------------------------------------------
// epee::string_tools::pod_to_hex() refuses secret types, so use our own for tests
template <typename T>
static std::string to_hex(const T &v)
{
    return epee::to_hex::string(epee::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(&v), sizeof(T)));
}
//----------------------------------------------------------------------------------------------------------------------
template <typename T>
static T from_hex(std::string hex)
{
    hex.erase(std::remove(hex.begin(), hex.end(), '-'), hex.end());
    std::string bytes;
    CHECK_AND_ASSERT_THROW_MES(epee::string_tools::parse_hexstr_to_binbuff(hex, bytes) && bytes.size() == sizeof(T),
        "invalid hex for type of size " << sizeof(T) << ": " << hex);
    T res;
    memcpy(static_cast<void*>(&res), bytes.data(), sizeof(T));
    return res;
}
//----------------------------------------------------------------------------------------------------------------------
template <typename T>
static T fill_bytes(const unsigned char byte)
{
    T res;
    memset(&res, byte, sizeof(T));
    return res;
}
//----------------------------------------------------------------------------------------------------------------------
// s_m = 00 01 02 ... 1f
static crypto::secret_key test_master_secret()
{
    crypto::secret_key s_master;
    for (std::size_t i = 0; i < sizeof(s_master.data); ++i)
        s_master.data[i] = static_cast<char>(i);
    return s_master;
}
//----------------------------------------------------------------------------------------------------------------------
// Jamtis spec, Appendix C
static const char SPEC_ALICE_MASTER_SECRET[] = "40be31feca534be6106d3bcdd3887337342c922a856d79909ce9ab92c923fc88";
// decoded from Bob's Polyseed mnemonic in C.2
static const char SPEC_BOB_MASTER_SECRET[] = "71cc43ab6cb40303ce43528a7bae9ee0aac76ffed737536398e2332b5303c9ea";
static const char SPEC_ALICE_DEFAULT_ADDRESS[] =
    "xmr1m8zEkPzRy3hAWprG7uXdxn3NsP8tQ6pwNPHmF4XjnbG1WZLRFXcEfMfNGzzpc86CjxsHXwi51x6VSxFBBy2qkzGFBHqe2kDjFMjpfKRPMSs"
    "Pj9Nd9a1gDxNH2Qf4pFZ2Z6w7wJUVexM29LH1aNoPZtBkQNmQgKs6h7hjpaCpARqZvhpxddrpKzvYcBgpcYRVYoG5zR24gY2Da3V8LwE79uya6"
    "6VwrdN7erDrQNpEekS6Zp2BBzs";
static const char SPEC_ALICE_RANDOM_ADDRESS[] =
    "xmr1mDcYkySE2gq3BhWeZE2MxN43xTckEVk8xs666UyCT4JqKVYyyFLLXgiY5y7C9i1TtoXiLA2ag3v2QLScpomunPQsKVqBGfYyjPTXJQwh1u3"
    "1A7FE7rjdNdyrv7E9S1oijHAFYVgavoBjozhhgHUhSiTsVFCi6JGoaMZzQo4zEbXSQhoQ2eSKWB8RPHVKXCZwT7om7GfgdHa6f6wT6y2e88tDXJY"
    "wZ4YWykaa5LFCj28op67K471";
static const char SPEC_BOB_DEFAULT_ADDRESS[] =
    "xmr1mSJqggyKJRAbFRstisGY1M85CnYEYKsZFCgPcNy9nLXCTbkYbZLz1vjGfFGUgWaP7xY4bmoHR9hssB1n65nLgmyLH2wedG7aKxEZBmMbZ3n"
    "TPENFXPd2d7VahBZvDTBy7H3rD3dF52YWHBGVFwwkUbBeq3mcTHBiSCVJzRGedMsE7yWiKQi2FyssN4NvKURDjp4jKUyc22avASxwvchaSJnGcd"
    "nqtRCJkbRTpG8cSfHUCvCbAiK";
//----------------------------------------------------------------------------------------------------------------------
static JamtisDestinationV1 decode_address(const char *address)
{
    JamtisDestinationV1 destination;
    JamtisNetwork network;
    CHECK_AND_ASSERT_THROW_MES(try_decode_jamtis_address(address, destination, network), "invalid address");
    CHECK_AND_ASSERT_THROW_MES(network == JamtisNetwork::MAINNET, "not a mainnet address");
    return destination;
}
//----------------------------------------------------------------------------------------------------------------------
struct test_jamtis_keys
{
    helios_secret_key_t k_prove_spend;
    JamtisViewAllKeys keys;

    test_jamtis_keys()
    {
        crypto::secret_key s_master;
        crypto::rand(sizeof(s_master.data), reinterpret_cast<unsigned char*>(s_master.data));
        make_jamtis_keys_from_master(s_master, k_prove_spend, keys);
    }

    explicit test_jamtis_keys(const char *s_master_hex)
    {
        make_jamtis_keys_from_master(from_hex<crypto::secret_key>(s_master_hex), k_prove_spend, keys);
    }

    const JamtisViewReceivedKeys& view_received() const { return keys.view_received; }

    JamtisDestinationV1 address(const address_index_t &j) const
    {
        JamtisDestinationV1 destination;
        make_jamtis_address_v1(keys.view_received, j, destination);
        return destination;
    }

    void address_blinders(const address_index_t &j,
        helios_secret_key_t &address_spend_blinder_out,
        x383_secret_key_t &address_dh_inverse_blinder_out) const
    {
        make_jamtis_address_blinders(keys.view_received.s_generate_address,
            j,
            keys.view_received.spend_pubkey,
            keys.view_received.unlockreceived_pubkey,
            keys.view_received.findreceived_pubkey,
            address_spend_blinder_out,
            address_dh_inverse_blinder_out);
    }

    // Ko^link, also checking Ko = k_g G + k_t T
    crypto::key_image_384 key_image(const address_index_t &j,
        const helios_scalar_t &sender_extension_g,
        const helios_scalar_t &sender_extension_t,
        const helios_point_t &onetime_address) const
    {
        helios_secret_key_t address_spend_blinder;
        x383_secret_key_t address_dh_inverse_blinder;
        address_blinders(j, address_spend_blinder, address_dh_inverse_blinder);

        helios_secret_key_t onetime_privkey_g;
        helios_secret_key_t onetime_privkey_t;
        make_jamtis_onetime_privkey_g(address_spend_blinder, keys.k_generate_image, sender_extension_g,
            onetime_privkey_g);
        make_jamtis_onetime_privkey_t(address_spend_blinder, k_prove_spend, sender_extension_t, onetime_privkey_t);

        helios_point_t k_g_G;
        helios_point_t k_t_T;
        helios_point_t recomputed_onetime_address;
        EXPECT_TRUE(helios_scalarmult_G(onetime_privkey_g, k_g_G));
        EXPECT_TRUE(helios_scalarmult_T(onetime_privkey_t, k_t_T));
        EXPECT_TRUE(helios_add(k_g_G, k_t_T, recomputed_onetime_address));
        EXPECT_EQ(onetime_address, recomputed_onetime_address);

        crypto::key_image_384 key_image;
        make_jamtis_key_image(onetime_privkey_g, onetime_address, key_image);
        return key_image;
    }
};
//----------------------------------------------------------------------------------------------------------------------
static JamtisPaymentProposalV1 make_payment_proposal(const JamtisDestinationV1 &destination, const xmr_amount amount)
{
    JamtisPaymentProposalV1 proposal{destination, amount, {}};
    gen_scalar_m(proposal.enote_ephemeral_privkey);
    return proposal;
}
//----------------------------------------------------------------------------------------------------------------------
static x383_pubkey_t receiver_s_sender_receiver_1(const test_jamtis_keys &keys, const x383_pubkey_t &enote_ephemeral_pubkey)
{
    x383_pubkey_t s_sender_receiver_1;
    EXPECT_TRUE(try_make_jamtis_shared_key_1_receiver(keys.view_received().d_find_received,
        enote_ephemeral_pubkey,
        s_sender_receiver_1));
    return s_sender_receiver_1;
}
//----------------------------------------------------------------------------------------------------------------------
struct scan_result
{
    helios_secret_key_t sender_extension_g;
    helios_secret_key_t sender_extension_t;
    helios_point_t address_spend_pubkey;
    address_index_t address_index;
    xmr_amount amount;
    helios_secret_key_t amount_blinding_factor;
    JamtisEnoteType enote_type;
};
//----------------------------------------------------------------------------------------------------------------------
static bool try_scan_external(const JamtisEnoteV1 &enote, const test_jamtis_keys &keys, scan_result &result_out)
{
    result_out.enote_type = JamtisEnoteType::PAYMENT;
    return try_scan_jamtis_enote_external_receiver(enote,
        receiver_s_sender_receiver_1(keys, enote.enote_ephemeral_pubkey),
        keys.view_received(),
        result_out.sender_extension_g,
        result_out.sender_extension_t,
        result_out.address_spend_pubkey,
        result_out.address_index,
        result_out.amount,
        result_out.amount_blinding_factor);
}
//----------------------------------------------------------------------------------------------------------------------
static bool try_scan_external(const RCTOutputEnoteProposal &output, const test_jamtis_keys &keys)
{
    scan_result result;
    return try_scan_external(output.enote, keys, result);
}
//----------------------------------------------------------------------------------------------------------------------
static bool try_scan_internal(const JamtisEnoteV1 &enote,
    const test_jamtis_keys &keys,
    const crypto::secret_key *s_view_balance,
    scan_result &result_out)
{
    return try_scan_jamtis_enote_internal_receiver(enote,
        keys.view_received(),
        s_view_balance,
        result_out.sender_extension_g,
        result_out.sender_extension_t,
        result_out.address_spend_pubkey,
        result_out.address_index,
        result_out.amount,
        result_out.amount_blinding_factor,
        result_out.enote_type);
}
//----------------------------------------------------------------------------------------------------------------------
static bool try_scan_internal(const RCTOutputEnoteProposal &output,
    const test_jamtis_keys &keys,
    const crypto::secret_key *s_view_balance,
    address_index_t &address_index_out,
    xmr_amount &amount_out,
    JamtisEnoteType &enote_type_out)
{
    scan_result result;
    const bool success = try_scan_internal(output.enote, keys, s_view_balance, result);
    address_index_out = result.address_index;
    amount_out = result.amount;
    enote_type_out = result.enote_type;
    return success;
}
//----------------------------------------------------------------------------------------------------------------------
// s^ctx_sr, k^o_g, k^o_t of a non-coinbase enote
static void expect_enote_secrets(const shared_secret_span_t s_sender_receiver_1,
    const shared_secret_span_t s_sender_receiver_2,
    const JamtisEnoteV1 &enote,
    const JamtisEnoteType enote_type,
    const char *expected_s_sender_receiver_ctx,
    const char *expected_sender_extension_g,
    const char *expected_sender_extension_t)
{
    crypto::hash s_sender_receiver_ctx;
    make_jamtis_contextualized_sender_receiver_secret(s_sender_receiver_1,
        s_sender_receiver_2,
        enote.enote_ephemeral_pubkey,
        make_jamtis_input_context(enote.tx_first_key_image),
        enote_type,
        s_sender_receiver_ctx);
    EXPECT_EQ(expected_s_sender_receiver_ctx, to_hex(s_sender_receiver_ctx));

    helios_secret_key_t sender_extension_g;
    helios_secret_key_t sender_extension_t;
    make_jamtis_sender_extension_g(s_sender_receiver_ctx, enote.amount_commitment, sender_extension_g);
    make_jamtis_sender_extension_t(s_sender_receiver_ctx, enote.amount_commitment, sender_extension_t);
    EXPECT_EQ(expected_sender_extension_g, to_hex(sender_extension_g));
    EXPECT_EQ(expected_sender_extension_t, to_hex(sender_extension_t));
}
//----------------------------------------------------------------------------------------------------------------------
// s^j_ap1, s^j_ap2, k^j_ab, d^j_ab of an address
static void expect_address_secrets(const test_jamtis_keys &keys,
    const address_index_t &j,
    const char *expected_address_index_preimage_1,
    const char *expected_address_index_preimage_2,
    const char *expected_address_spend_blinder,
    const char *expected_address_dh_inverse_blinder)
{
    const JamtisViewReceivedKeys &view_received = keys.view_received();
    crypto::secret_key address_index_preimage_1;
    crypto::secret_key address_index_preimage_2;
    make_jamtis_address_index_preimage_1(view_received.s_generate_address, j, address_index_preimage_1);
    make_jamtis_address_index_preimage_2(address_index_preimage_1,
        j,
        view_received.spend_pubkey,
        view_received.unlockreceived_pubkey,
        view_received.findreceived_pubkey,
        address_index_preimage_2);
    EXPECT_EQ(expected_address_index_preimage_1, to_hex(address_index_preimage_1));
    EXPECT_EQ(expected_address_index_preimage_2, to_hex(address_index_preimage_2));

    helios_secret_key_t address_spend_blinder;
    x383_secret_key_t address_dh_inverse_blinder;
    keys.address_blinders(j, address_spend_blinder, address_dh_inverse_blinder);
    EXPECT_EQ(expected_address_spend_blinder, to_hex(address_spend_blinder));
    if (expected_address_dh_inverse_blinder)
        EXPECT_EQ(expected_address_dh_inverse_blinder, to_hex(address_dh_inverse_blinder));
}
//----------------------------------------------------------------------------------------------------------------------
class jamtis_core_ref : public ::testing::Test
{
protected:
    ScopedCurveBackend m_curve_backend{test::reference_curve_backend()};
};
//----------------------------------------------------------------------------------------------------------------------
} //anonymous namespace
//----------------------------------------------------------------------------------------------------------------------
TEST(jamtis_core, clamp_scalar_m)
{
    x383_scalar_t d = fill_bytes<x383_scalar_t>(0xff);
    clamp_scalar_m(d);
    EXPECT_EQ(0xf8, d.data[0]);
    EXPECT_EQ(0x7f, d.data[47]);
    for (std::size_t i = 1; i < 47; ++i)
        EXPECT_EQ(0xff, d.data[i]);
}
//----------------------------------------------------------------------------------------------------------------------
TEST(jamtis_core, reduce_scalar_w)
{
    const std::pair<const char*, const char*> test_cases[] = {
        // 2^384 - 1
        {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "e1cdfbf6f08f1cef7dcfa77b81d877d4a4546aaccf2c8293000000000000000000000000000000000000000000000000"},
        // q
        {"0f19828407b8710841182c42bf13c495add5ca2998e93eb6ffffffffffffffffffffffffffffffffffffffffffffff7f",
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"},
        // q - 1
        {"0e19828407b8710841182c42bf13c495add5ca2998e93eb6ffffffffffffffffffffffffffffffffffffffffffffff7f",
         "0e19828407b8710841182c42bf13c495add5ca2998e93eb6ffffffffffffffffffffffffffffffffffffffffffffff7f"},
        // 2q
        {"1e3204090f70e310823058847e27882b5bab955330d37d6cffffffffffffffffffffffffffffffffffffffffffffffff",
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"},
        // 2q + 5
        {"233204090f70e310823058847e27882b5bab955330d37d6cffffffffffffffffffffffffffffffffffffffffffffffff",
         "050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"},
    };
    for (const auto &test_case : test_cases)
    {
        helios_scalar_t x = from_hex<helios_scalar_t>(test_case.first);
        reduce_scalar_w(reinterpret_cast<unsigned char*>(x.data));
        EXPECT_EQ(test_case.second, to_hex(x));
    }
}
//----------------------------------------------------------------------------------------------------------------------
TEST(jamtis_core, input_context_layout)
{
    const input_context_t input_context_coinbase = make_jamtis_input_context_coinbase(0x0102030405060708);
    EXPECT_EQ('C', input_context_coinbase.bytes[0]);
    EXPECT_EQ(0x08, input_context_coinbase.bytes[1]);
    EXPECT_EQ(0x01, input_context_coinbase.bytes[8]);
    for (std::size_t i = 9; i < sizeof(input_context_coinbase.bytes); ++i)
        EXPECT_EQ(0, input_context_coinbase.bytes[i]);

    const crypto::key_image_384 key_image = crypto::rand<crypto::key_image_384>();
    const input_context_t input_context = make_jamtis_input_context(key_image);
    EXPECT_EQ('R', input_context.bytes[0]);
    EXPECT_EQ(0, memcmp(input_context.bytes + 1, &key_image, sizeof(key_image)));
}
//----------------------------------------------------------------------------------------------------------------------
TEST(jamtis_core, block_cipher_fips197)
{
    // FIPS-197 Appendix C.2
    unsigned char key[BLOCK_CIPHER_KEY_BYTES], plaintext[BLOCK_CIPHER_BYTES];
    unsigned char ciphertext[BLOCK_CIPHER_BYTES], decrypted[BLOCK_CIPHER_BYTES];
    ASSERT_TRUE(epee::string_tools::hex_to_pod("000102030405060708090a0b0c0d0e0f1011121314151617", key));
    ASSERT_TRUE(epee::string_tools::hex_to_pod("00112233445566778899aabbccddeeff", plaintext));

    block_encrypt(key, plaintext, ciphertext);
    EXPECT_EQ("dda97ca4864cdfe06eaf70a0ec0d7191", to_hex(ciphertext));

    block_decrypt(key, ciphertext, decrypted);
    EXPECT_EQ(0, memcmp(plaintext, decrypted, sizeof(plaintext)));
}
//----------------------------------------------------------------------------------------------------------------------
TEST(jamtis_core, address_index_encryption_completeness)
{
    cipher_tag_secret_t s_cipher_tag;
    crypto::rand(sizeof(s_cipher_tag.bytes), s_cipher_tag.bytes);

    for (int i = 0; i < 16; ++i)
    {
        const address_index_t j = gen_address_index();
        const address_tag_t address_tag = encrypt_jamtis_address_index(s_cipher_tag, j);
        EXPECT_NE(0, memcmp(&address_tag, &j, sizeof(j)));
        EXPECT_EQ(j, decrypt_jamtis_address_index(s_cipher_tag, address_tag));
    }
}
//----------------------------------------------------------------------------------------------------------------------
TEST(jamtis_core, curve_ops_not_implemented)
{
    helios_secret_key_t k_prove_spend;
    JamtisViewAllKeys keys;
    EXPECT_THROW(make_jamtis_keys_from_master(test_master_secret(), k_prove_spend, keys), not_implemented_384);

    x383_pubkey_t D;
    EXPECT_THROW(x383_scalarmult_base(x383_scalar_t{}, D), not_implemented_384);

    crypto::key_image_384 key_image;
    EXPECT_THROW(make_jamtis_key_image(helios_scalar_t{}, helios_point_t{}, key_image), not_implemented_384);
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, reference_backend_generators)
{
    // § 3.3.2
    helios_scalar_t one{};
    one.data[0] = 1;
    helios_point_t P;
    ASSERT_TRUE(helios_scalarmult_G(one, P));
    EXPECT_EQ("010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", to_hex(P));
    ASSERT_TRUE(test::reference_curve_backend().helios_scalarmult_H(one, P));
    EXPECT_EQ("32dbe8630be1708f3b2bd3d97c16c6ad59404a6cec6c326036cd31b4a122e3ab729ff041097ef4d6a22ad2c3456ae051", to_hex(P));
    ASSERT_TRUE(helios_scalarmult_T(one, P));
    EXPECT_EQ("3c11d93dcdeab5cba42582799922245fa9eb243fac0fea8df5506f1a32d78d4ec874cef82fb0620a26681d31a3f5f376", to_hex(P));

    static constexpr char H_tag[] = "Monero Generator H";
    ASSERT_TRUE(helios_hash_to_point(H_tag, sizeof(H_tag) - 1, P));
    EXPECT_EQ("32dbe8630be1708f3b2bd3d97c16c6ad59404a6cec6c326036cd31b4a122e3ab729ff041097ef4d6a22ad2c3456ae051", to_hex(P));

    // decoded points are strictly validated
    EXPECT_TRUE(helios_point_valid(P));
    EXPECT_FALSE(helios_point_valid(helios_point_t{}));
    helios_point_t non_canonical = fill_bytes<helios_point_t>(0xff);
    non_canonical.data[47] = 0x7f;
    EXPECT_FALSE(helios_point_valid(non_canonical));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, spec_vectors_wallet_keys)
{
    // C.1
    helios_secret_key_t k_prove_spend;
    JamtisViewAllKeys keys;
    make_jamtis_keys_from_master(from_hex<crypto::secret_key>(SPEC_ALICE_MASTER_SECRET), k_prove_spend, keys);
    const JamtisViewReceivedKeys &view_received = keys.view_received;

    EXPECT_EQ("0815377bd0016ae68917ba00e02677fd4ce881287c21f646bb451784d31225f60c457a7812a2be3df2e09d50a266bf7b",
        to_hex(k_prove_spend));
    EXPECT_EQ("1533b7f8d841dbcea4a8a5ee788c12fa19dac124d933197a0f49ebfbb11301d4", to_hex(keys.s_view_balance));
    EXPECT_EQ("d9a26c740d3a227ca42a865fec9b1fbcb76c10c9eaf59e6e356f8ef716c9aba5",
        to_hex(keys.s_generate_image_preimage));
    EXPECT_EQ("362f26143028ec22bda69ed4cb8adaa812fa5fcf1d85dc4011bb73c6b929df6848fe40c48853c2d6093523a9a600ea69",
        to_hex(keys.k_generate_image));
    EXPECT_EQ("04d3ecedccb5066c324e815ba431f87de6bd26272cfdd982d94d4e8b6f982f54", to_hex(view_received.s_view_received));
    EXPECT_EQ("c8cc23a99fccfb4ce305174b705afa1e0fa76dfccd259092d6fcf0ade4510ea02534127e8b9c2571f2702d5299062559",
        to_hex(view_received.d_unlock_received));
    EXPECT_EQ("7e1d35357a71433042224fc8c30fc3e367687a0c0dc7e734af647d9d3d87e179", to_hex(view_received.s_find_received));
    EXPECT_EQ("f8944be4dfe97105c006efe7c1f555bead27c9d29dfc5485fbf1762198c32eac4d35f632f8c5d6882fc2c62bbc154c4f",
        to_hex(view_received.d_find_received));
    EXPECT_EQ("d10266ee2b5634c093aa78356ef59980c4e135ed86fb69e0888dccd49350dd4c",
        to_hex(view_received.s_generate_address));
    EXPECT_EQ("a672633fd6bb07ad3c73d95daa409d51a1493ce020177438", to_hex(view_received.s_cipher_tag));
    EXPECT_EQ("3466e3dc88837e5930e06a63d9da60545785944383e00e844c72bff3e4cdcea41912d7f28909b8ffb39fa64bf328d3d8",
        to_hex(keys.partial_spend_pubkey));
    EXPECT_EQ("8446f3c9f2d5aeef5282b03508e54c2e3e31ddacfc8b5f73329a6d40b278bc909f312d31a0ab19e72b7301d27a9164bb",
        to_hex(view_received.spend_pubkey));
    EXPECT_EQ("70a7f9ac7caba5c97cfd547b9f798bcdcce9acd257140f2f2ce596f1624f8d86d6367c917e7d2d65cbac3cc7ef471b54",
        to_hex(view_received.unlockreceived_pubkey));
    EXPECT_EQ("823ba1053237845066f1f1ada5762664235118bccaa80a2d1ba835f7ae93c2aee14fddd63b453a4f70edbf75a1b93b54",
        to_hex(view_received.findreceived_pubkey));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, spec_vectors_addresses)
{
    const test_jamtis_keys alice(SPEC_ALICE_MASTER_SECRET);
    const test_jamtis_keys bob(SPEC_BOB_MASTER_SECRET);

    // C.2.1: Alice's default address
    const address_index_t j_default = from_hex<address_index_t>("00000000-0000-0000-0000-000000000000");
    expect_address_secrets(alice, j_default,
        "a42bb6d74f1eca0230d12e6ec2c526f5f1e4fdcb502cefee300294e992af28a8",
        "7db96322eb5a3d68abb918921bf9dfe9ef23652e4ea92921bcec484457cfa433",
        "67475e2a42490b7731d1cb2c54d6131b9db8b8f37e5d1ef8b375636ef9391974c842680f0d00c94aceae08672c1a087d",
        "109c1696a25bde058820a82b941c8345208c01e5dde40802a9feb107c55863a4a2275aea9b609e4efbec7a7383f3c656");
    JamtisDestinationV1 address = alice.address(j_default);
    EXPECT_EQ("82be7e110e2050b86437de523551b799c1512e067899c4a15fa84d6cdb56f43862d8ecc91f27f08954c0356bd677132a",
        to_hex(address.address_spend_pubkey));
    EXPECT_EQ("64abdf46273d2313e515ff2f378d5afdd81cfd759fcc7e89e3949325eb47f19268786e22906ce65cc78a8d8b73de2c62",
        to_hex(address.address_unlock_pubkey));
    EXPECT_EQ("8d8fc7a6f3bf688f46a04e46cce157c6dc5d6cf03c404935d47d859b5ac333851602d4c32fd477204e5b3287881fe215",
        to_hex(address.address_find_pubkey));
    EXPECT_EQ("d9680bc1863c0a8fe1af8135b3bae304", to_hex(address.address_tag));
    EXPECT_EQ(SPEC_ALICE_DEFAULT_ADDRESS, encode_jamtis_address(address, JamtisNetwork::MAINNET));
    EXPECT_EQ(address, decode_address(SPEC_ALICE_DEFAULT_ADDRESS));
    EXPECT_EQ("xmr1m8zEkPzRy3hAWprG7uXdxn3NsP", get_jamtis_address_visual_prefix(SPEC_ALICE_DEFAULT_ADDRESS));

    // C.2.2: Alice's random address
    const address_index_t j_random = from_hex<address_index_t>("1928f296-ee6a-4c33-84b0-69f6f5801b9b");
    expect_address_secrets(alice, j_random,
        "e269d640d3deb8aab963708de6602c118460da28f5883bb6ecd0f120ae692ef1",
        "51ef90782ee354c3663c747d4e6f2c13e5d259fb6cb10e1a3b2e3bf02c9f5018",
        "76564882439ba7667b0aed03403130b4571fbeed1bb217d216ef5e883f99125fe6b05d5d2c84b456dd9a90cf2e524975",
        "a8a7810adcaabf0ae4f41ebb405cd44ad19a2adefb76852d4c647bb42073df9c8fc06f5c8dca6acab509df6ba978b07b");
    address = alice.address(j_random);
    EXPECT_EQ("11ac84411eaea87c1e6b0e5438bececeaab2a159d2587f251db2a91cf59d32e6f718f83a6805f5f59928714ece2c8062",
        to_hex(address.address_spend_pubkey));
    EXPECT_EQ("ac5dfc3018fa508a681ab8e636722a4e4e6dc5210be9600c4e974ca2056fd3cfab7b40e32e05d94ceadd403e27187077",
        to_hex(address.address_unlock_pubkey));
    EXPECT_EQ("f5ab48be22feda4817d5e4a269a4a47fdfd183d17bc3c7fab48cfa5c1f101b64ece7f49df5c1604209ce23af52410100",
        to_hex(address.address_find_pubkey));
    EXPECT_EQ("152f40023f50c5f3fb37f2c3c8c94bd8", to_hex(address.address_tag));
    EXPECT_EQ(SPEC_ALICE_RANDOM_ADDRESS, encode_jamtis_address(address, JamtisNetwork::MAINNET));
    EXPECT_EQ(address, decode_address(SPEC_ALICE_RANDOM_ADDRESS));

    // C.2.3: Bob's default address
    address = bob.address(j_default);
    EXPECT_EQ("1921162578acdec7eb7f136bc1b10c18cfc2e3d5ca3f7777e4a863f746437f4d15852853783bf52604a5c9b2b24735ae",
        to_hex(address.address_spend_pubkey));
    EXPECT_EQ("0b9c9cedbad0da2e405bb297df08c43f56d5473f9931ea3ec4cd03ec869baece0fb16dfa11c150da595d37523cc1d748",
        to_hex(address.address_unlock_pubkey));
    EXPECT_EQ("d3f5ccee50109e565d8ec579e421b3308dbc8bed7df8900b6e70efc00dbe9f7ed15b7306faa6c645f2974a01db647457",
        to_hex(address.address_find_pubkey));
    EXPECT_EQ("90a6ec9af1d255cd9969599b1fc41300", to_hex(address.address_tag));
    EXPECT_EQ(SPEC_BOB_DEFAULT_ADDRESS, encode_jamtis_address(address, JamtisNetwork::MAINNET));
    EXPECT_EQ(address, decode_address(SPEC_BOB_DEFAULT_ADDRESS));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, spec_vectors_coinbase_enote)
{
    // C.3.1
    const test_jamtis_keys alice(SPEC_ALICE_MASTER_SECRET);
    const address_index_t j = from_hex<address_index_t>("00000000-0000-0000-0000-000000000000");
    const JamtisDestinationV1 address = decode_address(SPEC_ALICE_DEFAULT_ADDRESS);
    const std::uint64_t block_index = 4000000;
    const xmr_amount amount = 600000000000;

    const input_context_t input_context = make_jamtis_input_context_coinbase(block_index);
    EXPECT_EQ("4300093d000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        to_hex(input_context));

    JamtisPaymentProposalV1 proposal{address, amount, {}};
    proposal.enote_ephemeral_privkey = from_hex<x383_secret_key_t>(
        "f0c63657dcb09267c876b176bb060ebda46487844ea36b798afb420f53040e55c12918bea05a88d598a4550214bc9c35");
    JamtisCoinbaseEnoteV1 enote;
    get_coinbase_enote_v1(proposal, block_index, enote);
    EXPECT_EQ("b59e160e17c9cf349ee06e2c340141894e7ad2d1aa4c29c4632c06ad3dc417f61f6b8cde2a5957ece39de6f427b2f64b",
        to_hex(enote.enote_ephemeral_pubkey));
    EXPECT_EQ("bb94b5fb3fb411df88338d2ed81b3cf771aaa3b89c69814f17c79166af144b848890d54987584944d78513e51fb064ff",
        to_hex(enote.onetime_address));
    EXPECT_EQ("95e123", to_hex(enote.view_tag));
    EXPECT_EQ("ff5754f1e4aab41f60052e714742e600", to_hex(enote.address_tag_enc));
    EXPECT_EQ(amount, enote.amount);

    // sender-receiver secrets
    x383_pubkey_t s_sender_receiver_1;
    x383_pubkey_t s_sender_receiver_2;
    ASSERT_TRUE(try_make_jamtis_shared_keys_sender(proposal.enote_ephemeral_privkey,
        address.address_find_pubkey,
        s_sender_receiver_1,
        s_sender_receiver_2));
    EXPECT_EQ("75dc25ffc15c5d708121637c6f936cfc5300425d0273690ee7ed98a317d32b4b2f059ff0c18e91fedc02015b4dbc1866",
        to_hex(s_sender_receiver_1));
    EXPECT_EQ("8cfd67f3afd00b313cbb24b5d3aa1a3a250c0742d90e144770e5d9e7541a8db5db69e2999f66d264e61e95c28d9f2130",
        to_hex(s_sender_receiver_2));
    crypto::hash s_sender_receiver_ctx;
    make_jamtis_contextualized_sender_receiver_secret(to_shared_secret_span(s_sender_receiver_1),
        to_shared_secret_span(s_sender_receiver_2),
        enote.enote_ephemeral_pubkey,
        input_context,
        JamtisEnoteType::PAYMENT,
        s_sender_receiver_ctx);
    EXPECT_EQ("2851c5419e365f7ff8fcbf4a186517eba538b336969991e8f984fa5c552e9277", to_hex(s_sender_receiver_ctx));

    // receiver side
    EXPECT_EQ(s_sender_receiver_1, receiver_s_sender_receiver_1(alice, enote.enote_ephemeral_pubkey));
    helios_secret_key_t address_spend_blinder;
    x383_secret_key_t address_dh_inverse_blinder;
    alice.address_blinders(j, address_spend_blinder, address_dh_inverse_blinder);
    x383_pubkey_t receiver_s_sender_receiver_2;
    ASSERT_TRUE(try_make_jamtis_shared_key_2_receiver(address_dh_inverse_blinder,
        alice.view_received().d_unlock_received,
        enote.enote_ephemeral_pubkey,
        receiver_s_sender_receiver_2));
    EXPECT_EQ(s_sender_receiver_2, receiver_s_sender_receiver_2);

    scan_result result;
    ASSERT_TRUE(try_scan_jamtis_coinbase_enote_receiver(enote,
        s_sender_receiver_1,
        alice.view_received(),
        result.sender_extension_g,
        result.sender_extension_t,
        result.address_spend_pubkey,
        result.address_index));
    EXPECT_EQ(j, result.address_index);
    EXPECT_EQ(address.address_spend_pubkey, result.address_spend_pubkey);
    EXPECT_EQ("15316aa3f7807323a11322b34695e1f3b3a667e2ea58348fdd954aa9556b916d411f2eba497166f1bffc47cb9cbac708",
        to_hex(result.sender_extension_g));
    EXPECT_EQ("8b751a59ec2dca8e34501acd22523c9a707b595f5674ece422b3079f7d9cd23b9bef99d5466abbd2fabb212e4e9d2e35",
        to_hex(result.sender_extension_t));
    EXPECT_EQ("ed81e323cb7430423babb51a365bb0f419f98fb242b2f6ca9d701c9ac5fe13e1730736fc0b21a1e67a3ea5cdd7bd08e5",
        to_hex(alice.key_image(j, result.sender_extension_g, result.sender_extension_t, enote.onetime_address)));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, spec_vectors_external_payment)
{
    // C.3.2
    const test_jamtis_keys alice(SPEC_ALICE_MASTER_SECRET);
    const test_jamtis_keys bob(SPEC_BOB_MASTER_SECRET);
    const crypto::key_image_384 spent_key_image = from_hex<crypto::key_image_384>(
        "ed81e323cb7430423babb51a365bb0f419f98fb242b2f6ca9d701c9ac5fe13e1730736fc0b21a1e67a3ea5cdd7bd08e5");
    EXPECT_EQ("52ed81e323cb7430423babb51a365bb0f419f98fb242b2f6ca9d701c9ac5fe13e1730736fc0b21a1e67a3ea5cdd7bd08e5",
        to_hex(make_jamtis_input_context(spent_key_image)));

    // output 0: external payment to Bob's default address
    const JamtisDestinationV1 bob_address = decode_address(SPEC_BOB_DEFAULT_ADDRESS);
    bool is_own;
    ASSERT_TRUE(try_check_jamtis_address_ownership(alice.view_received(), bob_address, is_own));
    EXPECT_FALSE(is_own);

    JamtisPaymentProposalV1 payment_proposal{bob_address, 400000000000, {}};
    payment_proposal.enote_ephemeral_privkey = from_hex<x383_secret_key_t>(
        "785bcde5a4cf7f18c158964922381528f941549599111fe25a9e8eb188f9875076a8e69e9d866cf76591e8c5f305660e");
    RCTOutputEnoteProposal payment_output;
    get_output_proposal_normal_v1(payment_proposal, spent_key_image, payment_output);
    const JamtisEnoteV1 &payment_enote = payment_output.enote;
    EXPECT_EQ("4591383eb850c41c4e41b2bc4d0fb68eb894e70d8bfb293e4167efb695ca638d509544f63b21de1084f45e88a993a116",
        to_hex(payment_enote.enote_ephemeral_pubkey));
    EXPECT_EQ("d6c8a5d96d397e63f2a1b3a611f6af510979f5ebcda3bc3b321846f6ce5da2d7adab79fd216b1bacb72113d9b4e71167",
        to_hex(payment_output.amount_blinding_factor));
    EXPECT_EQ("ad019eca7415b58ebc66ad0272ecdec0a3ef10d586c0b34427e68cd0753d43b1cb1dc4e024f64f71dcad61783e48bed7",
        to_hex(payment_enote.amount_commitment));
    EXPECT_EQ("bfbc3b2328ab8c1142fc341d8ab6390220e47c9a017577eea5002418de0d8af218a49224f21456cf74327a9020de353b",
        to_hex(payment_enote.onetime_address));
    EXPECT_EQ("6ee562", to_hex(payment_enote.view_tag));
    EXPECT_EQ("56603219786129cae9204131832da591", to_hex(payment_enote.address_tag_enc));
    EXPECT_EQ("db817181a6dafac3", to_hex(payment_enote.amount_enc));

    x383_pubkey_t s_sender_receiver_1;
    x383_pubkey_t s_sender_receiver_2;
    ASSERT_TRUE(try_make_jamtis_shared_keys_sender(payment_proposal.enote_ephemeral_privkey,
        bob_address.address_find_pubkey,
        s_sender_receiver_1,
        s_sender_receiver_2));
    EXPECT_EQ("953e606462b83a65beb70bbcd645ff58506ede18ad71a1a37ebbbf79d95251aea01926dd8cff5798017f0529e3cd8a5d",
        to_hex(s_sender_receiver_1));
    EXPECT_EQ("553eada385366b3f23de17885812159bbeddfbbd9c612070dd1dd3b6d923aba79715f38709275f80ded6fbe8afec086d",
        to_hex(s_sender_receiver_2));
    expect_enote_secrets(to_shared_secret_span(s_sender_receiver_1),
        to_shared_secret_span(s_sender_receiver_2),
        payment_enote,
        JamtisEnoteType::PAYMENT,
        "bcb0ed11a9e24fa5610b2ee72205756186b54bbb1f1854bde76232ad8f700494",
        "4a67a3379c6f8617e485b63a6c0ae645e354191b16ed75c4b8c930a2595593725894be7f92f334b059d9b951d4e9606c",
        "e4884bdbdcaf23dcbf0712733dcadc27876921b8eb2d58d03dc63880e17cbda649ea1807763cf02e0ded650187b30f78");

    // Bob scans the payment
    scan_result result;
    ASSERT_TRUE(try_scan_external(payment_enote, bob, result));
    EXPECT_EQ(address_index_t{}, result.address_index);
    EXPECT_EQ(400000000000, result.amount);
    EXPECT_EQ(to_hex(payment_output.amount_blinding_factor), to_hex(result.amount_blinding_factor));
    EXPECT_EQ("4a67a3379c6f8617e485b63a6c0ae645e354191b16ed75c4b8c930a2595593725894be7f92f334b059d9b951d4e9606c",
        to_hex(result.sender_extension_g));
    EXPECT_FALSE(try_scan_external(payment_enote, alice, result));
    EXPECT_FALSE(try_scan_internal(payment_enote, alice, &alice.keys.s_view_balance, result));

    // output 1: change to a fresh random address, sharing D_e with output 0
    const address_index_t j_change = from_hex<address_index_t>("39836534-5d7c-45e0-9796-6d5766ba014b");
    expect_address_secrets(alice, j_change,
        "b0321763e6d64694ead5d0ab6f4d69252e23c0470b618a0ab39a678e0354f08a",
        "c3c18bcf588a62f8357b4df9ff0a65bc3a40cc30c266bcdc0acee2092737c296",
        "d85441c14be7dceda3d1aa023b289b70447a1b70f352f7e54d3334d10de880cd21847fd78bd79f8716b02376d137994e",
        nullptr);
    const JamtisDestinationV1 change_address = alice.address(j_change);
    EXPECT_EQ("dfdbe23c06fe45288b1f640cfcd1e84823763874a1de5d194972d15435e657bc80f8c47ea437a5c16eab1fb04565cdc0",
        to_hex(change_address.address_spend_pubkey));
    EXPECT_EQ("67ce03303c6a68cf5f49d941bed5a7ec", to_hex(change_address.address_tag));
    ASSERT_TRUE(try_check_jamtis_address_ownership(alice.view_received(), change_address, is_own));
    EXPECT_TRUE(is_own);

    const JamtisPaymentProposalSelfSendV1 change_proposal{change_address,
        199000000000,
        JamtisEnoteType::CHANGE,
        payment_enote.enote_ephemeral_pubkey};
    RCTOutputEnoteProposal change_output;
    get_output_proposal_internal_v1(change_proposal, alice.keys.s_view_balance, spent_key_image, change_output);
    const JamtisEnoteV1 &change_enote = change_output.enote;
    EXPECT_EQ(payment_enote.enote_ephemeral_pubkey, change_enote.enote_ephemeral_pubkey);
    EXPECT_EQ("81d7d0c0a88feb8709ddd5ebeb94b9d372dba3f98693797ef6374df5a63bcb213350046dce370ba6fe68ed06f629ab7d",
        to_hex(change_output.amount_blinding_factor));
    EXPECT_EQ("cfa736189fde5374736133ed99fdc423b45cf114dd269a822cf149534a39a35fa7f1304ce13677cbbfc7bab58af95c18",
        to_hex(change_enote.amount_commitment));
    EXPECT_EQ("83313f5775bbea4c400326827af275449e8f0df6a56dd24b5473665c9bfe7e6c77f2c842252c2a1749d01b8a2e273455",
        to_hex(change_enote.onetime_address));
    EXPECT_EQ("07ec1e", to_hex(change_enote.view_tag));
    EXPECT_EQ("30826beae4ea335272091d09f3d51574", to_hex(change_enote.address_tag_enc));
    EXPECT_EQ("2ef188c63685097f", to_hex(change_enote.amount_enc));
    expect_enote_secrets(to_shared_secret_span(alice.view_received().s_find_received),
        to_shared_secret_span(alice.keys.s_view_balance),
        change_enote,
        JamtisEnoteType::CHANGE,
        "3090fb8e60991191e7387b9d1949b2bf0d87b9e1038b1266e7611f110ea63891",
        "98a69e917cd254074a1e9583d62d230eeca8760ee5872de008df3db70b7f6c5d4f3c128c621dd30591dedde782bcee7a",
        "ad7f18068d9dbe6758fd7385e4a5d253f58417b431e8a2dae153c442e2ba7993d6db75b92a6bdbcfe90fc05c3f61c03a");

    // Alice scans her change, which needs s_vb
    EXPECT_FALSE(try_scan_internal(change_enote, alice, nullptr, result));
    ASSERT_TRUE(try_scan_internal(change_enote, alice, &alice.keys.s_view_balance, result));
    EXPECT_EQ(JamtisEnoteType::CHANGE, result.enote_type);
    EXPECT_EQ(j_change, result.address_index);
    EXPECT_EQ(199000000000, result.amount);
    EXPECT_EQ("01e86dee5cb8cb3cfd9ee534beac72e3af8ebf30a1df4795c1c1f127c4012537c3c9d7f73752cb5e2613373beca0bedc",
        to_hex(alice.key_image(j_change, result.sender_extension_g, result.sender_extension_t,
            change_enote.onetime_address)));
    EXPECT_FALSE(try_scan_internal(change_enote, bob, &bob.keys.s_view_balance, result));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, spec_vectors_internal_payment)
{
    // C.3.3
    const test_jamtis_keys alice(SPEC_ALICE_MASTER_SECRET);
    const crypto::key_image_384 spent_key_image = from_hex<crypto::key_image_384>(
        "01e86dee5cb8cb3cfd9ee534beac72e3af8ebf30a1df4795c1c1f127c4012537c3c9d7f73752cb5e2613373beca0bedc");
    EXPECT_EQ("5201e86dee5cb8cb3cfd9ee534beac72e3af8ebf30a1df4795c1c1f127c4012537c3c9d7f73752cb5e2613373beca0bedc",
        to_hex(make_jamtis_input_context(spent_key_image)));

    // both outputs are internal: D_e = d_e B
    const x383_scalar_t enote_ephemeral_privkey = from_hex<x383_scalar_t>(
        "703eefa5c238d8ea48f76599653ccb66b4aa503af31a32b6d4063a411e416aff5926bb6b66bbae17a02076c5d3f72e0a");
    x383_pubkey_t enote_ephemeral_pubkey;
    ASSERT_TRUE(try_make_jamtis_enote_ephemeral_pubkey_internal(enote_ephemeral_privkey, enote_ephemeral_pubkey));
    EXPECT_EQ("67f8ba7160523a1006bce2fa8334d427e6fd468b63a8de3387d68fc7c9441b395fb90142e2d42191e3d79c63efddd443",
        to_hex(enote_ephemeral_pubkey));

    // output 0: internal payment to Alice's random address
    const JamtisDestinationV1 payment_address = decode_address(SPEC_ALICE_RANDOM_ADDRESS);
    bool is_own;
    ASSERT_TRUE(try_check_jamtis_address_ownership(alice.view_received(), payment_address, is_own));
    EXPECT_TRUE(is_own);

    const JamtisPaymentProposalSelfSendV1 payment_proposal{payment_address,
        100000000000,
        JamtisEnoteType::PAYMENT,
        enote_ephemeral_pubkey};
    RCTOutputEnoteProposal payment_output;
    get_output_proposal_internal_v1(payment_proposal, alice.keys.s_view_balance, spent_key_image, payment_output);
    const JamtisEnoteV1 &payment_enote = payment_output.enote;
    EXPECT_EQ("6c9f71a1ec942524191608f93e6b8118dfc149493b2247e032d6fe5277c381cca4a0c1a195a6b7b7595bba0d8a7fba7b",
        to_hex(payment_output.amount_blinding_factor));
    EXPECT_EQ("87fe929eb725a20a0692945cc69feb248d311404c45922aaf061115fa3b57409559f9b52ecba992601a982ad7ea2c496",
        to_hex(payment_enote.amount_commitment));
    EXPECT_EQ("4b06d3043198af794e066f998a8834e5f598f727db7b4002dbe1891852c5f1043733f9fdca11504d3c69bf98baf0fab7",
        to_hex(payment_enote.onetime_address));
    EXPECT_EQ("76dbcc", to_hex(payment_enote.view_tag));
    EXPECT_EQ("d31ed731490edf5702bcb168cd4db23a", to_hex(payment_enote.address_tag_enc));
    EXPECT_EQ("abcc709d83dbbb48", to_hex(payment_enote.amount_enc));
    expect_enote_secrets(to_shared_secret_span(alice.view_received().s_find_received),
        to_shared_secret_span(alice.view_received().s_view_received),
        payment_enote,
        JamtisEnoteType::PAYMENT,
        "29a456bfd00d4ef85886f4b2a5463fe1ff25095bc13d6dd028de77d8e5fc4e7c",
        "699785f4d997f8dd48558c09d76693709e517b936095c3f5464ae9850877626aa62d7d3167766c577575dc3618cb832a",
        "e10fd52e49482ec9a77ce361263d8c1d0e2b61186354350089ec0c229bbc03f987186818d6da5b72e37133834746b741");

    // internal payments are visible without s_vb
    scan_result result;
    ASSERT_TRUE(try_scan_internal(payment_enote, alice, nullptr, result));
    EXPECT_EQ(JamtisEnoteType::PAYMENT, result.enote_type);
    EXPECT_EQ(from_hex<address_index_t>("1928f296-ee6a-4c33-84b0-69f6f5801b9b"), result.address_index);
    EXPECT_EQ(100000000000, result.amount);

    // output 1: change to a fresh random address
    const address_index_t j_change = from_hex<address_index_t>("fe16f795-9a7b-4d4f-a616-1075b2d13b45");
    expect_address_secrets(alice, j_change,
        "b0600c97121e499b64c298845069ac4b10296db9680087b94e15d0eb4de23a8e",
        "2a793004bf4fcb0e6a20804ebe885c8464a0a7fb25e1cb92ae6e389cbcfc96ca",
        "cc276d8d59f03de363ba09953323f181cf02a9bbb8a65d1d7ac58f1fbd35b38e4c30e496ed471612abb3b0af2912dc30",
        nullptr);
    const JamtisDestinationV1 change_address = alice.address(j_change);
    EXPECT_EQ("e6a7ba3c000d950ed37e1a64fc2c1e997cc1f501be530bd12605246fcdd2defb0d78d0e83d6118df6719510cac1104f4",
        to_hex(change_address.address_spend_pubkey));
    EXPECT_EQ("4938b8235f02e75db852b17d35422ee2", to_hex(change_address.address_tag));

    const JamtisPaymentProposalSelfSendV1 change_proposal{change_address,
        98000000000,
        JamtisEnoteType::CHANGE,
        enote_ephemeral_pubkey};
    RCTOutputEnoteProposal change_output;
    get_output_proposal_internal_v1(change_proposal, alice.keys.s_view_balance, spent_key_image, change_output);
    const JamtisEnoteV1 &change_enote = change_output.enote;
    EXPECT_EQ("58edbdc62400cb3c3e107cf35f47b395b7e0143681e1802277ed1579215ebd561db6160a09c7befc3c7f10d19d663811",
        to_hex(change_output.amount_blinding_factor));
    EXPECT_EQ("9ad48a10ca4ec987c4720a9e2f27d9cd58be0a30cbb88663d811b97220c675214829f2baf1cbbb374193e2de5fd2460d",
        to_hex(change_enote.amount_commitment));
    EXPECT_EQ("418e955f2b8ad94ea68cef56a39d57370625ee70a61997ed1090a9c58116693936023c2f70a079bb77250909326832b5",
        to_hex(change_enote.onetime_address));
    EXPECT_EQ("bb5b7e", to_hex(change_enote.view_tag));
    EXPECT_EQ("cdc0879b2b1ca798bf696773a2b7d2dd", to_hex(change_enote.address_tag_enc));
    EXPECT_EQ("52bd09fcf15b8101", to_hex(change_enote.amount_enc));
    expect_enote_secrets(to_shared_secret_span(alice.view_received().s_find_received),
        to_shared_secret_span(alice.keys.s_view_balance),
        change_enote,
        JamtisEnoteType::CHANGE,
        "7f2d1452cb650bfc893a62c5f515a0c96422bc0958709d9b9a135bf0e2c3e008",
        "12f9f0e9bb063b2c29ca9ce199be41d68eab1e7d04721990aadfd55a7a58597d939e2e8bec8f1419bf2ab7c28b920003",
        "8cc746fe79300c797691f1ddcdb3bba5cfdca10d27d920befdbdf55fd8c99e5a7edd5ab8e0f95a14b63ceeb8eb9e1375");

    ASSERT_TRUE(try_scan_internal(change_enote, alice, &alice.keys.s_view_balance, result));
    EXPECT_EQ(JamtisEnoteType::CHANGE, result.enote_type);
    EXPECT_EQ(j_change, result.address_index);
    EXPECT_EQ(98000000000, result.amount);
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, address_decoding_errors)
{
    const std::string address = SPEC_ALICE_DEFAULT_ADDRESS;
    JamtisDestinationV1 destination;
    JamtisNetwork network;
    ASSERT_TRUE(try_decode_jamtis_address(address, destination, network));

    // checksum commits to network
    std::string modified = address;
    modified[4] = 't';
    EXPECT_FALSE(try_decode_jamtis_address(modified, destination, network));

    // corrupted payload
    modified = address;
    modified[100] = modified[100] == 'a' ? 'b' : 'a';
    EXPECT_FALSE(try_decode_jamtis_address(modified, destination, network));

    // corrupted checksum
    modified = address;
    modified[10] = modified[10] == 'a' ? 'b' : 'a';
    EXPECT_FALSE(try_decode_jamtis_address(modified, destination, network));

    // bad prefix, version, network, length
    modified = address;
    modified[0] = 'y';
    EXPECT_FALSE(try_decode_jamtis_address(modified, destination, network));
    modified = address;
    modified[3] = '2';
    EXPECT_FALSE(try_decode_jamtis_address(modified, destination, network));
    modified = address;
    modified[4] = 'x';
    EXPECT_FALSE(try_decode_jamtis_address(modified, destination, network));
    EXPECT_FALSE(try_decode_jamtis_address(address.substr(0, address.size() - 1), destination, network));
    EXPECT_FALSE(try_decode_jamtis_address(address + "1", destination, network));

    // K^j_1 not on the curve, or not canonical
    JamtisDestinationV1 invalid_destination = decode_address(SPEC_ALICE_DEFAULT_ADDRESS);
    invalid_destination.address_spend_pubkey = helios_point_t{};
    EXPECT_FALSE(try_decode_jamtis_address(encode_jamtis_address(invalid_destination, JamtisNetwork::MAINNET),
        destination, network));
    invalid_destination.address_spend_pubkey = fill_bytes<helios_point_t>(0xff);
    EXPECT_FALSE(try_decode_jamtis_address(encode_jamtis_address(invalid_destination, JamtisNetwork::MAINNET),
        destination, network));

    // M-383 pubkeys are not validated
    invalid_destination = decode_address(SPEC_ALICE_DEFAULT_ADDRESS);
    invalid_destination.address_unlock_pubkey = fill_bytes<x383_pubkey_t>(0xff);
    EXPECT_TRUE(try_decode_jamtis_address(encode_jamtis_address(invalid_destination, JamtisNetwork::MAINNET),
        destination, network));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, address_encoding_completeness)
{
    const test_jamtis_keys bob;
    for (const JamtisNetwork network : {JamtisNetwork::MAINNET, JamtisNetwork::TESTNET, JamtisNetwork::STAGENET})
    {
        const JamtisDestinationV1 destination = bob.address(gen_address_index());
        const std::string address = encode_jamtis_address(destination, network);
        EXPECT_EQ(247, address.size());
        EXPECT_EQ(0, address.compare(0, 4, "xmr1"));

        JamtisDestinationV1 decoded_destination;
        JamtisNetwork decoded_network;
        ASSERT_TRUE(try_decode_jamtis_address(address, decoded_destination, decoded_network));
        EXPECT_EQ(destination, decoded_destination);
        EXPECT_EQ(network, decoded_network);
    }
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, address_ownership)
{
    const test_jamtis_keys alice;
    const test_jamtis_keys bob;
    const JamtisDestinationV1 address_a = alice.address(gen_address_index());
    const JamtisDestinationV1 address_b = alice.address(gen_address_index());

    bool is_own;
    ASSERT_TRUE(try_check_jamtis_address_ownership(alice.view_received(), address_a, is_own));
    EXPECT_TRUE(is_own);
    ASSERT_TRUE(try_check_jamtis_address_ownership(bob.view_received(), address_a, is_own));
    EXPECT_FALSE(is_own);

    // mixing two of our addresses passes some checks but not all
    JamtisDestinationV1 corrupted = address_a;
    corrupted.address_spend_pubkey = address_b.address_spend_pubkey;
    EXPECT_FALSE(try_check_jamtis_address_ownership(alice.view_received(), corrupted, is_own));
    EXPECT_FALSE(is_own);

    corrupted = address_a;
    corrupted.address_tag = address_b.address_tag;
    EXPECT_FALSE(try_check_jamtis_address_ownership(alice.view_received(), corrupted, is_own));

    corrupted = address_a;
    corrupted.address_find_pubkey = address_b.address_find_pubkey;
    EXPECT_FALSE(try_check_jamtis_address_ownership(alice.view_received(), corrupted, is_own));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, address_derivation)
{
    const test_jamtis_keys bob;
    const address_index_t j1 = gen_address_index();
    const address_index_t j2 = gen_address_index();

    const JamtisDestinationV1 address_1 = bob.address(j1);
    EXPECT_EQ(address_1, bob.address(j1));
    EXPECT_EQ(j1, decrypt_jamtis_address_index(bob.view_received().s_cipher_tag, address_1.address_tag));

    const JamtisDestinationV1 address_2 = bob.address(j2);
    EXPECT_NE(address_1.address_tag, address_2.address_tag);
    EXPECT_NE(address_1.address_spend_pubkey, address_2.address_spend_pubkey);
    EXPECT_NE(address_1.address_unlock_pubkey, address_2.address_unlock_pubkey);
    EXPECT_NE(address_1.address_find_pubkey, address_2.address_find_pubkey);
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, ECDH_completeness)
{
    const test_jamtis_keys bob;
    const JamtisPaymentProposalV1 proposal = make_payment_proposal(bob.address(gen_address_index()), 0);

    x383_pubkey_t s_sender_receiver_1_sender;
    x383_pubkey_t s_sender_receiver_2_sender;
    ASSERT_TRUE(try_make_jamtis_shared_keys_sender(proposal.enote_ephemeral_privkey,
        proposal.destination.address_find_pubkey,
        s_sender_receiver_1_sender,
        s_sender_receiver_2_sender));

    const x383_pubkey_t enote_ephemeral_pubkey = get_enote_ephemeral_pubkey(proposal);
    EXPECT_EQ(s_sender_receiver_1_sender, receiver_s_sender_receiver_1(bob, enote_ephemeral_pubkey));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, main_external_scan_completeness)
{
    const test_jamtis_keys bob;
    const address_index_t j = gen_address_index();
    const JamtisDestinationV1 bob_address = bob.address(j);

    RCTOutputEnoteProposal output;
    get_output_proposal_normal_v1(make_payment_proposal(bob_address, 1000000),
        crypto::rand<crypto::key_image_384>(),
        output);
    EXPECT_EQ(1000000, output.amount);

    const x383_pubkey_t s_sender_receiver_1 = receiver_s_sender_receiver_1(bob, output.enote.enote_ephemeral_pubkey);
    EXPECT_TRUE(test_jamtis_view_tags(output.enote.onetime_address,
        output.enote.view_tag,
        s_sender_receiver_1,
        make_jamtis_input_context(output.enote.tx_first_key_image),
        bob.view_received().s_find_received));

    helios_secret_key_t recovered_sender_extension_g;
    helios_secret_key_t recovered_sender_extension_t;
    helios_point_t recovered_address_spend_pubkey;
    address_index_t recovered_address_index;
    xmr_amount recovered_amount;
    helios_secret_key_t recovered_amount_blinding_factor;
    ASSERT_TRUE(try_scan_jamtis_enote_external_receiver(output.enote,
        s_sender_receiver_1,
        bob.view_received(),
        recovered_sender_extension_g,
        recovered_sender_extension_t,
        recovered_address_spend_pubkey,
        recovered_address_index,
        recovered_amount,
        recovered_amount_blinding_factor));

    EXPECT_EQ(j, recovered_address_index);
    EXPECT_EQ(bob_address.address_spend_pubkey, recovered_address_spend_pubkey);
    EXPECT_EQ(1000000, recovered_amount);
    EXPECT_EQ(to_hex(output.amount_blinding_factor), to_hex(recovered_amount_blinding_factor));

    // Ko = K^j_1 + k^o_g G + k^o_t T
    helios_point_t sender_extension_g_G;
    helios_point_t sender_extension_t_T;
    helios_point_t sender_extension_pubkey;
    helios_point_t recomputed_onetime_address;
    ASSERT_TRUE(helios_scalarmult_G(recovered_sender_extension_g, sender_extension_g_G));
    ASSERT_TRUE(helios_scalarmult_T(recovered_sender_extension_t, sender_extension_t_T));
    ASSERT_TRUE(helios_add(sender_extension_g_G, sender_extension_t_T, sender_extension_pubkey));
    ASSERT_TRUE(helios_add(recovered_address_spend_pubkey, sender_extension_pubkey, recomputed_onetime_address));
    EXPECT_EQ(output.enote.onetime_address, recomputed_onetime_address);

    // not an internal enote
    xmr_amount amount;
    JamtisEnoteType enote_type;
    EXPECT_FALSE(try_scan_internal(output, bob, &bob.keys.s_view_balance, recovered_address_index, amount, enote_type));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, external_scan_wrong_wallet)
{
    const test_jamtis_keys bob;
    const test_jamtis_keys eve;

    RCTOutputEnoteProposal output;
    get_output_proposal_normal_v1(make_payment_proposal(bob.address(gen_address_index()), 5),
        crypto::rand<crypto::key_image_384>(),
        output);

    EXPECT_TRUE(try_scan_external(output, bob));
    EXPECT_FALSE(try_scan_external(output, eve));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, external_scan_janus)
{
    // mix the ECDH pubkeys of address A with the tag and spend pubkey of address B
    const test_jamtis_keys bob;
    const JamtisDestinationV1 address_a = bob.address(gen_address_index());
    const JamtisDestinationV1 address_b = bob.address(gen_address_index());

    JamtisDestinationV1 janus_destination = address_b;
    janus_destination.address_unlock_pubkey = address_a.address_unlock_pubkey;
    janus_destination.address_find_pubkey = address_a.address_find_pubkey;

    RCTOutputEnoteProposal output;
    get_output_proposal_normal_v1(make_payment_proposal(janus_destination, 777),
        crypto::rand<crypto::key_image_384>(),
        output);

    // s^1_sr matches, so the view tag matches...
    EXPECT_TRUE(test_jamtis_view_tags(output.enote.onetime_address,
        output.enote.view_tag,
        receiver_s_sender_receiver_1(bob, output.enote.enote_ephemeral_pubkey),
        make_jamtis_input_context(output.enote.tx_first_key_image),
        bob.view_received().s_find_received));

    // ...but s^2_sr doesn't, so the scan fails
    EXPECT_FALSE(try_scan_external(output, bob));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, external_scan_burning_bug)
{
    // copy the enote into another tx, which changes input_context
    const test_jamtis_keys bob;

    RCTOutputEnoteProposal output;
    get_output_proposal_normal_v1(make_payment_proposal(bob.address(gen_address_index()), 42),
        crypto::rand<crypto::key_image_384>(),
        output);
    EXPECT_TRUE(try_scan_external(output, bob));

    output.enote.tx_first_key_image = crypto::rand<crypto::key_image_384>();
    EXPECT_FALSE(try_scan_external(output, bob));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, external_scan_small_order_ephemeral_pubkey)
{
    const test_jamtis_keys bob;
    const address_index_t j = gen_address_index();
    const JamtisDestinationV1 bob_address = bob.address(j);

    // honest senders refuse d_e = 0
    JamtisPaymentProposalV1 proposal = make_payment_proposal(bob_address, 9);
    memset(proposal.enote_ephemeral_privkey.data, 0, sizeof(proposal.enote_ephemeral_privkey.data));
    RCTOutputEnoteProposal output;
    EXPECT_THROW(get_output_proposal_normal_v1(proposal, crypto::rand<crypto::key_image_384>(), output),
        invalid_point);

    // forge an enote with D_e = s^1_sr = s^2_sr = 0, which the receiver would otherwise reproduce
    const x383_pubkey_t zero{};
    const shared_secret_span_t zero_span = to_shared_secret_span(zero);
    JamtisEnoteV1 enote;
    enote.enote_ephemeral_pubkey = zero;
    enote.tx_first_key_image = crypto::rand<crypto::key_image_384>();
    const input_context_t input_context = make_jamtis_input_context(enote.tx_first_key_image);

    crypto::hash s_sender_receiver_ctx;
    make_jamtis_contextualized_sender_receiver_secret(zero_span, zero_span, zero, input_context,
        JamtisEnoteType::PAYMENT, s_sender_receiver_ctx);
    helios_secret_key_t amount_blinding_factor;
    make_jamtis_amount_blinding_factor(s_sender_receiver_ctx, 9, bob_address.address_spend_pubkey,
        amount_blinding_factor);
    enote.amount_commitment = commit_jamtis_amount(9, amount_blinding_factor);
    ASSERT_TRUE(try_make_jamtis_onetime_address(bob_address.address_spend_pubkey, s_sender_receiver_ctx,
        enote.amount_commitment, enote.onetime_address));
    enote.amount_enc = encrypt_jamtis_amount(9, s_sender_receiver_ctx, enote.onetime_address);
    enote.address_tag_enc = encrypt_jamtis_address_tag(bob_address.address_tag, zero_span, input_context,
        enote.onetime_address);
    make_jamtis_view_tag(zero_span, input_context, enote.onetime_address, enote.view_tag);

    x383_pubkey_t s_sender_receiver_1;
    EXPECT_FALSE(try_make_jamtis_shared_key_1_receiver(bob.view_received().d_find_received,
        enote.enote_ephemeral_pubkey,
        s_sender_receiver_1));

    EXPECT_FALSE(test_jamtis_view_tags(enote.onetime_address,
        enote.view_tag,
        zero,
        input_context,
        bob.view_received().s_find_received));

    helios_secret_key_t sender_extension_g;
    helios_secret_key_t sender_extension_t;
    helios_point_t address_spend_pubkey;
    address_index_t address_index;
    xmr_amount amount;
    EXPECT_FALSE(try_scan_jamtis_enote_external_receiver(enote,
        zero,
        bob.view_received(),
        sender_extension_g,
        sender_extension_t,
        address_spend_pubkey,
        address_index,
        amount,
        amount_blinding_factor));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, main_internal_scan_completeness)
{
    // 2-out tx: external payment to bob, change to alice, sharing D_e
    const test_jamtis_keys alice;
    const test_jamtis_keys bob;
    const crypto::key_image_384 tx_first_key_image = crypto::rand<crypto::key_image_384>();

    RCTOutputEnoteProposal payment_output;
    get_output_proposal_normal_v1(make_payment_proposal(bob.address(gen_address_index()), 600),
        tx_first_key_image,
        payment_output);

    const address_index_t j_change = gen_address_index();
    const JamtisPaymentProposalSelfSendV1 change_proposal{alice.address(j_change),
        400,
        JamtisEnoteType::CHANGE,
        payment_output.enote.enote_ephemeral_pubkey};
    RCTOutputEnoteProposal change_output;
    get_output_proposal_internal_v1(change_proposal, alice.keys.s_view_balance, tx_first_key_image, change_output);
    EXPECT_EQ(payment_output.enote.enote_ephemeral_pubkey, change_output.enote.enote_ephemeral_pubkey);

    // alice finds her change with the internal view tag
    EXPECT_TRUE(test_jamtis_view_tags(change_output.enote.onetime_address,
        change_output.enote.view_tag,
        receiver_s_sender_receiver_1(alice, change_output.enote.enote_ephemeral_pubkey),
        make_jamtis_input_context(tx_first_key_image),
        alice.view_received().s_find_received));

    // alice scans her change with s_vb
    address_index_t recovered_address_index;
    xmr_amount recovered_amount;
    JamtisEnoteType recovered_enote_type;
    ASSERT_TRUE(try_scan_internal(change_output,
        alice,
        &alice.keys.s_view_balance,
        recovered_address_index,
        recovered_amount,
        recovered_enote_type));
    EXPECT_EQ(j_change, recovered_address_index);
    EXPECT_EQ(400, recovered_amount);
    EXPECT_EQ(JamtisEnoteType::CHANGE, recovered_enote_type);

    // alice can't scan her change without s_vb
    EXPECT_FALSE(try_scan_internal(change_output,
        alice,
        nullptr,
        recovered_address_index,
        recovered_amount,
        recovered_enote_type));

    // bob scans his payment, but not alice's change
    EXPECT_TRUE(try_scan_external(payment_output, bob));
    EXPECT_FALSE(try_scan_external(change_output, bob));
    EXPECT_FALSE(try_scan_internal(change_output,
        bob,
        &bob.keys.s_view_balance,
        recovered_address_index,
        recovered_amount,
        recovered_enote_type));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, internal_payment_scan_completeness)
{
    const test_jamtis_keys alice;
    const address_index_t j = gen_address_index();

    x383_secret_key_t enote_ephemeral_privkey;
    gen_scalar_m(enote_ephemeral_privkey);
    x383_pubkey_t enote_ephemeral_pubkey;
    ASSERT_TRUE(try_make_jamtis_enote_ephemeral_pubkey_internal(enote_ephemeral_privkey, enote_ephemeral_pubkey));

    const JamtisPaymentProposalSelfSendV1 proposal{alice.address(j), 123, JamtisEnoteType::PAYMENT, enote_ephemeral_pubkey};
    RCTOutputEnoteProposal output;
    get_output_proposal_internal_v1(proposal, alice.keys.s_view_balance, crypto::rand<crypto::key_image_384>(), output);

    // internal payments are visible without s_vb
    address_index_t recovered_address_index;
    xmr_amount recovered_amount;
    JamtisEnoteType recovered_enote_type;
    ASSERT_TRUE(try_scan_internal(output, alice, nullptr, recovered_address_index, recovered_amount, recovered_enote_type));
    EXPECT_EQ(j, recovered_address_index);
    EXPECT_EQ(123, recovered_amount);
    EXPECT_EQ(JamtisEnoteType::PAYMENT, recovered_enote_type);
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_ref, main_coinbase_scan_completeness)
{
    const test_jamtis_keys miner;
    const address_index_t j = gen_address_index();
    const std::uint64_t block_index = 3000000;

    JamtisCoinbaseEnoteV1 enote;
    get_coinbase_enote_v1(make_payment_proposal(miner.address(j), 600000000000), block_index, enote);
    EXPECT_EQ(600000000000, enote.amount);
    EXPECT_EQ(block_index, enote.block_index);

    const x383_pubkey_t s_sender_receiver_1 = receiver_s_sender_receiver_1(miner, enote.enote_ephemeral_pubkey);

    helios_secret_key_t recovered_sender_extension_g;
    helios_secret_key_t recovered_sender_extension_t;
    helios_point_t recovered_address_spend_pubkey;
    address_index_t recovered_address_index;
    ASSERT_TRUE(try_scan_jamtis_coinbase_enote_receiver(enote,
        s_sender_receiver_1,
        miner.view_received(),
        recovered_sender_extension_g,
        recovered_sender_extension_t,
        recovered_address_spend_pubkey,
        recovered_address_index));
    EXPECT_EQ(j, recovered_address_index);

    // extensions are bound to the amount
    JamtisCoinbaseEnoteV1 modified_enote = enote;
    modified_enote.amount += 1;
    EXPECT_FALSE(try_scan_jamtis_coinbase_enote_receiver(modified_enote,
        s_sender_receiver_1,
        miner.view_received(),
        recovered_sender_extension_g,
        recovered_sender_extension_t,
        recovered_address_spend_pubkey,
        recovered_address_index));

    // view tag is bound to the block index
    modified_enote = enote;
    modified_enote.block_index += 1;
    EXPECT_FALSE(try_scan_jamtis_coinbase_enote_receiver(modified_enote,
        s_sender_receiver_1,
        miner.view_received(),
        recovered_sender_extension_g,
        recovered_sender_extension_t,
        recovered_address_spend_pubkey,
        recovered_address_index));
}
//----------------------------------------------------------------------------------------------------------------------
