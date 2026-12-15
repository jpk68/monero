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
#include "string_tools.h"

#include <cstdint>
#include <cstring>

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
////
// mock_curve_backend
// - NOT secure: points and scalars are both elements of Z_p, p = 2^31 - 1, with generators G=2, H=3, T=5, B=7
// - preserves the algebra that Jamtis relies on, so we can test the protocol before Helios-383 and M-383 exist
///
class mock_curve_backend final : public CurveBackend
{
public:
    static constexpr std::uint64_t P = 2147483647;

    bool helios_scalarmult_G(const helios_scalar_t &k, helios_point_t &P_out) const override
    { return store(mul(load(&k), 2), P_out); }
    bool helios_scalarmult_H(const helios_scalar_t &k, helios_point_t &P_out) const override
    { return store(mul(load(&k), 3), P_out); }
    bool helios_scalarmult_T(const helios_scalar_t &k, helios_point_t &P_out) const override
    { return store(mul(load(&k), 5), P_out); }
    bool helios_scalarmult(const helios_scalar_t &k, const helios_point_t &Q, helios_point_t &P_out) const override
    { return store(mul(load(&k), load(&Q)), P_out); }
    bool helios_add(const helios_point_t &A, const helios_point_t &B, helios_point_t &P_out) const override
    { return store((load(&A) + load(&B)) % P, P_out); }
    bool x383_scalarmult_base(const x383_scalar_t &d, x383_pubkey_t &D_out) const override
    { return store(mul(load(&d), 7), D_out); }
    bool x383_scalarmult(const x383_scalar_t &d, const x383_pubkey_t &D, x383_pubkey_t &D_out) const override
    { return store(mul(load(&d), load(&D)), D_out); }
    bool x383_scalar_div(const x383_scalar_t &d1, const x383_scalar_t &d2, x383_scalar_t &q_out) const override
    {
        const std::uint64_t v = load(&d2);
        return v != 0 && store(mul(load(&d1), pow(v, P - 2)), q_out);
    }

private:
    // 384-bit little-endian integer mod p
    static std::uint64_t load(const void *bytes)
    {
        const unsigned char *b = static_cast<const unsigned char*>(bytes);
        std::uint64_t acc = 0;
        for (std::size_t i = 48; i-- > 0;)
            acc = (acc * 256 + b[i]) % P;
        return acc;
    }
    template <typename T>
    static bool store(const std::uint64_t v, T &out)
    {
        static_assert(sizeof(T) == 48);
        memset(&out, 0, sizeof(T));
        for (std::size_t i = 0; i < 8; ++i)
            reinterpret_cast<unsigned char*>(&out)[i] = static_cast<unsigned char>(v >> (8*i));
        return true;
    }
    static std::uint64_t mul(const std::uint64_t a, const std::uint64_t b) { return (a * b) % P; }
    static std::uint64_t pow(std::uint64_t base, std::uint64_t e)
    {
        std::uint64_t res = 1;
        for (base %= P; e; e >>= 1, base = mul(base, base))
            if (e & 1)
                res = mul(res, base);
        return res;
    }
};

static const mock_curve_backend s_mock_curve_backend;
//----------------------------------------------------------------------------------------------------------------------
struct mock_jamtis_keys
{
    helios_secret_key_t k_prove_spend;
    JamtisViewAllKeys keys;

    mock_jamtis_keys()
    {
        crypto::secret_key s_master;
        crypto::rand(sizeof(s_master.data), reinterpret_cast<unsigned char*>(s_master.data));
        make_jamtis_keys_from_master(s_master, k_prove_spend, keys);
    }

    JamtisDestinationV1 address(const address_index_t &j) const
    {
        JamtisDestinationV1 destination;
        make_jamtis_address_v1(keys.view_received, j, destination);
        return destination;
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
static x383_pubkey_t receiver_s_sender_receiver_1(const mock_jamtis_keys &keys, const x383_pubkey_t &enote_ephemeral_pubkey)
{
    x383_pubkey_t s_sender_receiver_1;
    EXPECT_TRUE(try_make_jamtis_shared_key_1_receiver(keys.keys.view_received.d_find_received,
        enote_ephemeral_pubkey,
        s_sender_receiver_1));
    return s_sender_receiver_1;
}
//----------------------------------------------------------------------------------------------------------------------
static bool try_scan_external(const RCTOutputEnoteProposal &output, const mock_jamtis_keys &keys)
{
    helios_secret_key_t sender_extension_g;
    helios_secret_key_t sender_extension_t;
    helios_point_t address_spend_pubkey;
    address_index_t address_index;
    xmr_amount amount;
    helios_secret_key_t amount_blinding_factor;
    return try_scan_jamtis_enote_external_receiver(output.enote,
        receiver_s_sender_receiver_1(keys, output.enote.enote_ephemeral_pubkey),
        keys.keys.view_received,
        sender_extension_g,
        sender_extension_t,
        address_spend_pubkey,
        address_index,
        amount,
        amount_blinding_factor);
}
//----------------------------------------------------------------------------------------------------------------------
static bool try_scan_internal(const RCTOutputEnoteProposal &output,
    const mock_jamtis_keys &keys,
    const crypto::secret_key *s_view_balance,
    address_index_t &address_index_out,
    xmr_amount &amount_out,
    JamtisEnoteType &enote_type_out)
{
    helios_secret_key_t sender_extension_g;
    helios_secret_key_t sender_extension_t;
    helios_point_t address_spend_pubkey;
    helios_secret_key_t amount_blinding_factor;
    return try_scan_jamtis_enote_internal_receiver(output.enote,
        keys.keys.view_received,
        s_view_balance,
        sender_extension_g,
        sender_extension_t,
        address_spend_pubkey,
        address_index_out,
        amount_out,
        amount_blinding_factor,
        enote_type_out);
}
//----------------------------------------------------------------------------------------------------------------------
class jamtis_core_mock : public ::testing::Test
{
protected:
    ScopedCurveBackend m_curve_backend{s_mock_curve_backend};
};
//----------------------------------------------------------------------------------------------------------------------
} //anonymous namespace
//----------------------------------------------------------------------------------------------------------------------
// known-answer values were generated independently with Python's hashlib.blake2b(person=b"Monero")
//----------------------------------------------------------------------------------------------------------------------
TEST(jamtis_core, account_secrets_kat)
{
    const crypto::secret_key s_master = test_master_secret();

    helios_secret_key_t k_prove_spend;
    make_jamtis_provespend_key(s_master, k_prove_spend);
    EXPECT_EQ("46ab093ab47bb7a4072aa8b6ed9322543547b64d5d75eb27f67b1ede6286a73fa6ca6832b9ff3f609670f8c848670c4f",
        to_hex(k_prove_spend));

    crypto::secret_key s_view_balance;
    make_jamtis_viewbalance_secret(s_master, s_view_balance);
    EXPECT_EQ("21b441b8dfb09f38765aa533c7cb11e6a4e8c0c17daa07327a4d47b4b0eb111a", to_hex(s_view_balance));

    crypto::secret_key s_generate_image_preimage;
    make_jamtis_generateimage_preimage(s_view_balance, s_generate_image_preimage);
    EXPECT_EQ("46f79e5f3d8a1a12f07395fb7608a3ca837278e3449b6cb7e271dd5c2776363d", to_hex(s_generate_image_preimage));

    crypto::secret_key s_view_received;
    make_jamtis_viewreceived_secret(s_view_balance, s_view_received);
    EXPECT_EQ("4d8f295258ffb0ceb617166cc09b5552cbccd2d1a7e1f1036cfb8c10ca2b3c80", to_hex(s_view_received));

    x383_secret_key_t d_unlock_received;
    make_jamtis_unlockreceived_key(s_view_received, d_unlock_received);
    EXPECT_EQ("c8db6da351e89fe8bf90c732014d495cea05dc4f24ce13f62744951deec75bd650f9a0bd6ce4c57d469d818c50fe7876",
        to_hex(d_unlock_received));

    crypto::secret_key s_find_received;
    make_jamtis_findreceived_secret(s_view_received, s_find_received);
    EXPECT_EQ("4476fff914e5ebda7e1d9b332d338932bcab2d32e29162489500a874e0396fd9", to_hex(s_find_received));

    x383_secret_key_t d_find_received;
    make_jamtis_findreceived_key(s_find_received, d_find_received);
    EXPECT_EQ("48dfb14dd7d05ad3734875731447c1fad795caef1e42a3975aaa38da9546da0aab8cdb75970bfaba851a4c0314efe417",
        to_hex(d_find_received));

    crypto::secret_key s_generate_address;
    make_jamtis_generateaddress_secret(s_view_received, s_generate_address);
    EXPECT_EQ("1e5ad776076d81e26bf763256e300b4034eaef30f0e170b0a5d017a57aaed96d", to_hex(s_generate_address));

    cipher_tag_secret_t s_cipher_tag;
    make_jamtis_ciphertag_secret(s_generate_address, s_cipher_tag);
    EXPECT_EQ("4198e372485669cef56c7fa503c890da", to_hex(s_cipher_tag));

    address_index_t j;
    for (std::size_t i = 0; i < sizeof(j.bytes); ++i)
        j.bytes[i] = static_cast<unsigned char>(i);
    crypto::secret_key address_index_preimage_1;
    make_jamtis_address_index_preimage_1(s_generate_address, j, address_index_preimage_1);
    EXPECT_EQ("a9936575ac4f750ab4d4d49ae7d2da08052288ef16c1447db611974ddafb749a", to_hex(address_index_preimage_1));
}
//----------------------------------------------------------------------------------------------------------------------
TEST(jamtis_core, enote_components_kat)
{
    const crypto::secret_key s_master = test_master_secret();
    crypto::secret_key s_view_balance;
    crypto::secret_key s_view_received;
    crypto::secret_key s_find_received;
    make_jamtis_viewbalance_secret(s_master, s_view_balance);
    make_jamtis_viewreceived_secret(s_view_balance, s_view_received);
    make_jamtis_findreceived_secret(s_view_received, s_find_received);

    const x383_pubkey_t s_sender_receiver_1 = fill_bytes<x383_pubkey_t>(0xaa);
    const helios_point_t onetime_address = fill_bytes<helios_point_t>(0xbb);
    const input_context_t input_context = make_jamtis_input_context_coinbase(123456);

    view_tag_t view_tag;
    make_jamtis_view_tag(to_shared_secret_span(s_sender_receiver_1), input_context, onetime_address, view_tag);
    EXPECT_EQ("0487ee", to_hex(view_tag));

    encrypted_address_tag_t address_tag_mask;
    make_jamtis_address_tag_encryption_mask(to_shared_secret_span(s_find_received),
        input_context,
        onetime_address,
        address_tag_mask);
    EXPECT_EQ("fd470c3316f84743527f675562c464e6", to_hex(address_tag_mask));

    crypto::hash s_sender_receiver_ctx;
    make_jamtis_contextualized_sender_receiver_secret(to_shared_secret_span(s_find_received),
        to_shared_secret_span(s_view_balance),
        s_sender_receiver_1,
        input_context,
        JamtisEnoteType::CHANGE,
        s_sender_receiver_ctx);
    EXPECT_EQ("0a2786b9f8b1968363af936119134d7382da95a0bc666ae3eeecf60cb43299ac", to_hex(s_sender_receiver_ctx));

    const xmr_amount amount = 1234567890123;
    const encrypted_amount_t amount_enc = encrypt_jamtis_amount(amount, s_sender_receiver_ctx, onetime_address);
    EXPECT_EQ("10267f3af2690cf0", to_hex(amount_enc));
    EXPECT_EQ(amount, decrypt_jamtis_amount(amount_enc, s_sender_receiver_ctx, onetime_address));

    helios_secret_key_t amount_blinding_factor;
    make_jamtis_amount_blinding_factor(s_sender_receiver_ctx, amount, onetime_address, amount_blinding_factor);
    EXPECT_EQ("ee0e80e7061ff4bb71aaccc3c1ff6303dcfd8baa8ca37ec16acf8520cf837d4a96e35f5ed84babddd81cc9fa60092e62",
        to_hex(amount_blinding_factor));
}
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
        helios_scalar_t x;
        ASSERT_TRUE(epee::string_tools::hex_to_pod(test_case.first, x));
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
    // FIPS-197 Appendix C.1
    unsigned char key[16], plaintext[16], ciphertext[16], decrypted[16];
    ASSERT_TRUE(epee::string_tools::hex_to_pod("000102030405060708090a0b0c0d0e0f", key));
    ASSERT_TRUE(epee::string_tools::hex_to_pod("00112233445566778899aabbccddeeff", plaintext));

    block_encrypt(key, plaintext, ciphertext);
    EXPECT_EQ("69c4e0d86a7b0430d8cdb78070b4c55a", to_hex(ciphertext));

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
TEST(jamtis_core, address_encoding_spec_example)
{
    const std::string address = "xmr1mK7AsXPjjbmx5W4z6YrGVvaKsDatSd6XN83zJYVxFJX1aiJ6TwNAbVm5QeyMGwYQK9W7x5DP7LUhp6L5"
        "eb8YvSHY6QjUbCTxnXotXFvjSTLv9ZscHjNeKqU7hM5tn8K2Gbnz6hJWFcVXtYimiwnrPhjVHURVt3uZxgkLRocb8DH25WnsPNVB1f9ynd6"
        "mjf3wkrmdBFR7mbzrWUBy1ze5AqP2TQWTKFfF1Y8twRfAV6w1DYB4d2k";

    JamtisDestinationV1 destination;
    JamtisNetwork network;
    ASSERT_TRUE(try_decode_jamtis_address(address, destination, network));
    EXPECT_EQ(JamtisNetwork::MAINNET, network);
    EXPECT_EQ(address, encode_jamtis_address(destination, network));
    EXPECT_EQ("xmr1mK7AsXPjjbmx5W4z6YrGVvaKsD", get_jamtis_address_visual_prefix(address));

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
}
//----------------------------------------------------------------------------------------------------------------------
TEST(jamtis_core, address_encoding_completeness)
{
    for (const JamtisNetwork network : {JamtisNetwork::MAINNET, JamtisNetwork::TESTNET, JamtisNetwork::STAGENET})
    {
        const JamtisDestinationV1 destination = gen_jamtis_address_v1();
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
TEST(jamtis_core, curve_ops_not_implemented)
{
    helios_secret_key_t k_prove_spend;
    JamtisViewAllKeys keys;
    EXPECT_THROW(make_jamtis_keys_from_master(test_master_secret(), k_prove_spend, keys), not_implemented_384);

    x383_pubkey_t D;
    EXPECT_THROW(x383_scalarmult_base(x383_scalar_t{}, D), not_implemented_384);
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_mock, address_derivation)
{
    const mock_jamtis_keys bob;
    const address_index_t j1 = gen_address_index();
    const address_index_t j2 = gen_address_index();

    const JamtisDestinationV1 address_1 = bob.address(j1);
    EXPECT_EQ(address_1, bob.address(j1));
    EXPECT_EQ(j1, decrypt_jamtis_address_index(bob.keys.view_received.s_cipher_tag, address_1.address_tag));

    const JamtisDestinationV1 address_2 = bob.address(j2);
    EXPECT_NE(address_1.address_tag, address_2.address_tag);
    EXPECT_NE(address_1.address_spend_pubkey, address_2.address_spend_pubkey);
    EXPECT_NE(address_1.address_unlock_pubkey, address_2.address_unlock_pubkey);
    EXPECT_NE(address_1.address_find_pubkey, address_2.address_find_pubkey);
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_mock, ECDH_completeness)
{
    const mock_jamtis_keys bob;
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
TEST_F(jamtis_core_mock, main_external_scan_completeness)
{
    const mock_jamtis_keys bob;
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
        bob.keys.view_received.s_find_received));

    helios_secret_key_t recovered_sender_extension_g;
    helios_secret_key_t recovered_sender_extension_t;
    helios_point_t recovered_address_spend_pubkey;
    address_index_t recovered_address_index;
    xmr_amount recovered_amount;
    helios_secret_key_t recovered_amount_blinding_factor;
    ASSERT_TRUE(try_scan_jamtis_enote_external_receiver(output.enote,
        s_sender_receiver_1,
        bob.keys.view_received,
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
TEST_F(jamtis_core_mock, external_scan_wrong_wallet)
{
    const mock_jamtis_keys bob;
    const mock_jamtis_keys eve;

    RCTOutputEnoteProposal output;
    get_output_proposal_normal_v1(make_payment_proposal(bob.address(gen_address_index()), 5),
        crypto::rand<crypto::key_image_384>(),
        output);

    EXPECT_TRUE(try_scan_external(output, bob));
    EXPECT_FALSE(try_scan_external(output, eve));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_mock, external_scan_janus)
{
    // mix the ECDH pubkeys of address A with the tag and spend pubkey of address B
    const mock_jamtis_keys bob;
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
        bob.keys.view_received.s_find_received));

    // ...but s^2_sr doesn't, so the scan fails
    EXPECT_FALSE(try_scan_external(output, bob));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_mock, external_scan_burning_bug)
{
    // copy the enote into another tx, which changes input_context
    const mock_jamtis_keys bob;

    RCTOutputEnoteProposal output;
    get_output_proposal_normal_v1(make_payment_proposal(bob.address(gen_address_index()), 42),
        crypto::rand<crypto::key_image_384>(),
        output);
    EXPECT_TRUE(try_scan_external(output, bob));

    output.enote.tx_first_key_image = crypto::rand<crypto::key_image_384>();
    EXPECT_FALSE(try_scan_external(output, bob));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_mock, external_scan_small_order_ephemeral_pubkey)
{
    const mock_jamtis_keys bob;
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
    EXPECT_FALSE(try_make_jamtis_shared_key_1_receiver(bob.keys.view_received.d_find_received,
        enote.enote_ephemeral_pubkey,
        s_sender_receiver_1));

    EXPECT_FALSE(test_jamtis_view_tags(enote.onetime_address,
        enote.view_tag,
        zero,
        input_context,
        bob.keys.view_received.s_find_received));

    helios_secret_key_t sender_extension_g;
    helios_secret_key_t sender_extension_t;
    helios_point_t address_spend_pubkey;
    address_index_t address_index;
    xmr_amount amount;
    EXPECT_FALSE(try_scan_jamtis_enote_external_receiver(enote,
        zero,
        bob.keys.view_received,
        sender_extension_g,
        sender_extension_t,
        address_spend_pubkey,
        address_index,
        amount,
        amount_blinding_factor));
}
//----------------------------------------------------------------------------------------------------------------------
TEST_F(jamtis_core_mock, main_internal_scan_completeness)
{
    // 2-out tx: external payment to bob, change to alice, sharing D_e
    const mock_jamtis_keys alice;
    const mock_jamtis_keys bob;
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
        alice.keys.view_received.s_find_received));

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
TEST_F(jamtis_core_mock, internal_payment_scan_completeness)
{
    const mock_jamtis_keys alice;
    const address_index_t j = gen_address_index();

    x383_secret_key_t enote_ephemeral_privkey;
    gen_scalar_m(enote_ephemeral_privkey);
    x383_pubkey_t enote_ephemeral_pubkey;
    ASSERT_TRUE(x383_scalarmult_base(enote_ephemeral_privkey, enote_ephemeral_pubkey));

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
TEST_F(jamtis_core_mock, main_coinbase_scan_completeness)
{
    const mock_jamtis_keys miner;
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
        miner.keys.view_received,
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
        miner.keys.view_received,
        recovered_sender_extension_g,
        recovered_sender_extension_t,
        recovered_address_spend_pubkey,
        recovered_address_index));

    // view tag is bound to the block index
    modified_enote = enote;
    modified_enote.block_index += 1;
    EXPECT_FALSE(try_scan_jamtis_coinbase_enote_receiver(modified_enote,
        s_sender_receiver_1,
        miner.keys.view_received,
        recovered_sender_extension_g,
        recovered_sender_extension_t,
        recovered_address_spend_pubkey,
        recovered_address_index));
}
//----------------------------------------------------------------------------------------------------------------------
