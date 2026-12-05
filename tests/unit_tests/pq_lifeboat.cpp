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

#include <cstring>
#include <string>
#include <vector>

#include "crypto/slh_dsa.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/pq_lifeboat.h"
#include "cryptonote_config.h"
#include "string_tools.h"

#include "slhdsa-c/slh_dsa.h"

#include "pq_lifeboat_vectors.h"

using namespace cryptonote;
namespace slh = crypto::slh_dsa;

namespace
{
  std::string unhex(const char *hex)
  {
    std::string out;
    EXPECT_TRUE(epee::string_tools::parse_hexstr_to_binbuff(std::string(hex), out));
    return out;
  }

  const uint8_t *u8(const std::string &s) { return reinterpret_cast<const uint8_t *>(s.data()); }

  pq_lifeboat::key_pair keys_from_byte(const unsigned char b)
  {
    unsigned char seed[slh::SEED_SIZE];
    std::memset(seed, b, sizeof(seed));
    return pq_lifeboat::key_pair::from_seed(seed);
  }

  crypto::hash fake_hash(const unsigned char b)
  {
    crypto::hash h;
    std::memset(h.data, b, sizeof(h.data));
    return h;
  }

  // Shared fixture data: signing with SLH-DSA-128s is slow (~100s of ms), so build once.
  struct fixture
  {
    pq_lifeboat::key_pair alice = keys_from_byte(1);
    pq_lifeboat::key_pair bob = keys_from_byte(2);
    txin_pq in_a{fake_hash(0xaa), 0, 7000};
    txin_pq in_b{fake_hash(0xbb), 3, 5000};
    std::vector<pq_lifeboat::resolved_input> resolved_for(const transaction &tx) const
    {
      std::vector<pq_lifeboat::resolved_input> r;
      for (const auto &in : tx.vin)
      {
        const txin_pq &p = boost::get<txin_pq>(in);
        const bool is_a = p.prev_tx == in_a.prev_tx;
        r.push_back({is_a ? in_a.amount : in_b.amount, is_a ? alice.address() : bob.address()});
      }
      return r;
    }
    transaction tx;
    fixture()
    {
      std::vector<pq_lifeboat::source> sources{{in_a, &alice}, {in_b, &bob}};
      std::vector<pq_lifeboat::destination> dests{{bob.address(), 9000}, {alice.address(), 2900}};
      EXPECT_TRUE(pq_lifeboat::construct_tx(sources, dests, 100, {}, tx, true));
    }
  };
  const fixture &fx()
  {
    static const fixture f;
    return f;
  }

  bool semantics_ok(const transaction &tx)
  {
    std::string err;
    return pq_lifeboat::check_semantics(tx, err);
  }

  bool witnesses_ok(const transaction &tx, const std::vector<pq_lifeboat::resolved_input> &r)
  {
    std::string err;
    return pq_lifeboat::check_input_witnesses(tx, r, err);
  }
}

//-------------------------------------------------------------------------------------------------
// SLH-DSA: the vendored implementation and parameter set against NIST ACVP vectors
//-------------------------------------------------------------------------------------------------
TEST(pq_lifeboat, slh_dsa_sizes)
{
  EXPECT_EQ(slh_pk_sz(&slh_dsa_sha2_128s), slh::PUBLIC_KEY_SIZE);
  EXPECT_EQ(slh_sk_sz(&slh_dsa_sha2_128s), slh::SECRET_KEY_SIZE);
  EXPECT_EQ(slh_sig_sz(&slh_dsa_sha2_128s), slh::SIGNATURE_SIZE);
  EXPECT_EQ(sizeof(slh::public_key), slh::PUBLIC_KEY_SIZE);
  EXPECT_EQ(sizeof(slh::signature), slh::SIGNATURE_SIZE);
}

TEST(pq_lifeboat, slh_dsa_acvp_keygen)
{
  const std::string sk_seed = unhex(KAT_KEYGEN_SK_SEED), sk_prf = unhex(KAT_KEYGEN_SK_PRF),
    pk_seed = unhex(KAT_KEYGEN_PK_SEED), expected_pk = unhex(KAT_KEYGEN_PK);
  uint8_t sk[slh::SECRET_KEY_SIZE], pk[slh::PUBLIC_KEY_SIZE];
  ASSERT_EQ(0, slh_keygen_internal(sk, pk, u8(sk_seed), u8(sk_prf), u8(pk_seed), &slh_dsa_sha2_128s));
  EXPECT_EQ(0, std::memcmp(pk, expected_pk.data(), sizeof(pk)));
}

TEST(pq_lifeboat, slh_dsa_acvp_sigver_and_siggen)
{
  const std::string sk = unhex(KAT_SIGVER_SK), pk = unhex(KAT_SIGVER_PK), addrnd = unhex(KAT_SIGVER_ADDRND),
    msg = unhex(KAT_SIGVER_MSG), ctx = unhex(KAT_SIGVER_CTX), sig = unhex(KAT_SIGVER_SIG);
  ASSERT_EQ(sig.size(), slh::SIGNATURE_SIZE);

  EXPECT_EQ(1, slh_verify(u8(msg), msg.size(), u8(sig), sig.size(), u8(ctx), ctx.size(), u8(pk), &slh_dsa_sha2_128s));

  // any single-bit change must fail
  std::string bad_sig = sig; bad_sig[100] ^= 1;
  EXPECT_EQ(0, slh_verify(u8(msg), msg.size(), u8(bad_sig), bad_sig.size(), u8(ctx), ctx.size(), u8(pk), &slh_dsa_sha2_128s));
  std::string bad_msg = msg; bad_msg[0] ^= 1;
  EXPECT_EQ(0, slh_verify(u8(bad_msg), bad_msg.size(), u8(sig), sig.size(), u8(ctx), ctx.size(), u8(pk), &slh_dsa_sha2_128s));
  std::string bad_ctx = ctx; bad_ctx[0] ^= 1;
  EXPECT_EQ(0, slh_verify(u8(msg), msg.size(), u8(sig), sig.size(), u8(bad_ctx), bad_ctx.size(), u8(pk), &slh_dsa_sha2_128s));

  // hedged signing with the vector's additional randomness reproduces the vector's signature
  std::vector<uint8_t> resig(slh::SIGNATURE_SIZE);
  ASSERT_EQ(slh::SIGNATURE_SIZE, slh_sign(resig.data(), u8(msg), msg.size(), u8(ctx), ctx.size(), u8(sk), u8(addrnd), &slh_dsa_sha2_128s));
  EXPECT_EQ(0, std::memcmp(resig.data(), sig.data(), sig.size()));
}

//-------------------------------------------------------------------------------------------------
// SLH-DSA wrapper
//-------------------------------------------------------------------------------------------------
TEST(pq_lifeboat, slh_dsa_wrapper)
{
  const pq_lifeboat::key_pair &a = fx().alice, &b = fx().bob;
  EXPECT_TRUE(keys_from_byte(1).pk == a.pk); // deterministic keygen
  EXPECT_TRUE(a.pk != b.pk);

  const crypto::hash msg = fake_hash(0x42);
  slh::signature sig_det, sig_det2, sig_hedged;
  ASSERT_TRUE(slh::sign(msg, a.sk, sig_det, true));
  ASSERT_TRUE(slh::sign(msg, a.sk, sig_det2, true));
  ASSERT_TRUE(slh::sign(msg, a.sk, sig_hedged, false));
  EXPECT_EQ(0, std::memcmp(&sig_det, &sig_det2, sizeof(sig_det)));
  EXPECT_NE(0, std::memcmp(&sig_det, &sig_hedged, sizeof(sig_det)));

  EXPECT_TRUE(slh::verify(msg, a.pk, sig_det));
  EXPECT_TRUE(slh::verify(msg, a.pk, sig_hedged));
  EXPECT_FALSE(slh::verify(fake_hash(0x43), a.pk, sig_det));
  EXPECT_FALSE(slh::verify(msg, b.pk, sig_det));
  slh::signature bad = sig_det;
  bad.data[slh::SIGNATURE_SIZE - 1] ^= 0x80;
  EXPECT_FALSE(slh::verify(msg, a.pk, bad));

  // the Monero context string is bound: the same signature doesn't verify under an empty context
  EXPECT_EQ(0, slh_verify(reinterpret_cast<const uint8_t *>(msg.data), sizeof(msg.data), sig_det.data,
      sizeof(sig_det.data), nullptr, 0, a.pk.data, &slh_dsa_sha2_128s));
}

//-------------------------------------------------------------------------------------------------
// Transactions
//-------------------------------------------------------------------------------------------------
TEST(pq_lifeboat, construct_and_verify)
{
  const transaction &tx = fx().tx;
  EXPECT_TRUE(pq_lifeboat::is_pq_tx(tx));
  EXPECT_TRUE(semantics_ok(tx));
  EXPECT_TRUE(witnesses_ok(tx, fx().resolved_for(tx)));
  EXPECT_EQ(get_tx_fee(tx), 100);
  EXPECT_EQ(tx.vin.size(), 2);
  EXPECT_EQ(tx.rct_signatures.p.pq_witnesses.size(), 2);
}

TEST(pq_lifeboat, serialization_roundtrip)
{
  const transaction &tx = fx().tx;
  const blobdata blob = tx_to_blob(tx);
  // prefix + fee + 2 * (32 + 7856) bytes of witnesses
  EXPECT_GT(blob.size(), 2 * sizeof(rct::pq_input_witness));

  transaction tx2;
  crypto::hash h2;
  ASSERT_TRUE(parse_and_validate_tx_from_blob(blob, tx2, h2));
  EXPECT_EQ(h2, get_transaction_hash(tx));
  EXPECT_TRUE(semantics_ok(tx2));
  EXPECT_TRUE(witnesses_ok(tx2, fx().resolved_for(tx2)));
  ASSERT_EQ(tx2.rct_signatures.p.pq_witnesses.size(), 2);
  EXPECT_EQ(0, std::memcmp(&tx2.rct_signatures.p.pq_witnesses[1], &tx.rct_signatures.p.pq_witnesses[1], sizeof(rct::pq_input_witness)));

  // truncated blobs must not parse
  transaction tx3;
  EXPECT_FALSE(parse_and_validate_tx_from_blob(blob.substr(0, blob.size() - 1), tx3));
  // trailing garbage must not parse either
  EXPECT_FALSE(parse_and_validate_tx_from_blob(blob + "x", tx3));
}

TEST(pq_lifeboat, pruning)
{
  const transaction &tx = fx().tx;
  const blobdata blob = tx_to_blob(tx);

  transaction pruned;
  ASSERT_TRUE(parse_and_validate_tx_base_from_blob(blob, pruned));
  EXPECT_TRUE(pruned.pruned);
  EXPECT_TRUE(pruned.rct_signatures.p.pq_witnesses.empty());
  EXPECT_EQ(pruned.rct_signatures.txnFee, 100);
  EXPECT_TRUE(semantics_ok(pruned)); // a pruned tx must carry no witnesses

  crypto::hash h;
  ASSERT_TRUE(get_pruned_transaction_hash(pruned, get_transaction_prunable_hash(tx), h));
  EXPECT_EQ(h, get_transaction_hash(tx));

  EXPECT_EQ(get_pruned_transaction_weight(pruned), get_transaction_weight(tx));
}

TEST(pq_lifeboat, spent_tags)
{
  const txin_pq a{fake_hash(1), 0, 1}, a_other_amount{fake_hash(1), 0, 2}, b{fake_hash(1), 1, 1}, c{fake_hash(2), 0, 1};
  // depends on the outpoint only
  EXPECT_EQ(pq_lifeboat::spent_tag(a), pq_lifeboat::spent_tag(a_other_amount));
  EXPECT_NE(pq_lifeboat::spent_tag(a), pq_lifeboat::spent_tag(b));
  EXPECT_NE(pq_lifeboat::spent_tag(a), pq_lifeboat::spent_tag(c));

  crypto::key_image ki;
  ASSERT_TRUE(get_input_spent_key(txin_v(a), ki));
  EXPECT_EQ(ki, pq_lifeboat::spent_tag(a));
  EXPECT_FALSE(get_input_spent_key(txin_v(txin_gen{1}), ki));
}

//-------------------------------------------------------------------------------------------------
// Semantic rejections
//-------------------------------------------------------------------------------------------------
TEST(pq_lifeboat, reject_inflation)
{
  transaction tx = fx().tx;
  tx.vout[0].amount += 1; // outputs + fee > inputs
  EXPECT_FALSE(semantics_ok(tx));

  tx = fx().tx;
  tx.rct_signatures.txnFee += 1;
  EXPECT_FALSE(semantics_ok(tx));

  tx = fx().tx;
  tx.rct_signatures.txnFee -= 1; // burning is also rejected: exact balance only
  EXPECT_FALSE(semantics_ok(tx));

  // input amount lies (claims more than the referenced output holds): caught by the witness check
  tx = fx().tx;
  boost::get<txin_pq>(tx.vin[0]).amount += 1;
  tx.vout[0].amount += 1;
  EXPECT_TRUE(semantics_ok(tx));
  EXPECT_FALSE(witnesses_ok(tx, fx().resolved_for(tx)));
}

TEST(pq_lifeboat, reject_overflow)
{
  transaction tx = fx().tx;
  boost::get<txin_pq>(tx.vin[0]).amount = std::numeric_limits<uint64_t>::max();
  boost::get<txin_pq>(tx.vin[1]).amount = 2;
  tx.vout[0].amount = 1;
  tx.vout[1].amount = 1;
  tx.rct_signatures.txnFee = 0;
  EXPECT_FALSE(semantics_ok(tx));

  tx = fx().tx;
  tx.vout[0].amount = std::numeric_limits<uint64_t>::max();
  EXPECT_FALSE(semantics_ok(tx));
}

TEST(pq_lifeboat, reject_bad_inputs)
{
  // duplicate input
  transaction tx = fx().tx;
  tx.vin[1] = tx.vin[0];
  tx.vout[0].amount = boost::get<txin_pq>(tx.vin[0]).amount * 2 - tx.vout[1].amount - tx.rct_signatures.txnFee;
  EXPECT_FALSE(semantics_ok(tx));

  // unsorted inputs
  tx = fx().tx;
  std::swap(tx.vin[0], tx.vin[1]);
  std::swap(tx.rct_signatures.p.pq_witnesses[0], tx.rct_signatures.p.pq_witnesses[1]);
  EXPECT_FALSE(semantics_ok(tx));

  // ring input mixed in
  tx = fx().tx;
  txin_to_key tk;
  tk.amount = boost::get<txin_pq>(tx.vin[1]).amount;
  tk.key_offsets = {0};
  tx.vin[1] = tk;
  EXPECT_FALSE(semantics_ok(tx));

  // no inputs / too many inputs
  tx = fx().tx;
  tx.vin.clear();
  tx.rct_signatures.p.pq_witnesses.clear();
  EXPECT_FALSE(semantics_ok(tx));
  tx = fx().tx;
  tx.vin.resize(pq_lifeboat::MAX_INPUTS + 1, tx.vin[0]);
  EXPECT_FALSE(semantics_ok(tx));
}

TEST(pq_lifeboat, reject_bad_outputs)
{
  // legacy output in a PQ tx (one-way rule)
  transaction tx = fx().tx;
  tx.vout[1].target = txout_to_tagged_key{};
  EXPECT_FALSE(semantics_ok(tx));

  // zero-amount output
  tx = fx().tx;
  tx.rct_signatures.txnFee += tx.vout[1].amount;
  tx.vout[1].amount = 0;
  EXPECT_FALSE(semantics_ok(tx));

  // nonzero unlock time
  tx = fx().tx;
  tx.unlock_time = 1;
  EXPECT_FALSE(semantics_ok(tx));
}

TEST(pq_lifeboat, reject_ringct_payload)
{
  transaction tx = fx().tx;
  tx.rct_signatures.outPk.resize(tx.vout.size());
  EXPECT_FALSE(semantics_ok(tx));

  tx = fx().tx;
  tx.rct_signatures.p.CLSAGs.resize(1);
  EXPECT_FALSE(semantics_ok(tx));

  tx = fx().tx;
  tx.rct_signatures.p.pq_witnesses.pop_back();
  EXPECT_FALSE(semantics_ok(tx));
}

//-------------------------------------------------------------------------------------------------
// Witness (spend authorization) rejections
//-------------------------------------------------------------------------------------------------
TEST(pq_lifeboat, reject_bad_witnesses)
{
  const auto resolved = fx().resolved_for(fx().tx);

  // swapped witnesses: revealed keys don't match the outputs' committed pk hashes
  transaction tx = fx().tx;
  std::swap(tx.rct_signatures.p.pq_witnesses[0], tx.rct_signatures.p.pq_witnesses[1]);
  EXPECT_FALSE(witnesses_ok(tx, resolved));

  // corrupted signature
  tx = fx().tx;
  tx.rct_signatures.p.pq_witnesses[0].sig.data[17] ^= 1;
  EXPECT_FALSE(witnesses_ok(tx, resolved));

  // changing anything signed (here: extra) after signing invalidates the signatures
  tx = fx().tx;
  tx.extra.push_back(0);
  tx.invalidate_hashes();
  EXPECT_TRUE(semantics_ok(tx));
  EXPECT_FALSE(witnesses_ok(tx, resolved));

  // redirecting an output after signing
  tx = fx().tx;
  boost::get<txout_to_pq_key>(tx.vout[0].target).pk_hash = fake_hash(0x66);
  tx.invalidate_hashes();
  EXPECT_FALSE(witnesses_ok(tx, resolved));

  // a thief with their own key can't spend an output locked to someone else's key
  pq_lifeboat::key_pair mallory = keys_from_byte(9);
  transaction stolen;
  ASSERT_TRUE(pq_lifeboat::construct_tx({{fx().in_a, &mallory}}, {{mallory.address(), 6900}}, 100, {}, stolen, true));
  EXPECT_TRUE(semantics_ok(stolen));
  EXPECT_FALSE(witnesses_ok(stolen, {{fx().in_a.amount, fx().alice.address()}}));
}

//-------------------------------------------------------------------------------------------------
// Output type gating
//-------------------------------------------------------------------------------------------------
TEST(pq_lifeboat, output_type_gating)
{
  // a coinbase paying to PQ outputs: only from the fork, and all outputs must be PQ
  transaction cb;
  cb.version = 2;
  cb.vin.push_back(txin_gen{123});
  tx_out o;
  o.amount = 1000;
  o.target = txout_to_pq_key{fx().alice.address()};
  cb.vout.push_back(o);
  cb.rct_signatures.type = rct::RCTTypeNull;
  EXPECT_FALSE(check_output_types(cb, HF_VERSION_PQ_LIFEBOAT - 1));
  EXPECT_TRUE(check_output_types(cb, HF_VERSION_PQ_LIFEBOAT));
  cb.vout[0].amount = 0; // unspendable (zero-amount inputs are invalid), so rejected outright
  EXPECT_FALSE(check_output_types(cb, HF_VERSION_PQ_LIFEBOAT));
  cb.vout[0].amount = 1000;
  tx_out legacy;
  legacy.amount = 1000;
  legacy.target = txout_to_tagged_key{};
  cb.vout.push_back(legacy);
  EXPECT_FALSE(check_output_types(cb, HF_VERSION_PQ_LIFEBOAT));

  // a RingCT tx can't create PQ outputs (that would be the future migration turnstile)
  transaction rct_tx = fx().tx;
  rct_tx.rct_signatures.type = rct::RCTTypeBulletproofPlus;
  EXPECT_FALSE(check_output_types(rct_tx, HF_VERSION_PQ_LIFEBOAT));

  // PQ txs: gated on the fork
  EXPECT_FALSE(check_output_types(fx().tx, HF_VERSION_PQ_LIFEBOAT - 1));
  EXPECT_TRUE(check_output_types(fx().tx, HF_VERSION_PQ_LIFEBOAT));

  // check_outs_valid knows PQ outputs carry no curve point
  EXPECT_TRUE(check_outs_valid(fx().tx));
}
