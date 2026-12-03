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

#include "chaingen.h"
#include "pq_lifeboat.h"

#include <map>
#include <set>

#include "cryptonote_basic/pq_lifeboat.h"

using namespace cryptonote;

namespace
{
  constexpr uint8_t HF = HF_VERSION_PQ_LIFEBOAT;
  constexpr uint64_t TS_START = 1338224400;
  // ~8 kB per input; this is comfortably above the minimum per-byte fee in these tests
  constexpr uint64_t FEE = 100000000000;

  pq_lifeboat::key_pair keys(const unsigned char b)
  {
    unsigned char seed[crypto::slh_dsa::SEED_SIZE];
    memset(seed, b, sizeof(seed));
    return pq_lifeboat::key_pair::from_seed(seed);
  }

  txin_pq outpoint(const transaction &src, const size_t index)
  {
    return txin_pq{get_transaction_hash(src), index, src.vout.at(index).amount};
  }

  // Append the next block (at `hf`) to `prev`. If pq_coinbase_to is set, the coinbase (incl. fees)
  // pays to that PQ address instead of the legacy miner account.
  bool next_block(test_generator &gen, std::vector<test_event_entry> &events, const block &prev,
      const account_base &miner, block &out, const uint8_t hf, const crypto::hash *pq_coinbase_to = nullptr,
      const std::vector<transaction> &txs = {})
  {
    std::vector<crypto::hash> hashes;
    uint64_t fees = 0;
    size_t txs_weight = 0;
    for (const transaction &tx : txs)
    {
      hashes.push_back(get_transaction_hash(tx));
      fees += get_tx_fee(tx);
      txs_weight += get_transaction_weight(tx);
    }

    int flags = test_generator::bf_major_ver | test_generator::bf_minor_ver | test_generator::bf_timestamp
      | test_generator::bf_hf_version | test_generator::bf_tx_hashes | test_generator::bf_tx_fees | test_generator::bf_max_outs;
    transaction miner_tx;
    if (pq_coinbase_to)
    {
      std::vector<size_t> weights;
      gen.get_last_n_block_weights(weights, get_block_hash(prev), CRYPTONOTE_REWARD_BLOCKS_WINDOW);
      CHECK_AND_ASSERT_MES(construct_miner_tx(get_block_height(prev) + 1, epee::misc_utils::median(weights),
          gen.get_already_generated_coins(prev), txs_weight, fees, miner.get_keys().m_account_address, miner_tx,
          blobdata(), 1, hf), false, "construct_miner_tx failed");
      for (tx_out &o : miner_tx.vout)
        o.target = txout_to_pq_key{*pq_coinbase_to};
      miner_tx.invalidate_hashes();
      flags |= test_generator::bf_miner_tx;
    }

    CHECK_AND_ASSERT_MES(gen.construct_block_manually(out, prev, miner, flags, hf, hf,
        prev.timestamp + DIFFICULTY_BLOCKS_ESTIMATE_TIMESPAN * 2, crypto::hash(), 0, miner_tx, hashes, txs_weight,
        1, hf, fees), false, "construct_block_manually failed");
    events.push_back(out);
    return true;
  }

  bool rewind(test_generator &gen, std::vector<test_event_entry> &events, block &last, const account_base &miner, const size_t n)
  {
    for (size_t i = 0; i < n; ++i)
    {
      block b;
      if (!next_block(gen, events, last, miner, b, HF))
        return false;
      last = b;
    }
    return true;
  }

  transaction pq_tx(const std::vector<pq_lifeboat::source> &sources, const std::vector<pq_lifeboat::destination> &dests, const uint64_t fee = FEE)
  {
    transaction tx;
    if (!pq_lifeboat::construct_tx(sources, dests, fee, {}, tx))
      throw std::runtime_error("construct_tx failed");
    return tx;
  }

  // (Re)sign every input of tx, regardless of whether it's semantically valid. Lets tests build
  // validly-signed but invalid transactions (e.g. inflation).
  void resign(transaction &tx, const std::vector<const pq_lifeboat::key_pair *> &signers)
  {
    tx.invalidate_hashes();
    const crypto::hash msg = pq_lifeboat::signature_hash(tx);
    tx.rct_signatures.p.pq_witnesses.resize(signers.size());
    for (size_t i = 0; i < signers.size(); ++i)
    {
      tx.rct_signatures.p.pq_witnesses[i].pk = signers[i]->pk;
      if (!crypto::slh_dsa::sign(msg, signers[i]->sk, tx.rct_signatures.p.pq_witnesses[i].sig))
        throw std::runtime_error("sign failed");
    }
    tx.invalidate_hashes();
  }

  // Common setup: genesis, one block whose coinbase pays Alice's PQ address, then enough blocks
  // to unlock it.
  struct setup
  {
    account_base miner;
    block genesis, alice_cb_block, last;
    pq_lifeboat::key_pair alice = keys(1), bob = keys(2), carol = keys(3), mallory = keys(66);

    bool init(test_generator &gen, std::vector<test_event_entry> &events)
    {
      miner.generate();
      gen.construct_block(genesis, miner, TS_START);
      events.push_back(genesis);
      const crypto::hash a = alice.address();
      if (!next_block(gen, events, genesis, miner, alice_cb_block, HF, &a))
        return false;
      last = alice_cb_block;
      return rewind(gen, events, last, miner, CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW);
    }
    const transaction &alice_cb() const { return alice_cb_block.miner_tx; }
  };
}

//----------------------------------------------------------------------------------------------------------------------
// Base
//----------------------------------------------------------------------------------------------------------------------
gen_pq_lifeboat_base::gen_pq_lifeboat_base()
  : m_invalid_tx_index(0)
  , m_invalid_block_index(0)
{
  REGISTER_CALLBACK_METHOD(gen_pq_lifeboat_base, mark_invalid_tx);
  REGISTER_CALLBACK_METHOD(gen_pq_lifeboat_base, mark_invalid_block);
  REGISTER_CALLBACK_METHOD(gen_pq_lifeboat_base, check_pq_state);
  REGISTER_CALLBACK_METHOD(gen_pq_lifeboat_base, check_pool_empty);
  REGISTER_CALLBACK_METHOD(gen_pq_lifeboat_base, check_pool_not_empty);
}

bool gen_pq_lifeboat_base::check_tx_verification_context(const tx_verification_context& tvc, bool tx_added, size_t event_idx, const transaction& /*tx*/)
{
  if (m_invalid_tx_index == event_idx)
    return tvc.m_verifivation_failed;
  else
    return !tvc.m_verifivation_failed && tx_added;
}

bool gen_pq_lifeboat_base::check_block_verification_context(const block_verification_context& bvc, size_t event_idx, const block& /*block*/)
{
  if (m_invalid_block_index == event_idx)
    return bvc.m_verifivation_failed;
  else
    return !bvc.m_verifivation_failed;
}

bool gen_pq_lifeboat_base::mark_invalid_tx(core& /*c*/, size_t ev_index, const std::vector<test_event_entry>& /*events*/)
{
  m_invalid_tx_index = ev_index + 1;
  return true;
}

bool gen_pq_lifeboat_base::mark_invalid_block(core& /*c*/, size_t ev_index, const std::vector<test_event_entry>& /*events*/)
{
  m_invalid_block_index = ev_index + 1;
  return true;
}

bool gen_pq_lifeboat_base::check_pool_empty(core& c, size_t /*ev_index*/, const std::vector<test_event_entry>& /*events*/)
{
  DEFINE_TESTS_ERROR_CONTEXT("gen_pq_lifeboat_base::check_pool_empty");
  CHECK_EQ(c.get_pool_transactions_count(), 0);
  return true;
}

bool gen_pq_lifeboat_base::check_pool_not_empty(core& c, size_t /*ev_index*/, const std::vector<test_event_entry>& /*events*/)
{
  DEFINE_TESTS_ERROR_CONTEXT("gen_pq_lifeboat_base::check_pool_not_empty");
  CHECK_TEST_CONDITION(c.get_pool_transactions_count() > 0);
  return true;
}

bool gen_pq_lifeboat_base::check_pq_state(core& c, size_t /*ev_index*/, const std::vector<test_event_entry>& events)
{
  DEFINE_TESTS_ERROR_CONTEXT("gen_pq_lifeboat_base::check_pq_state");
  BlockchainDB &db = c.get_blockchain_storage().get_db();

  // 1. Supply audit by plain rescan of the main chain
  std::map<std::pair<crypto::hash, uint64_t>, uint64_t> utxos;
  std::set<crypto::key_image> spent;
  uint64_t minted = 0, burned_as_fees = 0;
  for (uint64_t h = 0; h < db.height(); ++h)
  {
    const block b = db.get_block_from_height(h);
    const crypto::hash cb_hash = get_transaction_hash(b.miner_tx);
    for (size_t i = 0; i < b.miner_tx.vout.size(); ++i)
    {
      if (b.miner_tx.vout[i].target.type() != typeid(txout_to_pq_key))
        continue;
      minted += b.miner_tx.vout[i].amount;
      utxos[{cb_hash, i}] = b.miner_tx.vout[i].amount;
    }
    for (const crypto::hash &th : b.tx_hashes)
    {
      transaction tx;
      CHECK_TEST_CONDITION(db.get_tx(th, tx));
      if (!pq_lifeboat::is_pq_tx(tx))
        continue;
      burned_as_fees += get_tx_fee(tx);
      for (const txin_v &in : tx.vin)
      {
        const txin_pq &p = boost::get<txin_pq>(in);
        const auto it = utxos.find({p.prev_tx, p.prev_out_index});
        CHECK_TEST_CONDITION(it != utxos.end());     // spends only existing, unspent PQ outputs
        CHECK_EQ(it->second, p.amount);              // with the right amount
        utxos.erase(it);
        CHECK_TEST_CONDITION(spent.insert(pq_lifeboat::spent_tag(p)).second);
      }
      for (size_t i = 0; i < tx.vout.size(); ++i)
        utxos[{th, i}] = tx.vout[i].amount;
    }
  }
  uint64_t unspent = 0;
  for (const auto &u : utxos)
    unspent += u.second;
  MINFO("PQ supply audit: minted " << print_money(minted) << " = unspent " << print_money(unspent) << " + fees " << print_money(burned_as_fees));
  CHECK_EQ(minted, unspent + burned_as_fees);

  // 2. DB spent-tag state matches the main chain exactly
  for (const crypto::key_image &tag : spent)
    CHECK_TEST_CONDITION(db.has_key_image(tag));
  for (const test_event_entry &ev : events)
  {
    std::vector<transaction> txs;
    if (ev.type() == typeid(transaction))
      txs.push_back(boost::get<transaction>(ev));
    else if (ev.type() == typeid(std::vector<transaction>))
      txs = boost::get<std::vector<transaction>>(ev);
    for (const transaction &tx : txs)
      for (const txin_v &in : tx.vin)
        if (in.type() == typeid(txin_pq))
        {
          const crypto::key_image tag = pq_lifeboat::spent_tag(boost::get<txin_pq>(in));
          if (!spent.count(tag))
            CHECK_TEST_CONDITION(!db.has_key_image(tag));
        }
  }
  return true;
}

//----------------------------------------------------------------------------------------------------------------------
// Tests
//----------------------------------------------------------------------------------------------------------------------
bool gen_pq_lifeboat_valid_spends::generate(std::vector<test_event_entry>& events) const
{
  test_generator gen;
  setup s;
  CHECK_AND_ASSERT_MES(s.init(gen, events), false, "setup failed");
  DO_CALLBACK(events, "check_pq_state");

  // Alice -> Bob 10 XMR, change to Alice
  const uint64_t cb_amount = s.alice_cb().vout[0].amount;
  const transaction tx1 = pq_tx({{outpoint(s.alice_cb(), 0), &s.alice}},
      {{s.bob.address(), 10000000000000}, {s.alice.address(), cb_amount - 10000000000000 - FEE}});
  events.push_back(tx1);
  block b_tx1;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_tx1, HF, nullptr, {tx1}), false, "");
  s.last = b_tx1;
  DO_CALLBACK(events, "check_pool_empty");
  DO_CALLBACK(events, "check_pq_state");

  // after the minimum age, Bob -> Carol; this block's coinbase (incl. the fee) also pays Carol's PQ address
  CHECK_AND_ASSERT_MES(rewind(gen, events, s.last, s.miner, CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE), false, "");
  const transaction tx2 = pq_tx({{outpoint(tx1, 0), &s.bob}}, {{s.carol.address(), 10000000000000 - FEE}});
  events.push_back(tx2);
  const crypto::hash carol = s.carol.address();
  block b_tx2;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_tx2, HF, &carol, {tx2}), false, "");
  DO_CALLBACK(events, "check_pool_empty");
  DO_CALLBACK(events, "check_pq_state");
  return true;
}

bool gen_pq_lifeboat_valid_multi_io::generate(std::vector<test_event_entry>& events) const
{
  test_generator gen;
  setup s;
  s.miner.generate();
  gen.construct_block(s.genesis, s.miner, TS_START);
  events.push_back(s.genesis);

  // three PQ coinbases: two to Alice, one to Bob
  const crypto::hash a = s.alice.address(), b = s.bob.address();
  block cb1, cb2, cb3;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.genesis, s.miner, cb1, HF, &a), false, "");
  CHECK_AND_ASSERT_MES(next_block(gen, events, cb1, s.miner, cb2, HF, &b), false, "");
  CHECK_AND_ASSERT_MES(next_block(gen, events, cb2, s.miner, cb3, HF, &a), false, "");
  s.last = cb3;
  CHECK_AND_ASSERT_MES(rewind(gen, events, s.last, s.miner, CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW), false, "");

  // one tx, three inputs from two different signers, five outputs
  const uint64_t total = cb1.miner_tx.vout[0].amount + cb2.miner_tx.vout[0].amount + cb3.miner_tx.vout[0].amount;
  const uint64_t each = (total - 2 * FEE) / 5;
  const uint64_t last_out = total - 2 * FEE - 4 * each;
  const transaction tx = pq_tx(
      {{outpoint(cb1.miner_tx, 0), &s.alice}, {outpoint(cb2.miner_tx, 0), &s.bob}, {outpoint(cb3.miner_tx, 0), &s.alice}},
      {{s.carol.address(), each}, {s.carol.address(), each}, {s.bob.address(), each}, {s.alice.address(), each}, {s.mallory.address(), last_out}},
      2 * FEE);
  events.push_back(tx);
  block b_tx;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_tx, HF, nullptr, {tx}), false, "");
  DO_CALLBACK(events, "check_pool_empty");
  DO_CALLBACK(events, "check_pq_state");
  return true;
}

bool gen_pq_lifeboat_double_spend_chain::generate(std::vector<test_event_entry>& events) const
{
  test_generator gen;
  setup s;
  CHECK_AND_ASSERT_MES(s.init(gen, events), false, "setup failed");
  const uint64_t cb_amount = s.alice_cb().vout[0].amount;

  const transaction tx1 = pq_tx({{outpoint(s.alice_cb(), 0), &s.alice}}, {{s.bob.address(), cb_amount - FEE}});
  events.push_back(tx1);
  block b_tx1;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_tx1, HF, nullptr, {tx1}), false, "");
  s.last = b_tx1;

  // Alice tries to spend the same output again (validly signed, different destination)
  const transaction tx1b = pq_tx({{outpoint(s.alice_cb(), 0), &s.alice}}, {{s.carol.address(), cb_amount - FEE}});
  DO_CALLBACK(events, "mark_invalid_tx");
  events.push_back(tx1b);

  // ...and via a block (as if a miner included it)
  SET_EVENT_VISITOR_SETT(events, event_visitor_settings::set_txs_keeped_by_block);
  events.push_back(tx1b);
  SET_EVENT_VISITOR_SETT(events, 0);
  DO_CALLBACK(events, "mark_invalid_block");
  block b_bad;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_bad, HF, nullptr, {tx1b}), false, "");
  DO_CALLBACK(events, "check_pq_state");
  return true;
}

bool gen_pq_lifeboat_double_spend_same_block::generate(std::vector<test_event_entry>& events) const
{
  test_generator gen;
  setup s;
  CHECK_AND_ASSERT_MES(s.init(gen, events), false, "setup failed");
  const uint64_t cb_amount = s.alice_cb().vout[0].amount;

  const transaction tx_a = pq_tx({{outpoint(s.alice_cb(), 0), &s.alice}}, {{s.bob.address(), cb_amount - FEE}});
  const transaction tx_b = pq_tx({{outpoint(s.alice_cb(), 0), &s.alice}}, {{s.carol.address(), cb_amount - FEE}});

  // the pool only accepts the first
  events.push_back(tx_a);
  DO_CALLBACK(events, "mark_invalid_tx");
  events.push_back(tx_b);

  // a block containing both is invalid
  SET_EVENT_VISITOR_SETT(events, event_visitor_settings::set_txs_keeped_by_block);
  events.push_back(tx_b);
  SET_EVENT_VISITOR_SETT(events, 0);
  DO_CALLBACK(events, "mark_invalid_block");
  block b_bad;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_bad, HF, nullptr, {tx_a, tx_b}), false, "");

  // a block with just one of them is fine
  block b_good;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_good, HF, nullptr, {tx_a}), false, "");
  DO_CALLBACK(events, "check_pq_state");
  return true;
}

bool gen_pq_lifeboat_wrong_key::generate(std::vector<test_event_entry>& events) const
{
  test_generator gen;
  setup s;
  CHECK_AND_ASSERT_MES(s.init(gen, events), false, "setup failed");
  const uint64_t cb_amount = s.alice_cb().vout[0].amount;

  // Mallory signs for Alice's output with her own key
  const transaction theft = pq_tx({{outpoint(s.alice_cb(), 0), &s.mallory}}, {{s.mallory.address(), cb_amount - FEE}});
  DO_CALLBACK(events, "mark_invalid_tx");
  events.push_back(theft);

  // nor can a miner include it
  SET_EVENT_VISITOR_SETT(events, event_visitor_settings::set_txs_keeped_by_block);
  events.push_back(theft);
  SET_EVENT_VISITOR_SETT(events, 0);
  DO_CALLBACK(events, "mark_invalid_block");
  block b_bad;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_bad, HF, nullptr, {theft}), false, "");

  // Alice's own spend still works afterwards: the failed theft doesn't burn her output. (The rejected
  // theft is still in the pool as a kept-by-block tx holding the spent tag, so Alice's tx is
  // submitted the same way, as it would arrive inside a block.)
  const transaction tx = pq_tx({{outpoint(s.alice_cb(), 0), &s.alice}}, {{s.bob.address(), cb_amount - FEE}});
  SET_EVENT_VISITOR_SETT(events, event_visitor_settings::set_txs_keeped_by_block);
  events.push_back(tx);
  SET_EVENT_VISITOR_SETT(events, 0);
  block b_good;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_good, HF, nullptr, {tx}), false, "");
  DO_CALLBACK(events, "check_pq_state");
  return true;
}

bool gen_pq_lifeboat_inflation::generate(std::vector<test_event_entry>& events) const
{
  test_generator gen;
  setup s;
  CHECK_AND_ASSERT_MES(s.init(gen, events), false, "setup failed");
  const uint64_t cb_amount = s.alice_cb().vout[0].amount;

  // outputs exceed the input by 1000 XMR; Alice signs it properly
  transaction tx = pq_tx({{outpoint(s.alice_cb(), 0), &s.alice}}, {{s.alice.address(), cb_amount - FEE}});
  tx.vout[0].amount += 1000000000000000;
  resign(tx, {&s.alice});
  DO_CALLBACK(events, "mark_invalid_tx");
  events.push_back(tx);

  // lying about the input amount (claiming the output holds more) doesn't help either
  transaction tx2 = pq_tx({{outpoint(s.alice_cb(), 0), &s.alice}}, {{s.alice.address(), cb_amount - FEE}});
  boost::get<txin_pq>(tx2.vin[0]).amount += 1000000000000000;
  tx2.vout[0].amount += 1000000000000000;
  resign(tx2, {&s.alice});
  DO_CALLBACK(events, "mark_invalid_tx");
  events.push_back(tx2);

  SET_EVENT_VISITOR_SETT(events, event_visitor_settings::set_txs_keeped_by_block);
  events.push_back(tx2);
  SET_EVENT_VISITOR_SETT(events, 0);
  DO_CALLBACK(events, "mark_invalid_block");
  block b_bad;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_bad, HF, nullptr, {tx2}), false, "");

  DO_CALLBACK(events, "check_pq_state");
  return true;
}

bool gen_pq_lifeboat_immature::generate(std::vector<test_event_entry>& events) const
{
  test_generator gen;
  setup s;
  s.miner.generate();
  gen.construct_block(s.genesis, s.miner, TS_START);
  events.push_back(s.genesis);
  const crypto::hash a = s.alice.address();
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.genesis, s.miner, s.alice_cb_block, HF, &a), false, "");
  s.last = s.alice_cb_block;
  const uint64_t cb_amount = s.alice_cb().vout[0].amount;

  // coinbase still locked (needs CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW blocks)
  CHECK_AND_ASSERT_MES(rewind(gen, events, s.last, s.miner, CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW - 5), false, "");
  const transaction tx1 = pq_tx({{outpoint(s.alice_cb(), 0), &s.alice}}, {{s.bob.address(), cb_amount - FEE}});
  DO_CALLBACK(events, "mark_invalid_tx");
  events.push_back(tx1);

  // unlocked now
  CHECK_AND_ASSERT_MES(rewind(gen, events, s.last, s.miner, 5), false, "");
  events.push_back(tx1);
  block b_tx1;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_tx1, HF, nullptr, {tx1}), false, "");
  s.last = b_tx1;

  // Bob's new output is too young to spend (needs CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE)
  CHECK_AND_ASSERT_MES(rewind(gen, events, s.last, s.miner, CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE - 2), false, "");
  const transaction tx2 = pq_tx({{outpoint(tx1, 0), &s.bob}}, {{s.carol.address(), cb_amount - 2 * FEE}});
  DO_CALLBACK(events, "mark_invalid_tx");
  events.push_back(tx2);

  CHECK_AND_ASSERT_MES(rewind(gen, events, s.last, s.miner, 2), false, "");
  events.push_back(tx2);
  block b_tx2;
  CHECK_AND_ASSERT_MES(next_block(gen, events, s.last, s.miner, b_tx2, HF, nullptr, {tx2}), false, "");
  DO_CALLBACK(events, "check_pq_state");
  return true;
}

bool gen_pq_lifeboat_reorg::generate(std::vector<test_event_entry>& events) const
{
  test_generator gen;
  setup s;
  CHECK_AND_ASSERT_MES(s.init(gen, events), false, "setup failed");
  const uint64_t cb_amount = s.alice_cb().vout[0].amount;
  const block fork_point = s.last;

  // main chain: the spend is mined
  const transaction tx1 = pq_tx({{outpoint(s.alice_cb(), 0), &s.alice}}, {{s.bob.address(), cb_amount - FEE}});
  events.push_back(tx1);
  block main1, main2;
  CHECK_AND_ASSERT_MES(next_block(gen, events, fork_point, s.miner, main1, HF, nullptr, {tx1}), false, "");
  CHECK_AND_ASSERT_MES(next_block(gen, events, main1, s.miner, main2, HF), false, "");
  DO_CALLBACK(events, "check_pool_empty");
  DO_CALLBACK(events, "check_pq_state");

  // a longer alternative chain without the spend takes over
  block alt1, alt2, alt3;
  CHECK_AND_ASSERT_MES(next_block(gen, events, fork_point, s.miner, alt1, HF), false, "");
  CHECK_AND_ASSERT_MES(next_block(gen, events, alt1, s.miner, alt2, HF), false, "");
  CHECK_AND_ASSERT_MES(next_block(gen, events, alt2, s.miner, alt3, HF), false, "");
  // the output is unspent again (spent tag removed), and the spend is back in the pool
  DO_CALLBACK(events, "check_pq_state");
  DO_CALLBACK(events, "check_pool_not_empty");

  // and it can be mined on the new chain
  block alt4;
  CHECK_AND_ASSERT_MES(next_block(gen, events, alt3, s.miner, alt4, HF, nullptr, {tx1}), false, "");
  DO_CALLBACK(events, "check_pool_empty");
  DO_CALLBACK(events, "check_pq_state");
  return true;
}

bool gen_pq_lifeboat_invalid_before_fork::generate(std::vector<test_event_entry>& events) const
{
  test_generator gen;
  account_base miner;
  miner.generate();
  block genesis;
  gen.construct_block(genesis, miner, TS_START);
  events.push_back(genesis);

  const pq_lifeboat::key_pair alice = keys(1);
  const crypto::hash a = alice.address();
  block legacy_ok;
  CHECK_AND_ASSERT_MES(next_block(gen, events, genesis, miner, legacy_ok, HF - 1), false, "");

  // a coinbase paying a PQ output is not valid before the fork
  DO_CALLBACK(events, "mark_invalid_block");
  block pq_bad;
  CHECK_AND_ASSERT_MES(next_block(gen, events, legacy_ok, miner, pq_bad, HF - 1, &a), false, "");
  return true;
}
