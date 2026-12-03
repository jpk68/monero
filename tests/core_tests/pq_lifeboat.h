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

// PQ lifeboat (proof of concept) chain-level tests: real Blockchain / tx pool / LMDB validation.

#pragma once
#include "chaingen.h"

struct gen_pq_lifeboat_base : public test_chain_unit_base
{
  gen_pq_lifeboat_base();

  bool check_tx_verification_context(const cryptonote::tx_verification_context& tvc, bool tx_added, size_t event_idx, const cryptonote::transaction& tx);
  bool check_block_verification_context(const cryptonote::block_verification_context& bvc, size_t event_idx, const cryptonote::block& block);

  bool mark_invalid_tx(cryptonote::core& c, size_t ev_index, const std::vector<test_event_entry>& events);
  bool mark_invalid_block(cryptonote::core& c, size_t ev_index, const std::vector<test_event_entry>& events);

  // Rescans the main chain from scratch (as any auditor could) and checks:
  //  - PQ supply: sum(PQ coinbase outputs) == sum(unspent PQ outputs) + sum(PQ tx fees)
  //  - every outpoint spent on the main chain is marked spent in the DB, and nothing else is
  bool check_pq_state(cryptonote::core& c, size_t ev_index, const std::vector<test_event_entry>& events);
  bool check_pool_empty(cryptonote::core& c, size_t ev_index, const std::vector<test_event_entry>& events);
  bool check_pool_not_empty(cryptonote::core& c, size_t ev_index, const std::vector<test_event_entry>& events);

private:
  size_t m_invalid_tx_index;
  size_t m_invalid_block_index;
};

template<>
struct get_test_options<gen_pq_lifeboat_base> {
  const std::pair<uint8_t, uint64_t> hard_forks[3] = {std::make_pair(1, 0), std::make_pair(HF_VERSION_PQ_LIFEBOAT, 1), std::make_pair(0, 0)};
  const cryptonote::test_options test_options = {
    hard_forks, 0
  };
};

#define PQ_LIFEBOAT_TEST(name) \
  struct name : public gen_pq_lifeboat_base { bool generate(std::vector<test_event_entry>& events) const; }; \
  template<> struct get_test_options<name>: public get_test_options<gen_pq_lifeboat_base> {};

// coinbase -> PQ address, then two hops of PQ spends, all valid
PQ_LIFEBOAT_TEST(gen_pq_lifeboat_valid_spends);
// many-input / many-output transaction
PQ_LIFEBOAT_TEST(gen_pq_lifeboat_valid_multi_io);
// spending an already-spent PQ output (in a later block) is rejected
PQ_LIFEBOAT_TEST(gen_pq_lifeboat_double_spend_chain);
// two conflicting spends in the same block: block rejected
PQ_LIFEBOAT_TEST(gen_pq_lifeboat_double_spend_same_block);
// someone else's key can't spend the output
PQ_LIFEBOAT_TEST(gen_pq_lifeboat_wrong_key);
// outputs exceeding inputs (validly signed!) is rejected, in the pool and in a block
PQ_LIFEBOAT_TEST(gen_pq_lifeboat_inflation);
// coinbase lock (60 blocks) and minimum age (10 blocks) are enforced
PQ_LIFEBOAT_TEST(gen_pq_lifeboat_immature);
// a reorg removing the spend un-spends the output; the spend can be re-mined
PQ_LIFEBOAT_TEST(gen_pq_lifeboat_reorg);

// before the fork, a coinbase paying to a PQ output is rejected
struct gen_pq_lifeboat_invalid_before_fork : public gen_pq_lifeboat_base { bool generate(std::vector<test_event_entry>& events) const; };
template<>
struct get_test_options<gen_pq_lifeboat_invalid_before_fork> {
  const std::pair<uint8_t, uint64_t> hard_forks[3] = {std::make_pair(1, 0), std::make_pair(HF_VERSION_PQ_LIFEBOAT - 1, 1), std::make_pair(0, 0)};
  const cryptonote::test_options test_options = {
    hard_forks, 0
  };
};
