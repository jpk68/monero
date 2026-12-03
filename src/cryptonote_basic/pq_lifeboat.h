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

// PQ lifeboat (PROOF OF CONCEPT, NOT FOR PRODUCTION)
//
// A transparent, post-quantum-secure transaction type, intended as an emergency fallback if
// elliptic-curve discrete logs become breakable. Design goals, in priority order:
//   1. no undetectable inflation: every amount is public, so supply is auditable by a plain scan;
//   2. no theft/double spends: spend authorization is SLH-DSA (hash-based only), and double
//      spends are prevented by a deterministic per-output "spent tag" stored in the existing
//      key image set;
//   3. minimal new consensus surface: everything new lives in this file and in Blockchain's
//      PQ branch.
//
// Model (Bitcoin-like UTXOs inside Monero):
//   output  : tx_out{ amount, txout_to_pq_key{ pk_hash = H(SLH-DSA public key) } }
//   input   : txin_pq{ prev_tx, prev_out_index, amount }
//   witness : rct::pq_input_witness{ pk, sig } per input, in the prunable section of a v2 tx with
//             rct type RCTTypePQLifeboat (whose base section is just the public fee)
//   message : H(domain || tx prefix hash || fee), signed by every input
//
// One-way rule: PQ transactions may only create PQ outputs. Funds enter the lifeboat via coinbase
// (and, later, via migration of legacy outputs, which isn't part of this PoC).
//
// Privacy: none. The transaction graph and amounts are public while funds are in the lifeboat.

#pragma once

#include <string>
#include <vector>

#include "crypto/crypto.h"
#include "crypto/hash.h"
#include "crypto/slh_dsa.h"
#include "cryptonote_basic.h"

namespace cryptonote
{
namespace pq_lifeboat
{
  // Bounds on transaction shape. 16 inputs ≈ 126 kB of signatures.
  constexpr std::size_t MAX_INPUTS = 16;
  constexpr std::size_t MAX_OUTPUTS = 16;

  // H(domain || pk): what an output commits to.
  crypto::hash pk_hash(const crypto::slh_dsa::public_key &pk);

  // Deterministic double-spend tag for an outpoint. Stored in the key image set, so the existing
  // spent-key DB and mempool conflict detection apply unchanged. It is domain-separated and is a
  // hash, not a curve point, so it cannot collide with a real key image except with negligible
  // probability.
  crypto::key_image spent_tag(const txin_pq &in);

  // The message every input signs.
  crypto::hash signature_hash(const transaction &tx);

  // True iff this is a v2 tx with the PQ lifeboat rct type.
  bool is_pq_tx(const transaction &tx);

  // True iff any input/output uses a PQ lifeboat type.
  bool has_pq_inputs(const transaction_prefix &tx);
  bool has_pq_outputs(const transaction_prefix &tx);

  // Stateless validity rules (no chain access). On failure, `err` explains why.
  bool check_semantics(const transaction &tx, std::string &err);

  // What consensus looked up on chain for each input's outpoint.
  struct resolved_input
  {
    uint64_t amount;
    crypto::hash pk_hash;
  };

  // Check each input's witness against the resolved outputs: amounts match, revealed public keys
  // hash to the committed pk_hash, and SLH-DSA signatures verify. Assumes check_semantics passed.
  bool check_input_witnesses(const transaction &tx, const std::vector<resolved_input> &resolved, std::string &err);

  // ID used to cache successful input verification (cf. make_input_verification_id).
  crypto::hash make_input_verification_id(const crypto::hash &tx_hash, const std::vector<resolved_input> &resolved);

  // ---------------------------------------------------------------------------------------------
  // Building transactions (wallet side / tests)
  // ---------------------------------------------------------------------------------------------

  struct key_pair
  {
    crypto::slh_dsa::secret_key sk;
    crypto::slh_dsa::public_key pk;

    // Deterministic from a 32-byte seed.
    static key_pair from_seed(const unsigned char (&seed)[crypto::slh_dsa::SEED_SIZE]);
    crypto::hash address() const { return pk_hash(pk); }
  };

  struct source
  {
    txin_pq outpoint;     // prev_tx, prev_out_index, amount
    const key_pair *keys; // signer for this outpoint
  };

  struct destination
  {
    crypto::hash pk_hash;
    uint64_t amount;
  };

  // Build and sign a PQ lifeboat transaction. Inputs are sorted by spent tag, as consensus
  // requires. Returns false on invalid parameters (e.g. amounts don't balance).
  bool construct_tx(const std::vector<source> &sources,
      const std::vector<destination> &destinations,
      uint64_t fee,
      const std::vector<uint8_t> &extra,
      transaction &tx_out,
      bool deterministic_signatures = false);
}
}
