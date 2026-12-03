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

#include "pq_lifeboat.h"

#include <algorithm>
#include <cstring>

#include "cryptonote_config.h"
#include "cryptonote_format_utils.h"
#include "ringct/rctTypes.h"

namespace cryptonote
{
namespace pq_lifeboat
{
namespace
{
  void append_u64_le(std::string &buf, const uint64_t v)
  {
    for (int i = 0; i < 8; ++i)
      buf.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
  }

  template <std::size_t N>
  std::string domain(const char (&d)[N])
  {
    return std::string(d, N - 1);
  }

  bool tag_less(const crypto::key_image &a, const crypto::key_image &b)
  {
    return std::memcmp(&a, &b, sizeof(crypto::key_image)) < 0;
  }

  // a + b, failing on overflow
  bool add_checked(uint64_t &acc, const uint64_t v)
  {
    if (acc > std::numeric_limits<uint64_t>::max() - v)
      return false;
    acc += v;
    return true;
  }
}

crypto::hash pk_hash(const crypto::slh_dsa::public_key &pk)
{
  std::string buf = domain(config::HASH_KEY_PQ_LIFEBOAT_PK_HASH);
  buf.append(reinterpret_cast<const char *>(pk.data), sizeof(pk.data));
  return crypto::cn_fast_hash(buf.data(), buf.size());
}

crypto::key_image spent_tag(const txin_pq &in)
{
  std::string buf = domain(config::HASH_KEY_PQ_LIFEBOAT_SPENT_TAG);
  buf.append(in.prev_tx.data, sizeof(in.prev_tx.data));
  append_u64_le(buf, in.prev_out_index);
  const crypto::hash h = crypto::cn_fast_hash(buf.data(), buf.size());
  crypto::key_image ki;
  static_assert(sizeof(ki) == sizeof(h), "unexpected key image size");
  std::memcpy(&ki, &h, sizeof(ki));
  return ki;
}

crypto::hash signature_hash(const transaction &tx)
{
  // The prefix covers inputs (outpoints + amounts), outputs, unlock time and extra. The fee is
  // determined by those amounts, but it's bound explicitly too, for defense in depth.
  std::string buf = domain(config::HASH_KEY_PQ_LIFEBOAT_SIG_HASH);
  const crypto::hash prefix_hash = get_transaction_prefix_hash(tx);
  buf.append(prefix_hash.data, sizeof(prefix_hash.data));
  append_u64_le(buf, tx.rct_signatures.txnFee);
  return crypto::cn_fast_hash(buf.data(), buf.size());
}

bool is_pq_tx(const transaction &tx)
{
  return tx.version == 2 && tx.rct_signatures.type == rct::RCTTypePQLifeboat;
}

bool has_pq_inputs(const transaction_prefix &tx)
{
  return std::any_of(tx.vin.begin(), tx.vin.end(), [](const txin_v &in){ return in.type() == typeid(txin_pq); });
}

bool has_pq_outputs(const transaction_prefix &tx)
{
  return std::any_of(tx.vout.begin(), tx.vout.end(), [](const tx_out &o){ return o.target.type() == typeid(txout_to_pq_key); });
}

bool check_semantics(const transaction &tx, std::string &err)
{
  if (!is_pq_tx(tx))
  {
    err = "not a PQ lifeboat transaction";
    return false;
  }
  if (tx.unlock_time != 0)
  {
    err = "PQ lifeboat transactions must have unlock_time 0";
    return false;
  }
  if (tx.vin.empty() || tx.vin.size() > MAX_INPUTS)
  {
    err = "bad number of inputs";
    return false;
  }
  if (tx.vout.empty() || tx.vout.size() > MAX_OUTPUTS)
  {
    err = "bad number of outputs";
    return false;
  }

  // Inputs: all txin_pq, strictly increasing spent tags (=> canonical order and no duplicates)
  uint64_t amount_in = 0;
  const crypto::key_image *last_tag = nullptr;
  crypto::key_image tag_storage[MAX_INPUTS];
  for (std::size_t i = 0; i < tx.vin.size(); ++i)
  {
    if (tx.vin[i].type() != typeid(txin_pq))
    {
      err = "PQ lifeboat transactions may only have txin_pq inputs";
      return false;
    }
    const txin_pq &in = boost::get<txin_pq>(tx.vin[i]);
    if (in.amount == 0)
    {
      err = "zero-amount input";
      return false;
    }
    if (!add_checked(amount_in, in.amount))
    {
      err = "input amount overflow";
      return false;
    }
    tag_storage[i] = spent_tag(in);
    if (last_tag && !tag_less(*last_tag, tag_storage[i]))
    {
      err = "inputs not strictly sorted by spent tag (unsorted or duplicate)";
      return false;
    }
    last_tag = &tag_storage[i];
  }

  // Outputs: all txout_to_pq_key, nonzero amounts (one-way rule: no PQ -> legacy)
  uint64_t amount_out = 0;
  for (const tx_out &o : tx.vout)
  {
    if (o.target.type() != typeid(txout_to_pq_key))
    {
      err = "PQ lifeboat transactions may only have txout_to_pq_key outputs";
      return false;
    }
    if (o.amount == 0)
    {
      err = "zero-amount output";
      return false;
    }
    if (!add_checked(amount_out, o.amount))
    {
      err = "output amount overflow";
      return false;
    }
  }

  // Balance: inputs == outputs + fee, exactly. This is THE inflation check, and it's in plain sight.
  uint64_t out_plus_fee = amount_out;
  if (!add_checked(out_plus_fee, tx.rct_signatures.txnFee))
  {
    err = "output + fee overflow";
    return false;
  }
  if (amount_in != out_plus_fee)
  {
    err = "amounts don't balance: inputs != outputs + fee";
    return false;
  }

  // No RingCT data of any kind may ride along
  const rct::rctSig &rv = tx.rct_signatures;
  if (!rv.outPk.empty() || !rv.ecdhInfo.empty() || !rv.pseudoOuts.empty() || !rv.mixRing.empty()
      || !rv.p.rangeSigs.empty() || !rv.p.bulletproofs.empty() || !rv.p.bulletproofs_plus.empty()
      || !rv.p.MGs.empty() || !rv.p.CLSAGs.empty() || !rv.p.pseudoOuts.empty())
  {
    err = "unexpected RingCT data in PQ lifeboat transaction";
    return false;
  }

  // Exactly one witness per input (unless pruned, in which case none)
  if (tx.pruned ? !rv.p.pq_witnesses.empty() : rv.p.pq_witnesses.size() != tx.vin.size())
  {
    err = "witness count doesn't match input count";
    return false;
  }

  return true;
}

bool check_input_witnesses(const transaction &tx, const std::vector<resolved_input> &resolved, std::string &err)
{
  if (tx.pruned)
  {
    err = "cannot verify witnesses of a pruned transaction";
    return false;
  }
  if (resolved.size() != tx.vin.size() || tx.rct_signatures.p.pq_witnesses.size() != tx.vin.size())
  {
    err = "internal error: size mismatch";
    return false;
  }

  const crypto::hash msg = signature_hash(tx);
  for (std::size_t i = 0; i < tx.vin.size(); ++i)
  {
    const txin_pq &in = boost::get<txin_pq>(tx.vin[i]);
    const rct::pq_input_witness &w = tx.rct_signatures.p.pq_witnesses[i];
    if (in.amount != resolved[i].amount)
    {
      err = "input amount doesn't match the referenced output";
      return false;
    }
    if (pk_hash(w.pk) != resolved[i].pk_hash)
    {
      err = "revealed public key doesn't match the referenced output";
      return false;
    }
    if (!crypto::slh_dsa::verify(msg, w.pk, w.sig))
    {
      err = "invalid SLH-DSA signature";
      return false;
    }
  }
  return true;
}

crypto::hash make_input_verification_id(const crypto::hash &tx_hash, const std::vector<resolved_input> &resolved)
{
  std::string buf = domain(config::HASH_KEY_PQ_LIFEBOAT_INPUT_VERIFICATION_ID);
  buf.append(tx_hash.data, sizeof(tx_hash.data));
  for (const resolved_input &r : resolved)
  {
    append_u64_le(buf, r.amount);
    buf.append(r.pk_hash.data, sizeof(r.pk_hash.data));
  }
  return crypto::cn_fast_hash(buf.data(), buf.size());
}

key_pair key_pair::from_seed(const unsigned char (&seed)[crypto::slh_dsa::SEED_SIZE])
{
  key_pair kp;
  crypto::slh_dsa::keygen_from_seed(seed, kp.sk, kp.pk);
  return kp;
}

bool construct_tx(const std::vector<source> &sources,
    const std::vector<destination> &destinations,
    const uint64_t fee,
    const std::vector<uint8_t> &extra,
    transaction &tx,
    const bool deterministic_signatures)
{
  if (sources.empty() || sources.size() > MAX_INPUTS || destinations.empty() || destinations.size() > MAX_OUTPUTS)
    return false;
  for (const source &s : sources)
    if (s.keys == nullptr)
      return false;

  // canonical input order
  std::vector<source> sorted = sources;
  std::sort(sorted.begin(), sorted.end(), [](const source &a, const source &b){
    return tag_less(spent_tag(a.outpoint), spent_tag(b.outpoint));
  });

  tx.set_null();
  tx.version = 2;
  tx.unlock_time = 0;
  for (const source &s : sorted)
    tx.vin.push_back(s.outpoint);
  for (const destination &d : destinations)
  {
    tx_out out;
    out.amount = d.amount;
    out.target = txout_to_pq_key{d.pk_hash};
    tx.vout.push_back(out);
  }
  tx.extra = extra;
  tx.rct_signatures.type = rct::RCTTypePQLifeboat;
  tx.rct_signatures.txnFee = fee;

  // sign
  const crypto::hash msg = signature_hash(tx);
  tx.rct_signatures.p.pq_witnesses.resize(sorted.size());
  for (std::size_t i = 0; i < sorted.size(); ++i)
  {
    rct::pq_input_witness &w = tx.rct_signatures.p.pq_witnesses[i];
    w.pk = sorted[i].keys->pk;
    if (!crypto::slh_dsa::sign(msg, sorted[i].keys->sk, w.sig, deterministic_signatures))
      return false;
  }
  tx.invalidate_hashes();

  std::string err;
  return check_semantics(tx, err);
}
}
}
