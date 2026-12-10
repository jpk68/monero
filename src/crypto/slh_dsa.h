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

// PQ lifeboat (proof of concept): SLH-DSA (FIPS 205) signatures.
//
// SLH-DSA's security rests only on hash-function assumptions, so it is unaffected by a
// discrete-log break of any kind (classical or quantum) and by lattice cryptanalysis. This file is
// a thin wrapper around the vendored PQCA slhdsa-c implementation (external/slhdsa-c), fixing one
// parameter set and one FIPS 205 context string for all of Monero's use.

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "hash.h"
#include "memwipe.h"
#include "mlocker.h"

namespace crypto
{
namespace slh_dsa
{
  // Parameter set: SLH-DSA-SHA2-128s (NIST category 1, "small" signatures).
  constexpr std::size_t PUBLIC_KEY_SIZE = 32;
  constexpr std::size_t SECRET_KEY_SIZE = 64;
  constexpr std::size_t SIGNATURE_SIZE = 7856;
  constexpr std::size_t SEED_SIZE = 32;

  // FIPS 205 context string, so lifeboat signatures can't be confused with any other SLH-DSA use.
  constexpr char CONTEXT[] = "Monero PQ lifeboat v1";

#pragma pack(push, 1)
  struct public_key { unsigned char data[PUBLIC_KEY_SIZE]; };
  struct signature { unsigned char data[SIGNATURE_SIZE]; };
  struct secret_key_data { unsigned char data[SECRET_KEY_SIZE]; };
#pragma pack(pop)

  using secret_key = epee::mlocked<tools::scrubbed<secret_key_data>>;

  inline bool operator==(const public_key &a, const public_key &b) { return std::memcmp(a.data, b.data, PUBLIC_KEY_SIZE) == 0; }
  inline bool operator!=(const public_key &a, const public_key &b) { return !(a == b); }

  // Deterministically derive a key pair from a 32-byte seed (e.g. from a wallet seed + index).
  void keygen_from_seed(const unsigned char (&seed)[SEED_SIZE], secret_key &sk_out, public_key &pk_out);

  // Sign a 32-byte message (Monero signs hashes). Hedged signing (fresh randomness) by default.
  // With deterministic = true, the FIPS 205 deterministic variant is used (reproducible test vectors).
  bool sign(const crypto::hash &msg, const secret_key &sk, signature &sig_out, bool deterministic = false);

  // Verify a signature. Returns true iff valid.
  bool verify(const crypto::hash &msg, const public_key &pk, const signature &sig);
}
}
