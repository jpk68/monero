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

#include "slh_dsa.h"

#include <stdexcept>
#include <string>

#include "crypto.h"
#include "hash.h"

#include "slhdsa-c/slh_dsa.h"

namespace crypto
{
namespace slh_dsa
{
namespace
{
  const slh_param_t &params()
  {
    return slh_dsa_sha2_128s;
  }

  // n = 16 bytes for the 128-bit parameter sets.
  constexpr std::size_t N = 16;

  // Sanity check the fixed sizes against the library once.
  struct size_check
  {
    size_check()
    {
      if (slh_pk_sz(&params()) != PUBLIC_KEY_SIZE || slh_sk_sz(&params()) != SECRET_KEY_SIZE
          || slh_sig_sz(&params()) != SIGNATURE_SIZE)
        throw std::logic_error("SLH-DSA parameter set size mismatch");
    }
  };
  const size_check s_size_check;

  // H(domain || seed), truncated to n bytes. Domain-separated derivation of the FIPS 205 seeds.
  void derive_n(const char *domain, const unsigned char (&seed)[SEED_SIZE], unsigned char (&out)[N])
  {
    const std::string d(domain);
    std::string buf;
    buf.reserve(d.size() + SEED_SIZE);
    buf.append(d);
    buf.append(reinterpret_cast<const char *>(seed), SEED_SIZE);
    crypto::hash h;
    crypto::cn_fast_hash(buf.data(), buf.size(), h);
    memcpy(out, h.data, N);
    memwipe(&h, sizeof(h));
    memwipe(&buf[0], buf.size());
  }
}

void keygen_from_seed(const unsigned char (&seed)[SEED_SIZE], secret_key &sk_out, public_key &pk_out)
{
  unsigned char sk_seed[N], sk_prf[N], pk_seed[N];
  derive_n("Monero PQ lifeboat SLH-DSA SK.seed", seed, sk_seed);
  derive_n("Monero PQ lifeboat SLH-DSA SK.prf", seed, sk_prf);
  derive_n("Monero PQ lifeboat SLH-DSA PK.seed", seed, pk_seed);
  const int r = slh_keygen_internal(sk_out.data, pk_out.data, sk_seed, sk_prf, pk_seed, &params());
  memwipe(sk_seed, sizeof(sk_seed));
  memwipe(sk_prf, sizeof(sk_prf));
  if (r != 0)
    throw std::runtime_error("SLH-DSA key generation failed");
}

bool sign(const crypto::hash &msg, const secret_key &sk, signature &sig_out, const bool deterministic)
{
  unsigned char addrnd[N];
  if (!deterministic)
    crypto::generate_random_bytes_thread_safe(N, addrnd);
  const size_t sz = slh_sign(sig_out.data,
      reinterpret_cast<const uint8_t *>(msg.data), sizeof(msg.data),
      reinterpret_cast<const uint8_t *>(CONTEXT), sizeof(CONTEXT) - 1,
      sk.data,
      deterministic ? nullptr : addrnd,
      &params());
  memwipe(addrnd, sizeof(addrnd));
  return sz == SIGNATURE_SIZE;
}

bool verify(const crypto::hash &msg, const public_key &pk, const signature &sig)
{
  return 1 == slh_verify(
      reinterpret_cast<const uint8_t *>(msg.data), sizeof(msg.data),
      sig.data, SIGNATURE_SIZE,
      reinterpret_cast<const uint8_t *>(CONTEXT), sizeof(CONTEXT) - 1,
      pk.data,
      &params());
}
}
}
