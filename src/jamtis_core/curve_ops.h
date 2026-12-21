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

//! @file Elliptic curve operations for Helios-383 and M-383
//! @TODO: fcmp++-384: no curve operations are implemented yet, the default backend throws not_implemented_384

#pragma once

//local headers
#include "core_types.h"

//third party headers

//standard headers
#include <cstddef>

//forward declarations


namespace jamtis
{

////
// CurveBackend
// - interface for all Helios-383 and M-383 operations used by Jamtis
// - all operations return false on failure
// - Helios-383 points must be strictly validated on decode: x must be canonical in [0, p) and (x, y) on the curve
// - helios_hash_to_point() is hash_to_curve from RFC 9380 with expand_message_xmd(H_64), DST
//   "Helios-383_XMD:BLAKE2b-512_SSWU_RO_", L = 64 and SSWU mapping with Z = 11
// - M-383 points are not validated. The Montgomery ladder (x383_scalarmult_base(), x383_scalarmult()) must:
//   - be constant time
//   - ignore the most significant bit of the x-coordinate
//   - perform exactly 384 ladder steps
//   - clamp the 3 least significant bits of the private key to zero
//   - output zero, not fail, if the result is the neutral element
// - M-383 private keys are multiples of the cofactor 8, so that d D is in the prime-order subgroup for any D on
//   the curve. x383_scalar_div() must preserve this: its output is 8 * (d1 * (8 * d2)^-1 mod l), with the outer
//   multiplication done over the integers. Plain reduction mod l breaks it, and s^2_sr = (d^j_ab / d_ur) D_e
//   would then not match the sender's s^2_sr = d_e B when D_e has a small-order component.
///
class CurveBackend
{
public:
    virtual ~CurveBackend() = default;

    /// P_out = k G
    virtual bool helios_scalarmult_G(const helios_scalar_t &k, helios_point_t &P_out) const = 0;
    /// P_out = k H
    virtual bool helios_scalarmult_H(const helios_scalar_t &k, helios_point_t &P_out) const = 0;
    /// P_out = k T
    virtual bool helios_scalarmult_T(const helios_scalar_t &k, helios_point_t &P_out) const = 0;
    /// P_out = k P
    virtual bool helios_scalarmult(const helios_scalar_t &k, const helios_point_t &P, helios_point_t &P_out) const = 0;
    /// P_out = P + Q
    virtual bool helios_add(const helios_point_t &P, const helios_point_t &Q, helios_point_t &P_out) const = 0;
    /// P_out = H_p(x)
    virtual bool helios_hash_to_point(const void *data, std::size_t data_length, helios_point_t &P_out) const = 0;
    /// true if P decodes to a Helios-383 point
    virtual bool helios_point_valid(const helios_point_t &P) const = 0;
    /// k_out = a * b + c mod q
    virtual bool helios_scalar_muladd(const helios_scalar_t &a,
        const helios_scalar_t &b,
        const helios_scalar_t &c,
        helios_scalar_t &k_out) const = 0;

    /// D_out = d B, zero if neutral
    virtual bool x383_scalarmult_base(const x383_scalar_t &d, x383_pubkey_t &D_out) const = 0;
    /// D_out = d D, zero if neutral
    virtual bool x383_scalarmult(const x383_scalar_t &d, const x383_pubkey_t &D, x383_pubkey_t &D_out) const = 0;
    /// q_out = d1 / d2 = 8 * (d1 * (8 * d2)^-1 mod l)
    virtual bool x383_scalar_div(const x383_scalar_t &d1, const x383_scalar_t &d2, x383_scalar_t &q_out) const = 0;
};

/**
 * @brief Get the curve backend currently in use
 */
const CurveBackend& get_curve_backend();

////
// ScopedCurveBackend
// - replace the curve backend until destruction, then restore the previous one
// - not thread-safe, intended for tests only
// - @TODO: fcmp++-384: remove, or restrict to test builds, once Helios-383 and M-383 are implemented
///
class ScopedCurveBackend final
{
public:
    explicit ScopedCurveBackend(const CurveBackend &backend);
    ~ScopedCurveBackend();

    ScopedCurveBackend(const ScopedCurveBackend&) = delete;
    ScopedCurveBackend& operator=(const ScopedCurveBackend&) = delete;

private:
    const CurveBackend *m_previous;
};

/// P_out = k G
bool helios_scalarmult_G(const helios_scalar_t &k, helios_point_t &P_out);
/// P_out = k T
bool helios_scalarmult_T(const helios_scalar_t &k, helios_point_t &P_out);
/// P_out = k P
bool helios_scalarmult(const helios_scalar_t &k, const helios_point_t &P, helios_point_t &P_out);
/// P_out = P + Q
bool helios_add(const helios_point_t &P, const helios_point_t &Q, helios_point_t &P_out);
/// P_out = H_p(x)
bool helios_hash_to_point(const void *data, std::size_t data_length, helios_point_t &P_out);
/// true if P decodes to a Helios-383 point
bool helios_point_valid(const helios_point_t &P);
/// k_out = a * b + c mod q
bool helios_scalar_muladd(const helios_scalar_t &a,
    const helios_scalar_t &b,
    const helios_scalar_t &c,
    helios_scalar_t &k_out);
/// C_out = k_a G + a H
bool helios_commit(const xmr_amount amount, const helios_scalar_t &amount_blinding_factor, helios_point_t &C_out);
/// D_out = d B, zero if neutral
bool x383_scalarmult_base(const x383_scalar_t &d, x383_pubkey_t &D_out);
/// D_out = d D, zero if neutral
bool x383_scalarmult(const x383_scalar_t &d, const x383_pubkey_t &D, x383_pubkey_t &D_out);
/// q_out = d1 / d2 = 8 * (d1 * (8 * d2)^-1 mod l)
bool x383_scalar_div(const x383_scalar_t &d1, const x383_scalar_t &d2, x383_scalar_t &q_out);
/// d_inv_out = 1 / d = 8 * ((8 * d)^-1 mod l)
bool x383_scalar_invert(const x383_scalar_t &d, x383_scalar_t &d_inv_out);

} //namespace jamtis
