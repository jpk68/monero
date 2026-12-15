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

//paired header
#include "curve_ops.h"

//local headers
#include "exceptions.h"
#include "misc_log_ex.h"

//third party headers

//standard headers
#include <cstring>

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "jamtis"

namespace jamtis
{
namespace
{
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
#define JAMTIS_THROW_NOT_IMPLEMENTED_384(op) \
    JAMTIS_THROW(not_implemented_384, "fcmp++-384: " op " is not implemented");
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
//! @TODO: fcmp++-384: implement Helios-383 with fcmp_pp_rust, and M-383 with a Montgomery ladder
class UnimplementedCurveBackend final : public CurveBackend
{
public:
    bool helios_scalarmult_G(const helios_scalar_t&, helios_point_t&) const override
    { JAMTIS_THROW_NOT_IMPLEMENTED_384("Helios-383 k G") }
    bool helios_scalarmult_H(const helios_scalar_t&, helios_point_t&) const override
    { JAMTIS_THROW_NOT_IMPLEMENTED_384("Helios-383 k H") }
    bool helios_scalarmult_T(const helios_scalar_t&, helios_point_t&) const override
    { JAMTIS_THROW_NOT_IMPLEMENTED_384("Helios-383 k T") }
    bool helios_scalarmult(const helios_scalar_t&, const helios_point_t&, helios_point_t&) const override
    { JAMTIS_THROW_NOT_IMPLEMENTED_384("Helios-383 k P") }
    bool helios_add(const helios_point_t&, const helios_point_t&, helios_point_t&) const override
    { JAMTIS_THROW_NOT_IMPLEMENTED_384("Helios-383 P + Q") }
    bool helios_hash_to_point(const void*, std::size_t, helios_point_t&) const override
    { JAMTIS_THROW_NOT_IMPLEMENTED_384("Helios-383 H_p(x)") }
    bool helios_point_valid(const helios_point_t&) const override
    { JAMTIS_THROW_NOT_IMPLEMENTED_384("Helios-383 point validation") }
    bool helios_scalar_muladd(const helios_scalar_t&, const helios_scalar_t&, const helios_scalar_t&,
        helios_scalar_t&) const override
    { JAMTIS_THROW_NOT_IMPLEMENTED_384("Helios-383 a * b + c") }
    bool x383_scalarmult_base(const x383_scalar_t&, x383_pubkey_t&) const override
    { JAMTIS_THROW_NOT_IMPLEMENTED_384("M-383 d B") }
    bool x383_scalarmult(const x383_scalar_t&, const x383_pubkey_t&, x383_pubkey_t&) const override
    { JAMTIS_THROW_NOT_IMPLEMENTED_384("M-383 d D") }
    bool x383_scalar_div(const x383_scalar_t&, const x383_scalar_t&, x383_scalar_t&) const override
    { JAMTIS_THROW_NOT_IMPLEMENTED_384("M-383 scalar division") }
};
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
#undef JAMTIS_THROW_NOT_IMPLEMENTED_384

const UnimplementedCurveBackend s_unimplemented_backend;
const CurveBackend *s_curve_backend = &s_unimplemented_backend;
} //anonymous namespace
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
const CurveBackend& get_curve_backend()
{
    return *s_curve_backend;
}
//-------------------------------------------------------------------------------------------------------------------
ScopedCurveBackend::ScopedCurveBackend(const CurveBackend &backend): m_previous(s_curve_backend)
{
    s_curve_backend = &backend;
}
//-------------------------------------------------------------------------------------------------------------------
ScopedCurveBackend::~ScopedCurveBackend()
{
    s_curve_backend = m_previous;
}
//-------------------------------------------------------------------------------------------------------------------
bool helios_scalarmult_G(const helios_scalar_t &k, helios_point_t &P_out)
{
    return get_curve_backend().helios_scalarmult_G(k, P_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool helios_scalarmult_T(const helios_scalar_t &k, helios_point_t &P_out)
{
    return get_curve_backend().helios_scalarmult_T(k, P_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool helios_scalarmult(const helios_scalar_t &k, const helios_point_t &P, helios_point_t &P_out)
{
    return get_curve_backend().helios_scalarmult(k, P, P_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool helios_add(const helios_point_t &P, const helios_point_t &Q, helios_point_t &P_out)
{
    return get_curve_backend().helios_add(P, Q, P_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool helios_hash_to_point(const void *data, std::size_t data_length, helios_point_t &P_out)
{
    return get_curve_backend().helios_hash_to_point(data, data_length, P_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool helios_point_valid(const helios_point_t &P)
{
    return get_curve_backend().helios_point_valid(P);
}
//-------------------------------------------------------------------------------------------------------------------
bool helios_scalar_muladd(const helios_scalar_t &a,
    const helios_scalar_t &b,
    const helios_scalar_t &c,
    helios_scalar_t &k_out)
{
    return get_curve_backend().helios_scalar_muladd(a, b, c, k_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool helios_commit(const xmr_amount amount, const helios_scalar_t &amount_blinding_factor, helios_point_t &C_out)
{
    // a as a scalar
    helios_scalar_t amount_scalar{};
    for (std::size_t i = 0; i < sizeof(amount); ++i)
        amount_scalar.data[i] = static_cast<char>((amount >> (8*i)) & 0xff);

    // C = k_a G + a H
    const CurveBackend &backend = get_curve_backend();
    helios_point_t k_a_G;
    helios_point_t a_H;
    return backend.helios_scalarmult_G(amount_blinding_factor, k_a_G) &&
        backend.helios_scalarmult_H(amount_scalar, a_H) &&
        backend.helios_add(k_a_G, a_H, C_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool x383_scalarmult_base(const x383_scalar_t &d, x383_pubkey_t &D_out)
{
    return get_curve_backend().x383_scalarmult_base(d, D_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool x383_scalarmult(const x383_scalar_t &d, const x383_pubkey_t &D, x383_pubkey_t &D_out)
{
    return get_curve_backend().x383_scalarmult(d, D, D_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool x383_scalar_div(const x383_scalar_t &d1, const x383_scalar_t &d2, x383_scalar_t &q_out)
{
    return get_curve_backend().x383_scalar_div(d1, d2, q_out);
}
//-------------------------------------------------------------------------------------------------------------------
bool x383_scalar_invert(const x383_scalar_t &d, x383_scalar_t &d_inv_out)
{
    // 1 / d
    x383_scalar_t one{};
    one.data[0] = 1;
    return x383_scalar_div(one, d, d_inv_out);
}
//-------------------------------------------------------------------------------------------------------------------
} //namespace jamtis
