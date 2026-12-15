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

#include "jamtis_reference_backend.h"

#include "jamtis_core/hash_functions.h"

#include <boost/multiprecision/cpp_int.hpp>

#include <cstdint>
#include <cstring>
#include <string>

namespace jamtis
{
namespace test
{
namespace
{
using boost::multiprecision::cpp_int;

constexpr std::size_t BYTES{48};

// p = 2^383 - 187
const cpp_int P = (cpp_int(1) << 383) - 187;
// q = 2^383 - 1808448902127852714856929094364657048653495778980745045745, the order of Helios-383
const cpp_int Q = (cpp_int(1) << 383) - cpp_int("1808448902127852714856929094364657048653495778980745045745");
// l = 2^380 + 166236275931373516105219794935542153308039234455761613271, the prime subgroup order of M-383
const cpp_int L = (cpp_int(1) << 380) + cpp_int("166236275931373516105219794935542153308039234455761613271");
// M-383: y^2 = x^3 + A x^2 + x
const cpp_int M383_A = 2065150;
// Helios-383: y^2 = x^3 - 3 x + b
const cpp_int HELIOS_A = P - 3;
const cpp_int HELIOS_B = cpp_int(
    "0x31a22a46e82b5459d6db167cb8fa8285635d87cfc0cd201a805e9dd0a902eeb5ea0cb6d3899e561f8ee3d981197a258b");
// RFC 9380 parameters
constexpr char H2C_DST[] = "Helios-383_XMD:BLAKE2b-512_SSWU_RO_";
const cpp_int SSWU_Z = 11;
//----------------------------------------------------------------------------------------------------------------------
cpp_int load_le(const unsigned char *bytes, const std::size_t size)
{
    cpp_int x;
    for (std::size_t i = size; i-- > 0;)
        x = (x << 8) | bytes[i];
    return x;
}
//----------------------------------------------------------------------------------------------------------------------
cpp_int load_be(const unsigned char *bytes, const std::size_t size)
{
    cpp_int x;
    for (std::size_t i = 0; i < size; ++i)
        x = (x << 8) | bytes[i];
    return x;
}
//----------------------------------------------------------------------------------------------------------------------
void store_le(cpp_int x, unsigned char *bytes_out)
{
    for (std::size_t i = 0; i < BYTES; ++i)
    {
        bytes_out[i] = static_cast<unsigned char>(static_cast<unsigned int>(x & 0xff));
        x >>= 8;
    }
}
//----------------------------------------------------------------------------------------------------------------------
cpp_int fe_mod(const cpp_int &x) { cpp_int r = x % P; return r < 0 ? r + P : r; }
cpp_int fe_pow(const cpp_int &x, const cpp_int &e) { return boost::multiprecision::powm(fe_mod(x), e, P); }
cpp_int fe_inv(const cpp_int &x) { return fe_pow(x, P - 2); }
bool fe_is_square(const cpp_int &x) { const cpp_int r = fe_pow(x, (P - 1) / 2); return r == 0 || r == 1; }
//----------------------------------------------------------------------------------------------------------------------
// square root for p = 5 mod 8 (Atkin)
bool fe_sqrt(const cpp_int &a_in, cpp_int &root_out)
{
    const cpp_int a = fe_mod(a_in);
    const cpp_int b = fe_pow(2 * a, (P - 5) / 8);
    const cpp_int i = fe_mod(2 * a * b * b);
    root_out = fe_mod(a * b * (i - 1));
    return fe_mod(root_out * root_out) == a;
}
//----------------------------------------------------------------------------------------------------------------------
cpp_int helios_rhs(const cpp_int &x) { return fe_mod(x * x * x + HELIOS_A * x + HELIOS_B); }
//----------------------------------------------------------------------------------------------------------------------
struct point
{
    cpp_int x;
    cpp_int y;
    bool infinity{true};
};
//----------------------------------------------------------------------------------------------------------------------
// Jacobian coordinates (X / Z^2, Y / Z^3), Z = 0 is the point at infinity
struct jacobian_point
{
    cpp_int X;
    cpp_int Y;
    cpp_int Z;
};
//----------------------------------------------------------------------------------------------------------------------
jacobian_point to_jacobian(const point &a)
{
    return a.infinity ? jacobian_point{1, 1, 0} : jacobian_point{a.x, a.y, 1};
}
//----------------------------------------------------------------------------------------------------------------------
point to_affine(const jacobian_point &a)
{
    if (a.Z == 0)
        return point{};
    const cpp_int z_inv = fe_inv(a.Z);
    const cpp_int z_inv_2 = fe_mod(z_inv * z_inv);
    return point{fe_mod(a.X * z_inv_2), fe_mod(a.Y * z_inv_2 * z_inv), false};
}
//----------------------------------------------------------------------------------------------------------------------
// dbl-2001-b for a = -3
jacobian_point dbl(const jacobian_point &a)
{
    if (a.Z == 0 || a.Y == 0)
        return jacobian_point{1, 1, 0};
    const cpp_int delta = fe_mod(a.Z * a.Z);
    const cpp_int gamma = fe_mod(a.Y * a.Y);
    const cpp_int beta = fe_mod(a.X * gamma);
    const cpp_int alpha = fe_mod(3 * (a.X - delta) * (a.X + delta));
    jacobian_point res;
    res.X = fe_mod(alpha * alpha - 8 * beta);
    res.Z = fe_mod((a.Y + a.Z) * (a.Y + a.Z) - gamma - delta);
    res.Y = fe_mod(alpha * (4 * beta - res.X) - 8 * gamma * gamma);
    return res;
}
//----------------------------------------------------------------------------------------------------------------------
// add-2007-bl
jacobian_point add(const jacobian_point &a, const jacobian_point &b)
{
    if (a.Z == 0)
        return b;
    if (b.Z == 0)
        return a;
    const cpp_int Z1Z1 = fe_mod(a.Z * a.Z);
    const cpp_int Z2Z2 = fe_mod(b.Z * b.Z);
    const cpp_int U1 = fe_mod(a.X * Z2Z2);
    const cpp_int U2 = fe_mod(b.X * Z1Z1);
    const cpp_int S1 = fe_mod(a.Y * b.Z * Z2Z2);
    const cpp_int S2 = fe_mod(b.Y * a.Z * Z1Z1);
    const cpp_int H = fe_mod(U2 - U1);
    const cpp_int r = fe_mod(2 * (S2 - S1));
    if (H == 0)
        return r == 0 ? dbl(a) : jacobian_point{1, 1, 0};
    const cpp_int I = fe_mod(4 * H * H);
    const cpp_int J = fe_mod(H * I);
    const cpp_int V = fe_mod(U1 * I);
    jacobian_point res;
    res.X = fe_mod(r * r - J - 2 * V);
    res.Y = fe_mod(r * (V - res.X) - 2 * S1 * J);
    res.Z = fe_mod(((a.Z + b.Z) * (a.Z + b.Z) - Z1Z1 - Z2Z2) * H);
    return res;
}
//----------------------------------------------------------------------------------------------------------------------
point add(const point &a, const point &b)
{
    return to_affine(add(to_jacobian(a), to_jacobian(b)));
}
//----------------------------------------------------------------------------------------------------------------------
point mul(const cpp_int &k, const point &a)
{
    const jacobian_point a_jacobian = to_jacobian(a);
    jacobian_point res{1, 1, 0};
    for (std::size_t i = k == 0 ? 0 : boost::multiprecision::msb(k) + 1; i-- > 0;)
    {
        res = dbl(res);
        if (boost::multiprecision::bit_test(k, i))
            res = add(res, a_jacobian);
    }
    return to_affine(res);
}
//----------------------------------------------------------------------------------------------------------------------
// compressed-x: low 383 bits are x, the most significant bit is the parity of y
bool decode(const helios_point_t &encoded, point &point_out)
{
    const cpp_int v = load_le(to_bytes(encoded), BYTES);
    point_out.x = v & ((cpp_int(1) << 383) - 1);
    if (point_out.x >= P)
        return false;
    if (!fe_sqrt(helios_rhs(point_out.x), point_out.y))
        return false;
    const bool y_odd = boost::multiprecision::bit_test(v, 383);
    if (y_odd && point_out.y == 0)
        return false;
    if (boost::multiprecision::bit_test(point_out.y, 0) != y_odd)
        point_out.y = P - point_out.y;
    point_out.infinity = false;
    return true;
}
//----------------------------------------------------------------------------------------------------------------------
bool encode(const point &a, helios_point_t &encoded_out)
{
    if (a.infinity)
        return false;
    cpp_int v = a.x;
    if (boost::multiprecision::bit_test(a.y, 0))
        boost::multiprecision::bit_set(v, 383);
    store_le(v, to_bytes(encoded_out));
    return true;
}
//----------------------------------------------------------------------------------------------------------------------
// RFC 9380 expand_message_xmd with H_64
std::string expand_message_xmd(const void *data, const std::size_t data_length, const std::size_t out_length)
{
    const std::string dst_prime = std::string(H2C_DST) + static_cast<char>(sizeof(H2C_DST) - 1);

    std::string msg_prime(128, '\0');
    msg_prime.append(static_cast<const char*>(data), data_length);
    msg_prime += static_cast<char>(out_length >> 8);
    msg_prime += static_cast<char>(out_length & 0xff);
    msg_prime += '\0';
    msg_prime += dst_prime;

    unsigned char b_0[64];
    derive_bytes_64(msg_prime.data(), msg_prime.size(), b_0);

    std::string uniform_bytes;
    unsigned char b_i[64] = {};
    for (std::size_t i = 1; uniform_bytes.size() < out_length; ++i)
    {
        std::string input;
        for (std::size_t j = 0; j < sizeof(b_0); ++j)
            input += static_cast<char>(b_0[j] ^ b_i[j]);
        input += static_cast<char>(i);
        input += dst_prime;
        derive_bytes_64(input.data(), input.size(), b_i);
        uniform_bytes.append(reinterpret_cast<const char*>(b_i), sizeof(b_i));
    }
    uniform_bytes.resize(out_length);
    return uniform_bytes;
}
//----------------------------------------------------------------------------------------------------------------------
// RFC 9380 simplified SWU map
point map_to_curve_sswu(const cpp_int &u)
{
    const cpp_int tv1 = fe_inv(SSWU_Z * SSWU_Z * fe_pow(u, 4) + SSWU_Z * u * u);
    cpp_int x1 = fe_mod(fe_mod(-HELIOS_B * fe_inv(HELIOS_A)) * (1 + tv1));
    if (tv1 == 0)
        x1 = fe_mod(HELIOS_B * fe_inv(SSWU_Z * HELIOS_A));
    const cpp_int x2 = fe_mod(SSWU_Z * u * u * x1);

    point res;
    res.infinity = false;
    if (fe_is_square(helios_rhs(x1)))
    {
        res.x = x1;
        fe_sqrt(helios_rhs(x1), res.y);
    }
    else
    {
        res.x = x2;
        fe_sqrt(helios_rhs(x2), res.y);
    }
    if (boost::multiprecision::bit_test(u, 0) != boost::multiprecision::bit_test(res.y, 0))
        res.y = fe_mod(-res.y);
    return res;
}
//----------------------------------------------------------------------------------------------------------------------
point hash_to_curve(const void *data, const std::size_t data_length)
{
    const std::string uniform_bytes = expand_message_xmd(data, data_length, 2 * 64);
    const unsigned char *bytes = reinterpret_cast<const unsigned char*>(uniform_bytes.data());
    const cpp_int u0 = load_be(bytes, 64) % P;
    const cpp_int u1 = load_be(bytes + 64, 64) % P;
    return add(map_to_curve_sswu(u0), map_to_curve_sswu(u1));
}
//----------------------------------------------------------------------------------------------------------------------
// M-383 Montgomery ladder, see Jamtis § 3.3.1
x383_pubkey_t ladder(const x383_scalar_t &d, const cpp_int &u_in)
{
    const cpp_int k = load_le(d.data, BYTES) & ~cpp_int(7);
    const cpp_int x1 = fe_mod(u_in & ((cpp_int(1) << 383) - 1));
    const cpp_int a24 = (M383_A - 2) / 4;
    cpp_int x2 = 1, z2 = 0, x3 = x1, z3 = 1;
    bool swap = false;
    for (std::size_t t = 384; t-- > 0;)
    {
        const bool k_t = boost::multiprecision::bit_test(k, t);
        if (swap != k_t)
        {
            std::swap(x2, x3);
            std::swap(z2, z3);
        }
        swap = k_t;
        const cpp_int A = fe_mod(x2 + z2), AA = fe_mod(A * A);
        const cpp_int B = fe_mod(x2 - z2), BB = fe_mod(B * B);
        const cpp_int E = fe_mod(AA - BB);
        const cpp_int C = fe_mod(x3 + z3), D = fe_mod(x3 - z3);
        const cpp_int DA = fe_mod(D * A), CB = fe_mod(C * B);
        x3 = fe_mod((DA + CB) * (DA + CB));
        z3 = fe_mod(x1 * (DA - CB) * (DA - CB));
        x2 = fe_mod(AA * BB);
        z2 = fe_mod(E * (AA + a24 * E));
    }
    if (swap)
    {
        std::swap(x2, x3);
        std::swap(z2, z3);
    }

    // z2^(p-2) = 0 if the result is the neutral element
    x383_pubkey_t res;
    store_le(fe_mod(x2 * fe_inv(z2)), res.data);
    return res;
}
//----------------------------------------------------------------------------------------------------------------------
class ReferenceCurveBackend final : public CurveBackend
{
public:
    ReferenceCurveBackend()
    {
        m_G.infinity = false;
        m_G.x = 1;
        fe_sqrt(helios_rhs(m_G.x), m_G.y);
        if (boost::multiprecision::bit_test(m_G.y, 0))
            m_G.y = P - m_G.y;

        static constexpr char H_tag[] = "Monero Generator H";
        static constexpr char T_tag[] = "Monero Generator T";
        m_H = hash_to_curve(H_tag, sizeof(H_tag) - 1);
        m_T = hash_to_curve(T_tag, sizeof(T_tag) - 1);
    }

    bool helios_scalarmult_G(const helios_scalar_t &k, helios_point_t &P_out) const override
    { return encode(mul(load_le(to_bytes(k), BYTES), m_G), P_out); }
    bool helios_scalarmult_H(const helios_scalar_t &k, helios_point_t &P_out) const override
    { return encode(mul(load_le(to_bytes(k), BYTES), m_H), P_out); }
    bool helios_scalarmult_T(const helios_scalar_t &k, helios_point_t &P_out) const override
    { return encode(mul(load_le(to_bytes(k), BYTES), m_T), P_out); }
    bool helios_scalarmult(const helios_scalar_t &k, const helios_point_t &P, helios_point_t &P_out) const override
    {
        point p;
        return decode(P, p) && encode(mul(load_le(to_bytes(k), BYTES), p), P_out);
    }
    bool helios_add(const helios_point_t &P, const helios_point_t &Q, helios_point_t &P_out) const override
    {
        point p, q;
        return decode(P, p) && decode(Q, q) && encode(add(p, q), P_out);
    }
    bool helios_hash_to_point(const void *data, std::size_t data_length, helios_point_t &P_out) const override
    { return encode(hash_to_curve(data, data_length), P_out); }
    bool helios_point_valid(const helios_point_t &P) const override
    {
        point p;
        return decode(P, p);
    }
    bool helios_scalar_muladd(const helios_scalar_t &a,
        const helios_scalar_t &b,
        const helios_scalar_t &c,
        helios_scalar_t &k_out) const override
    {
        store_le((load_le(to_bytes(a), BYTES) * load_le(to_bytes(b), BYTES) + load_le(to_bytes(c), BYTES)) % Q,
            to_bytes(k_out));
        return true;
    }

    bool x383_scalarmult_base(const x383_scalar_t &d, x383_pubkey_t &D_out) const override
    {
        D_out = ladder(d, 12);
        return true;
    }
    bool x383_scalarmult(const x383_scalar_t &d, const x383_pubkey_t &D, x383_pubkey_t &D_out) const override
    {
        D_out = ladder(d, load_le(D.data, BYTES));
        return true;
    }
    bool x383_scalar_div(const x383_scalar_t &d1, const x383_scalar_t &d2, x383_scalar_t &q_out) const override
    {
        // 8 * (d1 * (8 * d2)^-1 mod l)
        const cpp_int d2_times_8 = (8 * load_le(d2.data, BYTES)) % L;
        if (d2_times_8 == 0)
            return false;
        const cpp_int d2_times_8_inv = boost::multiprecision::powm(d2_times_8, L - 2, L);
        store_le(8 * ((load_le(d1.data, BYTES) * d2_times_8_inv) % L), q_out.data);
        return true;
    }

private:
    point m_G;
    point m_H;
    point m_T;
};
//----------------------------------------------------------------------------------------------------------------------
} //anonymous namespace
//----------------------------------------------------------------------------------------------------------------------
const CurveBackend& reference_curve_backend()
{
    static const ReferenceCurveBackend backend;
    return backend;
}
//----------------------------------------------------------------------------------------------------------------------
} //namespace test
} //namespace jamtis
