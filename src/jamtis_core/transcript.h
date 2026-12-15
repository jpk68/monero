// Copyright (c) 2024-2026, The Monero Project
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

// Transcript class for assembling data that needs to be hashed.

#pragma once

//local headers
#include "core_types.h"
#include "int-util.h"
#include "memwipe.h"
#include "span.h"

//third party headers

//standard headers
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <type_traits>

//forward declarations


namespace jamtis
{

////
// Transcript
// - build a transcript of byte strings to be hashed with H_b(x)
// - domain separator is copied as raw bytes: no length prefix, no null terminator
// - unsigned 64-bit integers are added to the transcript in little-endian form
// - other integers and enums are not allowed, except JamtisEnoteType, which is added as "payment" or "change"
// - byte spans are copied as-is, which allows variable-length shared secrets
// - does not use dynamic allocation; the buffer is wiped on destruction
///
class Transcript final
{
public:
    static constexpr std::size_t MAX_SIZE{512};

//constructors
    /// normal constructor
    template <std::size_t N, typename... Ts>
    Transcript(const unsigned char (&domain_sep)[N], const Ts&... args)
    {
        static_assert(N >= 1);

        // copy domain separator, excluding null terminator
        append_bytes(domain_sep, N - 1);

        // copy types into buffer
        (append(args), ...);
    }

//overloaded operators
    /// disable copy/move
    Transcript(const Transcript&) = delete;
    Transcript& operator=(const Transcript&) = delete;

//member functions
    const void* data() const noexcept { return m_transcript; }
    std::size_t size() const noexcept { return m_size; }

//destructors
    ~Transcript()
    {
        // wipe the buffer on leave in case it contains sensitive data
        memwipe(m_transcript, sizeof(m_transcript));
    }

private:
//member functions
    void append_bytes(const void *data, const std::size_t length);

    void append(const epee::span<const unsigned char> bytes)
    {
        append_bytes(bytes.data(), bytes.size());
    }

    void append(std::uint64_t val)
    {
        val = SWAP64LE(val);
        append_bytes(&val, sizeof(val));
    }

    void append(const JamtisEnoteType enote_type);

    template <typename U>
    void append(const U &val)
    {
        static_assert(std::is_standard_layout_v<U>);
        static_assert(!std::is_arithmetic_v<U>);
        static_assert(!std::is_enum_v<U>);
        static_assert(alignof(U) == 1);
        static_assert(!std::is_pointer_v<U>);

        append_bytes(&val, sizeof(val));
    }

//member variables
    /// the transcript buffer
    unsigned char m_transcript[MAX_SIZE];
    /// number of bytes written
    std::size_t m_size{0};
};

template <const auto & domain_sep, typename... Ts>
Transcript make_transcript(const Ts&... args)
{
    return Transcript(domain_sep, args...);
}

} //namespace jamtis
