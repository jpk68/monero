// Copyright (c) 2025, The Monero Project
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

//! @file Exceptions thrown by Jamtis

#pragma once

//local headers

//third party headers

//standard headers
#include <stdexcept>

//forward declarations

namespace jamtis
{
#define JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(e, b) class e: public b { using b::b; };

class jamtis_logic_error: public std::logic_error { using std::logic_error::logic_error; };

JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(bad_address_type,       jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(component_out_of_order, jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(invalid_point,          jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(missing_components,     jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(missing_randomness,     jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(missing_ephemeral_key,  jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(too_few_inputs,         jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(too_many_inputs,        jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(too_few_outputs,        jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(too_many_outputs,       jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(integer_overflow,       jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(invalid_enote_type,     jamtis_logic_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(transcript_overflow,    jamtis_logic_error)

class jamtis_runtime_error: public std::runtime_error { using std::runtime_error::runtime_error; };

JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(crypto_function_failed,    jamtis_runtime_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(not_enough_money,          jamtis_runtime_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(not_enough_usable_money,   jamtis_runtime_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(unexpected_scan_failure,   jamtis_runtime_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(burnt_enote,               jamtis_runtime_error)
JAMTIS_DEFINE_SIMPLE_ERROR_TYPE(not_implemented_384,       jamtis_runtime_error)

/// one needs to include misc_log_ex.h to use the following macros
#define JAMTIS_THROW(errtype, message) {      \
        std::stringstream ss;                 \
        ss << message;                        \
        const std::string msg_str = ss.str(); \
        LOG_ERROR(msg_str);                   \
        throw errtype(msg_str);               \
    }
#define JAMTIS_CHECK_AND_THROW(expr, errtype, message) if (!(expr)) { JAMTIS_THROW(errtype, message) }

#undef JAMTIS_DEFINE_SIMPLE_ERROR_TYPE
} //namespace jamtis
