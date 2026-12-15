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
#include "block_cipher.h"

//local headers
#include "exceptions.h"
#include "misc_log_ex.h"

//third party headers
#include <openssl/evp.h>

//standard headers
#include <memory>

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "jamtis"

namespace jamtis
{
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
static void aes192_single_block(const bool encrypt,
    const unsigned char key[BLOCK_CIPHER_KEY_BYTES],
    const unsigned char in[BLOCK_CIPHER_BYTES],
    unsigned char out[BLOCK_CIPHER_BYTES])
{
    // a single block in ECB mode with no padding is the raw AES-192 permutation
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    JAMTIS_CHECK_AND_THROW(ctx, crypto_function_failed, "AES-192: failed to allocate cipher context");
    JAMTIS_CHECK_AND_THROW(1 == EVP_CipherInit_ex(ctx.get(), EVP_aes_192_ecb(), nullptr, key, nullptr, encrypt ? 1 : 0),
        crypto_function_failed, "AES-192: cipher init failed");
    JAMTIS_CHECK_AND_THROW(1 == EVP_CIPHER_CTX_set_padding(ctx.get(), 0),
        crypto_function_failed, "AES-192: failed to disable padding");

    int out_len = 0;
    JAMTIS_CHECK_AND_THROW(1 == EVP_CipherUpdate(ctx.get(), out, &out_len, in, BLOCK_CIPHER_BYTES),
        crypto_function_failed, "AES-192: cipher update failed");
    JAMTIS_CHECK_AND_THROW(out_len == static_cast<int>(BLOCK_CIPHER_BYTES),
        crypto_function_failed, "AES-192: unexpected output length");

    int final_len = 0;
    JAMTIS_CHECK_AND_THROW(1 == EVP_CipherFinal_ex(ctx.get(), out + out_len, &final_len) && final_len == 0,
        crypto_function_failed, "AES-192: cipher final failed");
}
//-------------------------------------------------------------------------------------------------------------------
//-------------------------------------------------------------------------------------------------------------------
void block_encrypt(const unsigned char key[BLOCK_CIPHER_KEY_BYTES],
    const unsigned char in[BLOCK_CIPHER_BYTES],
    unsigned char out[BLOCK_CIPHER_BYTES])
{
    aes192_single_block(/*encrypt=*/true, key, in, out);
}
//-------------------------------------------------------------------------------------------------------------------
void block_decrypt(const unsigned char key[BLOCK_CIPHER_KEY_BYTES],
    const unsigned char in[BLOCK_CIPHER_BYTES],
    unsigned char out[BLOCK_CIPHER_BYTES])
{
    aes192_single_block(/*encrypt=*/false, key, in, out);
}
//-------------------------------------------------------------------------------------------------------------------
} //namespace jamtis
