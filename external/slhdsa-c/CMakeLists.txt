# Vendored SLH-DSA (FIPS 205) implementation from https://github.com/pq-code-package/slhdsa-c
# License: ISC (see LICENSE). See VENDORED.md for the exact upstream revision.
#
# Only the "pure" and "internal" SLH-DSA APIs are built (no prehash variants).

add_library(slhdsa_static STATIC
  sha2_256.c
  sha2_512.c
  sha3_api.c
  sha3_f1600.c
  slh_dsa.c
  slh_sha2.c
  slh_shake.c)

set_target_properties(slhdsa_static PROPERTIES
  C_STANDARD 99
  POSITION_INDEPENDENT_CODE ON)

target_include_directories(slhdsa_static PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
