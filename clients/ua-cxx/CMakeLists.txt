cmake_minimum_required(VERSION 3.20)
project(scaas_ua_cxx LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
find_package(Threads REQUIRED)

# Rust side: plain `cargo build --release` (no corrosion: one fewer pinned download; the only thing we need from cargo is the
# staticlib plus the cxx-generated header, both at fixed paths under the target dir).
find_program(CARGO cargo REQUIRED)
set(SCAAS_UA_CARGO_TARGET_DIR "${CMAKE_CURRENT_BINARY_DIR}/cargo" CACHE PATH "cargo target dir")
set(_gen "${SCAAS_UA_CARGO_TARGET_DIR}/cxxbridge")
set(_lib "${SCAAS_UA_CARGO_TARGET_DIR}/release/${CMAKE_STATIC_LIBRARY_PREFIX}scaas_ua_cxx${CMAKE_STATIC_LIBRARY_SUFFIX}")
file(GLOB_RECURSE _rs CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.rs" "${CMAKE_CURRENT_SOURCE_DIR}/../ua-rs/src/*.rs")
add_custom_command(
  OUTPUT "${_lib}" "${_gen}/scaas-ua-cxx/src/lib.rs.h" "${_gen}/scaas-ua-cxx/src/wallet.rs.h"
  COMMAND ${CMAKE_COMMAND} -E env "CARGO_TARGET_DIR=${SCAAS_UA_CARGO_TARGET_DIR}"
          ${CARGO} build --release --locked --manifest-path "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml"
  DEPENDS ${_rs} Cargo.toml Cargo.lock build.rs "${CMAKE_CURRENT_SOURCE_DIR}/../ua-rs/Cargo.toml"
  COMMENT "cargo build scaas-ua-cxx")
add_custom_target(scaas_ua_cargo DEPENDS "${_lib}")

add_library(scaas_ua_rust STATIC IMPORTED)
set_target_properties(scaas_ua_rust PROPERTIES IMPORTED_LOCATION "${_lib}")

add_library(scaas_ua STATIC src/scaas_ua.cpp src/wallet.cpp)
add_library(ScaasUa::scaas_ua ALIAS scaas_ua)
add_dependencies(scaas_ua scaas_ua_cargo)
set_source_files_properties(src/scaas_ua.cpp PROPERTIES OBJECT_DEPENDS "${_gen}/scaas-ua-cxx/src/lib.rs.h")
set_source_files_properties(src/wallet.cpp PROPERTIES OBJECT_DEPENDS "${_gen}/scaas-ua-cxx/src/wallet.rs.h")
target_include_directories(scaas_ua PUBLIC include PRIVATE "${_gen}")
target_link_libraries(scaas_ua PUBLIC scaas_ua_rust Threads::Threads ${CMAKE_DL_LIBS})

include(CTest)
if(BUILD_TESTING)
  include(FetchContent)
  # nlohmann/json v3.12.0, pinned by its commit (a moved tag would go unseen); a commit cannot be fetched shallow
  FetchContent_Declare(json GIT_REPOSITORY https://github.com/nlohmann/json.git GIT_TAG 55f93686c01528224f448c19128836e7df245f72)
  FetchContent_MakeAvailable(json)
  set(SCAAS_UA_VECTORS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../smartcontracts/vectors/ua" CACHE PATH "kinds.json / structures.json / portable.json")
  add_executable(vectors_test tests/vectors_test.cpp)
  target_link_libraries(vectors_test PRIVATE ScaasUa::scaas_ua nlohmann_json::nlohmann_json)
  target_compile_definitions(vectors_test PRIVATE SCAAS_UA_VECTORS_DIR="${SCAAS_UA_VECTORS_DIR}")
  foreach(t table_groups_purposes_constants valid_rows invalid_rows natives_native_space_canonical_ids messages structures portable kem_record pqz_key_record
                 portable_purposes holder_refusals registration_args nested_rows nested_inner set_key_args membership_rows msig_update_rows member_sig_hashes
                 governance_bits_rows id_display_rows pay_rows bls_multi public_wraps)
    add_test(NAME ${t} COMMAND vectors_test ${t})
  endforeach()
  # ua-rs-sign T13a: the wallet surface (keys, sign, kem, seal, vault, rs_vault, rs_signatures, zether.json; the facades)
  add_executable(wallet_test tests/wallet_test.cpp)
  target_link_libraries(wallet_test PRIVATE ScaasUa::scaas_ua nlohmann_json::nlohmann_json)
  target_compile_definitions(wallet_test PRIVATE SCAAS_UA_VECTORS_DIR="${SCAAS_UA_VECTORS_DIR}")
  foreach(t load_refuses_wrong_abi_or_features secret_buffer_wiped_after_call handle_freed_once keys_json sign_json rs_signatures_json
                 kem_json seal_json backup_link_restore vault_json rs_vault_json custody seed_backup_sequence
                 error_strings_never_contain_an_input aead_hkdf_hmac zether_facade pqz_facade zether_words pqz_words pqz_key_versions pqz_leaf_json
                 imported_ua_key native_json bls_multi_json)
    add_test(NAME wallet_${t} COMMAND wallet_test ${t})
  endforeach()
  # zether-pool L3 Task 25: the pool's doors and rows; the secret rows through ua-c's test-only library (controller call 25d,
  # clients/ua-c/target/vectors/debug, or SCAAS_UA_C_VECTORS_LIB), opened by dlopen in the test, never by the binding
  add_executable(pool_test tests/pool_test.cpp)
  target_link_libraries(pool_test PRIVATE ScaasUa::scaas_ua nlohmann_json::nlohmann_json ${CMAKE_DL_LIBS})
  target_compile_definitions(pool_test PRIVATE SCAAS_REPO_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../..")
  foreach(t binding_refuses_the_test_only_library commands_are_the_facade_list refusals_at_the_door keys_through_the_abi
                 derivation_rows view_key_rows derivation_secret_rows asp_rows delivery_rows delivery_secret_rows typed_rows custody_rows
                 custody_attest_rows registration_calldata_rows class_b_routes_refuse_the_pool_purpose payment_rows entry_rows
                 state_read release_proofs proving_end_to_end
                 # pqz-pool L3 Task 23 (tests/pqz_pool_rows.hpp)
                 pqz_surface_is_full pqz_door_refusals pqz_pool_purposes_refused_on_the_digest_door pqz_typed_rows
                 pqz_typed_ops_and_payment_rows pqz_derivation_rows pqz_view_key_rows pqz_wire_rows
                 pqz_published_request_rows pqz_asp_rows pqz_delivery_rows pqz_proves_and_reads
                 pqz_key_handles_in_their_slots)
    add_test(NAME pool_${t} COMMAND pool_test ${t})
  endforeach()
endif()
