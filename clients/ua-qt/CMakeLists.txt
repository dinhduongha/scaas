cmake_minimum_required(VERSION 3.24)
project(scaas_ua_qt LANGUAGES CXX)

set(CMAKE_AUTOMOC ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
enable_testing()

find_package(Qt6 REQUIRED COMPONENTS Core Gui Qml QuickTest Test)

find_package(CxxQt QUIET)
if(NOT CxxQt_FOUND)
    include(FetchContent)
    FetchContent_Declare(CxxQt GIT_REPOSITORY https://github.com/kdab/cxx-qt-cmake.git GIT_TAG 0.10.0)
    FetchContent_MakeAvailable(CxxQt)
endif()

cxx_qt_import_crate(MANIFEST_PATH Cargo.toml CRATES scaas_ua_qt LOCKED QT_MODULES Qt::Core Qt::Gui Qt::Qml)
cxx_qt_import_qml_module(scaas_ua_qml_module URI "Scaas.Ua" SOURCE_CRATE scaas_ua_qt)

set(UA_VECTORS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../smartcontracts/vectors/ua" CACHE PATH "kinds.json / structures.json")

add_executable(tst_ua tests/tst_ua.cpp)
target_compile_definitions(tst_ua PRIVATE UA_VECTORS_DIR="${UA_VECTORS_DIR}")
# ua-rs-sign T13b: the C++ side of an app is ua-cxx (its header here, its C++ compiled into the crate by build.rs)
target_include_directories(tst_ua PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../ua-cxx/include)
target_link_libraries(tst_ua PRIVATE scaas_ua_qml_module Qt6::QuickTest Qt6::Qml)
# tests/tst_*.qml: UaKinds (tst_ua.qml), UaWallet (tst_wallet.qml), the pool's free door (tst_pool.qml, zether-pool L3 Task 25),
# the PQZ pool's (tst_pqz_pool.qml, pqz-pool L3 Task 23)
add_test(NAME tst_ua COMMAND tst_ua -input ${CMAKE_CURRENT_SOURCE_DIR}/tests)
set_tests_properties(tst_ua PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")

# Review D-2 (ZAP-0076's Change of 2026-12-14: no wrapper but ua-dart answers "no entry point" for a pool list): a Qt app
# reaches the pool's spend and view doors through ua-cxx's C++ API, compiled into this build. ua-cxx's own readers of the
# four lists the QML door does not reach (viewKeyMalformed, viewKeyImport, sealing.openings, custody.attesting) run here
# against this build's ua-cxx and Rust, each list's count asserted; the secret rows through ua-c's test-only library
# (controller call 25d: clients/ua-c/target/vectors/debug, or SCAAS_UA_C_VECTORS_LIB), opened by dlopen in the test. Review
# C-10: state_read, every page set of zether-pool/state.json scanned through the spend door against its `expect`.
# Zether pool L6 Task 14: the rows whose calls QML does not offer (derivation_rows: the addresses and the payment KEM keys;
# delivery_rows: the opened control; entry_rows) and proving_end_to_end under the release keys.
include(FetchContent)
# nlohmann/json v3.12.0, pinned by its commit (as ua-cxx's)
FetchContent_Declare(json GIT_REPOSITORY https://github.com/nlohmann/json.git GIT_TAG 55f93686c01528224f448c19128836e7df245f72)
FetchContent_MakeAvailable(json)
add_executable(tst_pool_cxx ../ua-cxx/tests/pool_test.cpp)
target_include_directories(tst_pool_cxx PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../ua-cxx/include)
target_link_libraries(tst_pool_cxx PRIVATE scaas_ua_qml_module nlohmann_json::nlohmann_json ${CMAKE_DL_LIBS})
target_compile_definitions(tst_pool_cxx PRIVATE SCAAS_REPO_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../..")
# pqz-pool L3 Task 23: every PQZ pool reader of ua-cxx (tests/pqz_pool_rows.hpp), over this build
foreach(t derivation_secret_rows view_key_rows delivery_secret_rows custody_attest_rows state_read
          derivation_rows delivery_rows entry_rows proving_end_to_end
          pqz_surface_is_full pqz_door_refusals pqz_pool_purposes_refused_on_the_digest_door pqz_typed_rows
          pqz_typed_ops_and_payment_rows pqz_derivation_rows pqz_view_key_rows pqz_wire_rows
          pqz_published_request_rows pqz_asp_rows pqz_delivery_rows pqz_proves_and_reads
          pqz_key_handles_in_their_slots)
    add_test(NAME pool_cxx_${t} COMMAND tst_pool_cxx ${t})
endforeach()
