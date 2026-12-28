cmake_policy(SET CMP0134 NEW) # allow find_package to use the CMAKE_IMPORT_FILE_VERSION variable
find_package(Catch2 CONFIG)
if (NOT Catch2_FOUND)
    message(NOTICE "Catch2 not found or is not compatible.")
    return()
endif ()
message("catch2 is ${Catch2_CONFIG}")

add_executable(all_tests
        test_ziti_model.cpp
        test_jwt.cpp
        model_tests.cpp
        test_metrics.cpp
        enum_tests.cpp
        collections_tests.cpp
        buffer_tests.cpp
        pool_tests.cpp
        catch2_includes.hpp
        ziti_src_tests.cpp
        message_tests.cpp
        e2ee_tests.cpp
        util_tests.cpp
        oidc_recovery_tests.cpp
        oidc_auth_retry_tests.cpp
        ext_oidc_page_tests.cpp
        ext_oidc_cancel_tests.cpp
        ext_oidc_authorize_params_tests.cpp
        ctrl_endpoint_tests.cpp
        ctrl_auth_tests.cpp
        ctrl_response_tests.cpp
        cert_ext_client_tests.cpp
        json_request_tests.cpp
        legacy_auth_tests.cpp
        session_cert_req_tests.cpp
        legacy_session_cert_tests.cpp
        ztx_creds_tests.cpp
        fake_edge_endpoint.h
        issue_cert.h
        reauth_tests.cpp
        oidc_transport_tests.cpp
        ztx_test_helper.c
        enroll_url_tests.cpp
        posture_tests.cpp
        posture_route_tests.cpp
        mfa_auth_tests.cpp
        mfa_event_tests.cpp
        totp.h
        totp_jwt.h
        totp_tests.cpp
        totp_token_tests.cpp
        connect_tests.cpp
        conn_close_tests.cpp
        bind_tests.cpp
        zitilib_wait_tests.cpp
        ztx_tests.cpp)

set_target_properties(all_tests PROPERTIES
        CXX_STANDARD 20
        C_STANDARD 11 # ztx_test_helper.c includes zt_internal.h, which needs C11 atomics (MSVC defaults to older C)
)
find_package(OpenSSL REQUIRED)
target_link_libraries(all_tests PRIVATE OpenSSL::Crypto)

# e2ee_tests runs an OpenSSL peer and issues test certificates with it, against whichever TLS
# backend the SDK is built on
option(ZITI_TEST_OPENSSL_PEER "test the TLS backend against an OpenSSL peer (links libssl)" ON)
if (ZITI_TEST_OPENSSL_PEER)
    target_link_libraries(all_tests PRIVATE OpenSSL::SSL)
    target_compile_definitions(all_tests PRIVATE ZITI_TEST_OPENSSL_PEER=1)
endif ()

# the tests delete the keys win32crypto persists into the CNG user key store
if (WIN32)
    target_link_libraries(all_tests PRIVATE ncrypt)
endif ()

target_compile_definitions(all_tests
        PRIVATE ZITI_TEST_DIR=${CMAKE_CURRENT_SOURCE_DIR})
target_include_directories(all_tests
        PRIVATE ${ziti-sdk_SOURCE_DIR}/inc_internal
        PRIVATE ${ziti-sdk_SOURCE_DIR}/library
)

target_link_libraries(all_tests
        PRIVATE ziti
        PRIVATE Catch2::Catch2WithMain)

include(CTest)
add_test(quick_tests all_tests -d yes "~[integ]~[metrics]" -r junit::out=TEST-quick_tests.xml -r console)
set_tests_properties(quick_tests PROPERTIES LABELS quick) # ctest -L quick
if (ziti_ASAN AND APPLE)
    # libc++ annotates the growth of a std::vector for AddressSanitizer, and the Catch2 package is not instrumented:
    # its XML writer (the JUnit report) keeps its open tags in a std::vector<std::string>, grown by the instrumented
    # code of the tests that use the same instantiation and by its own, which does not update the annotation. Once
    # the tests have passed, the report is reported as a container-overflow and the run aborts.
    set_tests_properties(quick_tests PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_container_overflow=0")
endif ()

add_subdirectory(integ)

