find_package(OpenSSL REQUIRED)

# The pytest integration tests run once per ziti CLI, each run with its own testdata dir: four parallel lists,
# the test name, the testdata dir, the ziti CLI and the legacy flag of every run.
# By default that is one run, pytest-integ, with the ziti on PATH. ZITI_CLI_LIST is a file with a
# "<name> <path to ziti>" line per ziti to test against instead, e.g. several releases installed side by side:
# each becomes a test pytest-integ-<name> that keeps its results in testdata/<name>.
# A name that ends in "-legacy" (e.g. "v1.6.23-legacy") is a run of that ziti with INTEG_LEGACY_AUTH=1: the
# quickstart fixture (conftest.py) then removes the OIDC api from the controller, so the SDK logs in the legacy way.
set(ZITI_CLI_LIST "" CACHE FILEPATH "file with a '<name> <path to ziti>' line per ziti to run the integration tests against")
set(INTEG_TEST_DATA_DIR "${CMAKE_CURRENT_BINARY_DIR}/testdata")
set(integ_tests)
set(integ_data_dirs)
set(integ_clis)
set(integ_legacy) # 0 or 1 per run: a CMake list cannot hold an empty element
if (ZITI_CLI_LIST)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${ZITI_CLI_LIST}")
    file(STRINGS "${ZITI_CLI_LIST}" ziti_cli_lines)
    foreach (line IN LISTS ziti_cli_lines)
        if (line MATCHES "^([^ ]+) (.+)$")
            set(cli_name "${CMAKE_MATCH_1}")
            set(cli_path "${CMAKE_MATCH_2}")
            if (NOT EXISTS "${cli_path}")
                message(FATAL_ERROR "ZITI_CLI_LIST ${ZITI_CLI_LIST}: ${cli_name}: no ziti at ${cli_path}")
            endif ()
            set(cli_legacy 0)
            if (cli_name MATCHES "-legacy$")
                set(cli_legacy 1)
            endif ()
            list(APPEND integ_tests "pytest-integ-${cli_name}")
            list(APPEND integ_data_dirs "${INTEG_TEST_DATA_DIR}/${cli_name}")
            list(APPEND integ_clis "${cli_path}")
            list(APPEND integ_legacy ${cli_legacy})
        endif ()
    endforeach ()
    if (NOT integ_tests)
        message(FATAL_ERROR "no '<name> <path to ziti>' lines in ZITI_CLI_LIST ${ZITI_CLI_LIST}")
    endif ()
    message(NOTICE "ziti clis: ${integ_clis}")
else ()
    find_program(ZITI_CLI NAMES ziti)
    if (NOT ZITI_CLI)
        message(WARNING "ziti cli was not found: integration testing is not possible")
        return()
    endif ()
    message(NOTICE "ziti cli: ${ZITI_CLI}")
    list(APPEND integ_tests pytest-integ)
    list(APPEND integ_data_dirs "${INTEG_TEST_DATA_DIR}")
    list(APPEND integ_clis "${ZITI_CLI}")
    list(APPEND integ_legacy 0)
endif ()

set(qs_home ${CMAKE_CURRENT_BINARY_DIR}/qs-home)
set(test_client_jwt ${qs_home}/test-client.jwt)
set(test_server_jwt ${qs_home}/test-server.jwt)
set(test_client_json ${qs_home}/test-client.json)
set(test_server_json ${qs_home}/test-server.json)
set(test_service test-service)
set(test_jwt_signer_key ${qs_home}/test-jwt-signer.key)
set(test_jwt_signer_kid ${qs_home}/test-jwt-signer.kid)

CONFIGURE_FILE(${CMAKE_CURRENT_SOURCE_DIR}/test-data.h.in
        ${CMAKE_CURRENT_BINARY_DIR}/include/test-data.h
        @ONLY
)

add_executable(echo-server echo-server.c)
target_link_libraries(echo-server PRIVATE ziti)

add_executable(IntegrationTests
        main.cpp
        legacy-auth.cpp
        oidc-tests.cpp
        ctrl_tests.cpp
        api_session_retry_tests.cpp
        api_session_retry_test_helper.c
        ../ztx_test_helper.c
        enroll_tests.cpp
        enroll_token_tests.cpp
        enroll_mode_tests.cpp
        cert_extension_tests.cpp
        connect_tests.cpp
        bind_tests.cpp
        zitilib_tests.cpp
        zl_connect_tests.cpp
        zl_bind_tests.cpp
        zl_bind_helper.c
        zl_listen_tests.cpp
        e2e_tests.cpp
        session_cert_tests.cpp
)
target_include_directories(IntegrationTests
        PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/include
        PRIVATE ${ziti-sdk_SOURCE_DIR}/inc_internal
        PRIVATE ${ziti-sdk_SOURCE_DIR}/library   # posture.h, for ../ztx_test_helper.c, includes proto/edge_client.pb-c.h
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_link_libraries(IntegrationTests
        PRIVATE ziti
        PRIVATE Catch2::Catch2WithMain
        PRIVATE OpenSSL::Crypto
)

set_target_properties(IntegrationTests PROPERTIES
        CXX_STANDARD 23
        C_STANDARD 11
)
if (MINGW)
    target_link_options(IntegrationTests PRIVATE -static-libgcc)
endif ()

find_program(Python3_EXECUTABLE NAMES python3 python)
if (Python3_EXECUTABLE)
    message(NOTICE "python3: ${Python3_EXECUTABLE}")
    set(INTEG_VENV_DIR "${CMAKE_CURRENT_BINARY_DIR}/venv")
    if (NOT EXISTS "${INTEG_VENV_DIR}")
        message(NOTICE "creating pytest venv at ${INTEG_VENV_DIR}")
        execute_process(
                COMMAND ${Python3_EXECUTABLE} -m venv venv
                WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
                RESULT_VARIABLE _venv_rc
                ERROR_VARIABLE _venv_err
                OUTPUT_VARIABLE _venv_out
        )
        if (NOT _venv_rc EQUAL 0)
            message(NOTICE "venv output: ${_venv_out}")
            message(NOTICE "venv error: ${_venv_err}")
            message(WARNING "creating the pytest venv failed[${_venv_rc}]")
        endif ()
    endif ()
    find_program(PIP_EXECUTABLE NAMES pip3 pip PATHS "${INTEG_VENV_DIR}/bin" "${INTEG_VENV_DIR}/Scripts" NO_DEFAULT_PATH)
    message(NOTICE "pip: ${PIP_EXECUTABLE}")
    execute_process(
            COMMAND "${PIP_EXECUTABLE}" install -U -r "${CMAKE_CURRENT_SOURCE_DIR}/requirements.txt"
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
            RESULT_VARIABLE _pip_rc
            ERROR_VARIABLE _pip_err
            OUTPUT_VARIABLE _pip_out
    )
    if (NOT _pip_rc EQUAL 0)
        message(NOTICE "pip output: ${_pip_out}")
        message(NOTICE "pip error: ${_pip_err}")
        message(WARNING "pip install pytest failed[${_pip_rc}]: pytest-based integration testing is not enabled")
    endif ()

    find_program(PYTEST_EXECUTABLE NAMES pytest PATHS "${INTEG_VENV_DIR}/bin" "${INTEG_VENV_DIR}/Scripts" NO_DEFAULT_PATH)
    message(NOTICE "pytest: ${PYTEST_EXECUTABLE}")
    if (EXISTS "${PYTEST_EXECUTABLE}")
        file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/tests")
        file(GLOB test_scripts RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}" "*.py" "pytest.toml")
        list(FILTER test_scripts EXCLUDE REGEX "^install-ziti-clis\\.py$") # not a test: it makes the ZITI_CLI_LIST file
        foreach (f ${test_scripts})
            message(NOTICE "found test script: ${f}")
            configure_file(${f} "${CMAKE_CURRENT_BINARY_DIR}/tests/${f}" COPYONLY)
        endforeach ()

        # env.in is filled in with run_data_dir, run_cli and run_legacy_auth
        foreach (test_name run_data_dir run_cli run_legacy_auth IN ZIP_LISTS integ_tests integ_data_dirs integ_clis integ_legacy)
            file(MAKE_DIRECTORY ${run_data_dir})
            configure_file(env.in ${test_name}-env.in @ONLY)
            file(GENERATE OUTPUT "${run_data_dir}/env.$<CONFIG>"
                    INPUT ${CMAKE_CURRENT_BINARY_DIR}/${test_name}-env.in)
            add_test(NAME ${test_name}
                    COMMAND ${PYTEST_EXECUTABLE} -v
                    --basetemp ${run_data_dir}/temp
                    --envfile ${run_data_dir}/env.$<CONFIG>
                    --junitxml=${run_data_dir}/TEST-integration-tests.xml
                    "${CMAKE_CURRENT_BINARY_DIR}/tests"
                    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
            )
            set_tests_properties(${test_name} PROPERTIES
                    TIMEOUT 600
                    LABELS integ # ctest -L integ
                    DEPENDS "sample_enroll;IntegrationTests;echo-server"
                    RESOURCE_LOCK ziti-quickstart # the quickstart uses fixed ports: one run at a time
            )
        endforeach ()

        list(GET integ_clis 0 first_cli)
        list(GET integ_data_dirs 0 first_data_dir)
        add_custom_target(run-quickstart
                COMMENT "start ziti quickstart for manual testing"
                COMMAND ${first_cli} edge quickstart --home ${first_data_dir}/temp/qs_rootcurrent
                USES_TERMINAL
        )
    endif ()
else ()
    message(WARNING "python3 not found: pytest-based integration testing is not enabled")
endif ()

