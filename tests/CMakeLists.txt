# SPDX-License-Identifier: GPL-3.0-or-later

find_package(Threads REQUIRED)
add_executable(test_smoke unit/test_smoke.c)
target_link_libraries(test_smoke PRIVATE wolfcert Threads::Threads)
add_test(NAME smoke COMMAND test_smoke)

add_executable(test_keygen unit/test_keygen.c)
target_include_directories(test_keygen PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(test_keygen PRIVATE wolfcert)
add_test(NAME keygen COMMAND test_keygen)

add_executable(test_csr unit/test_csr.c)
target_include_directories(test_csr PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(test_csr PRIVATE wolfcert)
add_test(NAME csr COMMAND test_csr)

if(WOLFCERT_ENABLE_BUILTIN_TRANSPORT)
    add_executable(test_net unit/test_net.c)
    target_include_directories(test_net PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(test_net PRIVATE wolfcert)
    add_test(NAME net COMMAND test_net)
    set_tests_properties(net PROPERTIES TIMEOUT 30)
endif()

add_executable(test_transport unit/test_transport.c)
target_include_directories(test_transport PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(test_transport PRIVATE wolfcert Threads::Threads)
add_test(NAME transport COMMAND test_transport)
# A lost never-0 guard spins the read-until-close loop, so bound the run.
set_tests_properties(transport PROPERTIES TIMEOUT 30)

add_executable(test_http unit/test_http.c)
target_include_directories(test_http PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(test_http PRIVATE wolfcert Threads::Threads)
add_test(NAME http COMMAND test_http)
# Bad response framing shows up as a hang, not a wrong answer.
set_tests_properties(http PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)

add_executable(test_parse_negative unit/test_parse_negative.c)
target_include_directories(test_parse_negative PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(test_parse_negative PRIVATE wolfcert)
add_test(NAME parse_negative COMMAND test_parse_negative)

add_executable(test_tls_http integration/test_tls_http.c)
target_include_directories(test_tls_http PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(test_tls_http PRIVATE wolfcert Threads::Threads)
add_test(NAME tls_http COMMAND test_tls_http)
set_tests_properties(tls_http PROPERTIES SKIP_RETURN_CODE 77)

if(WOLFCERT_ENABLE_EST)
    add_executable(test_est unit/test_est.c)
    target_include_directories(test_est PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(test_est PRIVATE wolfcert Threads::Threads)
    add_test(NAME est COMMAND test_est)
    set_tests_properties(est PROPERTIES SKIP_RETURN_CODE 77)

    add_executable(test_csr_attrs unit/test_csr_attrs.c)
    target_link_libraries(test_csr_attrs PRIVATE wolfcert)
    add_test(NAME csr_attrs COMMAND test_csr_attrs)

    if(WOLFCERT_ENABLE_SERVER)
        add_executable(test_est_roundtrip integration/test_est_roundtrip.c)
        target_link_libraries(test_est_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_roundtrip COMMAND test_est_roundtrip)

        add_executable(test_est_tls_roundtrip integration/test_est_tls_roundtrip.c)
        target_link_libraries(test_est_tls_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_tls_roundtrip COMMAND test_est_tls_roundtrip)

        add_executable(test_est_mtls_roundtrip integration/test_est_mtls_roundtrip.c)
        target_link_libraries(test_est_mtls_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_mtls_roundtrip COMMAND test_est_mtls_roundtrip)

        add_executable(test_est_chain_roundtrip integration/test_est_chain_roundtrip.c)
        target_link_libraries(test_est_chain_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_chain_roundtrip COMMAND test_est_chain_roundtrip)
        set_tests_properties(est_chain_roundtrip PROPERTIES SKIP_RETURN_CODE 77)

        add_executable(test_est_devid_roundtrip integration/test_est_devid_roundtrip.c)
        target_link_libraries(test_est_devid_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
        target_include_directories(test_est_devid_roundtrip PRIVATE ${CMAKE_SOURCE_DIR}/src)
        add_test(NAME est_devid_roundtrip COMMAND test_est_devid_roundtrip)
        set_tests_properties(est_devid_roundtrip PROPERTIES SKIP_RETURN_CODE 77)

        add_executable(test_est_pha_roundtrip integration/test_est_pha_roundtrip.c)
        target_link_libraries(test_est_pha_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_pha_roundtrip COMMAND test_est_pha_roundtrip)
        set_tests_properties(est_pha_roundtrip PROPERTIES SKIP_RETURN_CODE 77)

        add_executable(test_est_async_roundtrip integration/test_est_async_roundtrip.c)
        target_link_libraries(test_est_async_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_async_roundtrip COMMAND test_est_async_roundtrip)
        set_tests_properties(est_async_roundtrip PROPERTIES SKIP_RETURN_CODE 77)

        add_executable(test_est_csr_attrs_roundtrip integration/test_est_csr_attrs_roundtrip.c)
        target_link_libraries(test_est_csr_attrs_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_csr_attrs_roundtrip COMMAND test_est_csr_attrs_roundtrip)

        add_executable(test_est_csr_attrs_apply_roundtrip integration/test_est_csr_attrs_apply_roundtrip.c)
        target_link_libraries(test_est_csr_attrs_apply_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_csr_attrs_apply_roundtrip COMMAND test_est_csr_attrs_apply_roundtrip)

        add_executable(test_est_csr_attrs_enforce integration/test_est_csr_attrs_enforce.c)
        target_link_libraries(test_est_csr_attrs_enforce PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_csr_attrs_enforce COMMAND test_est_csr_attrs_enforce)

        add_executable(test_est_chunked_robustness integration/test_est_chunked_robustness.c)
        target_link_libraries(test_est_chunked_robustness PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_chunked_robustness COMMAND test_est_chunked_robustness)

        add_executable(test_est_pending_roundtrip integration/test_est_pending_roundtrip.c)
        target_link_libraries(test_est_pending_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_pending_roundtrip COMMAND test_est_pending_roundtrip)

        add_executable(test_est_mldsa_roundtrip integration/test_est_mldsa_roundtrip.c)
        target_link_libraries(test_est_mldsa_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
        add_test(NAME est_mldsa_roundtrip COMMAND test_est_mldsa_roundtrip)

    endif()
endif()

# Protocol-agnostic server tests.
if(WOLFCERT_ENABLE_SERVER)
    add_executable(test_server_stop_idle integration/test_server_stop_idle.c)
    target_include_directories(test_server_stop_idle PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(test_server_stop_idle PRIVATE wolfcert_testserver Threads::Threads)
    add_test(NAME server_stop_idle COMMAND test_server_stop_idle)
    # A stop that cannot interrupt an idle peer hangs the serving thread.
    set_tests_properties(server_stop_idle PROPERTIES TIMEOUT 90)

    add_executable(test_server_ca unit/test_server_ca.c)
    target_include_directories(test_server_ca PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(test_server_ca PRIVATE wolfcert_testserver Threads::Threads)
    add_test(NAME server_ca COMMAND test_server_ca)

    add_executable(test_server unit/test_server.c)
    target_link_libraries(test_server PRIVATE wolfcert_testserver)
    add_test(NAME server COMMAND test_server)
endif()

if(WOLFCERT_ENABLE_SCEP)
    add_executable(test_scep_msg unit/test_scep_msg.c)
    target_include_directories(test_scep_msg PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(test_scep_msg PRIVATE wolfcert Threads::Threads)
    add_test(NAME scep_msg COMMAND test_scep_msg)
endif()

if(WOLFCERT_ENABLE_SCEP AND WOLFCERT_ENABLE_SERVER)
    add_executable(test_scep_roundtrip integration/test_scep_roundtrip.c)
    target_include_directories(test_scep_roundtrip PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(test_scep_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
    add_test(NAME scep_roundtrip COMMAND test_scep_roundtrip)

    add_executable(test_scep_poll_roundtrip integration/test_scep_poll_roundtrip.c)
    target_include_directories(test_scep_poll_roundtrip PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(test_scep_poll_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
    add_test(NAME scep_poll_roundtrip COMMAND test_scep_poll_roundtrip)

    add_executable(test_scep_get_cert integration/test_scep_get_cert.c)
    target_include_directories(test_scep_get_cert PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(test_scep_get_cert PRIVATE wolfcert_testserver Threads::Threads)
    add_test(NAME scep_get_cert COMMAND test_scep_get_cert)

    add_executable(test_scep_async_roundtrip integration/test_scep_async_roundtrip.c)
    target_link_libraries(test_scep_async_roundtrip PRIVATE wolfcert_testserver Threads::Threads)
    add_test(NAME scep_async_roundtrip COMMAND test_scep_async_roundtrip)

endif()

# The wolfcert-server cases bind 127.0.0.1 ports from 18086 up.
if(WOLFCERT_ENABLE_CLI AND WOLFCERT_ENABLE_EST AND WOLFCERT_ENABLE_SCEP AND UNIX)
    set(cli_test_env "")
    if(WOLFCERT_ENABLE_SERVER)
        set(cli_test_env "WOLFCERT_SERVER=$<TARGET_FILE:wolfcert-server>")
    endif()
    add_test(NAME cli_proto_scoping
             COMMAND ${CMAKE_COMMAND} -E env ${cli_test_env} bash
                     ${CMAKE_CURRENT_SOURCE_DIR}/integration/cli_proto_scoping.sh
                     $<TARGET_FILE:wolfcert-client>)
    # The script exits 77 when the CLI cannot initialise (WOLFSSL_NO_MALLOC).
    set_tests_properties(cli_proto_scoping PROPERTIES SKIP_RETURN_CODE 77)
endif()
