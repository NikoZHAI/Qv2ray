function(ADD_QV2RAY_TEST TEST_NAME TEST_SOURCE)
    add_executable(${TEST_NAME} ${TEST_SOURCE} catch.hpp)
    target_include_directories(${TEST_NAME}
        PRIVATE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        )
    target_link_libraries(
        ${TEST_NAME}
        PRIVATE
        $<$<TARGET_EXISTS:qv2ray_baselib>:qv2ray_baselib>
        )

    add_test(NAME QV2RAY_TEST_${TEST_NAME} COMMAND ${ARGN} $<TARGET_FILE:${TEST_NAME}>)
endfunction()

ADD_QV2RAY_TEST(parse_ss_url src/core/connection/TestParseSS.cpp)
ADD_QV2RAY_TEST(parse_vmess_url src/core/connection/TestParseVmess.cpp)
target_compile_definitions(parse_vmess_url PRIVATE QV_TEST_SNI_HELPER="${CMAKE_CURRENT_SOURCE_DIR}/vmess_sni.py")
ADD_QV2RAY_TEST(parse_vless_url src/core/connection/TestParseVLESS.cpp)
ADD_QV2RAY_TEST(generation src/core/connection/TestGeneration.cpp)
ADD_QV2RAY_TEST(kernel_profile src/TestKernelProfile.cpp)
ADD_QV2RAY_TEST(stats_session src/TestStatsSession.cpp)
ADD_QV2RAY_TEST(qjsonio libs/QJsonStruct/QJsonIO.cpp)
ADD_QV2RAY_TEST(realping src/components/latency/TestRealPing.cpp)

if(APPLE AND NOT IOS)
    if(TARGET QvPlugin-BuiltinSubscriptionSupport AND TARGET QvPlugin-BuiltinProtocolSupport)
        ADD_QV2RAY_TEST(subscriptions src/TestSubscriptions.cpp /usr/bin/sandbox-exec -p
            "(version 1)(allow default)(deny file-read* (subpath \"/private/var/run/qv2ray-aio-tun\") (subpath \"/private/var/run/qv2ray-tun\"))")
        add_dependencies(subscriptions QvPlugin-BuiltinSubscriptionSupport QvPlugin-BuiltinProtocolSupport)
        target_compile_definitions(subscriptions PRIVATE
            QV_TEST_PLUGIN_DIR="$<TARGET_FILE_DIR:QvPlugin-BuiltinSubscriptionSupport>")
    endif()
    ADD_QV2RAY_TEST(aio_profile src/TestAioProfile.cpp)
    ADD_QV2RAY_TEST(aio_kernel src/TestAioKernel.cpp)
    ADD_QV2RAY_TEST(aio_connection src/TestAioConnection.cpp)
    set_target_properties(aio_kernel PROPERTIES MACOSX_BUNDLE TRUE MACOSX_BUNDLE_GUI_IDENTIFIER "org.qv2ray.aio")
endif()
