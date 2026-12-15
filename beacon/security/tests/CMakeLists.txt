find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_library(beacon_test_image MODULE image.cc)
add_executable(beacon_security_tests tests.cc)
target_include_directories(beacon_security_tests PRIVATE ../src "${out}")
target_link_libraries(beacon_security_tests PRIVATE beacon_security GTest::gtest_main
                      protobuf::libprotobuf nlohmann_json::nlohmann_json)
target_compile_definitions(beacon_security_tests PRIVATE
  IMAGE="$<TARGET_FILE:beacon_test_image>"
  VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/../test-vectors/")
add_dependencies(beacon_security_tests beacon_test_image)
add_test(NAME beacon_security_unit COMMAND beacon_security_tests)

add_executable(beacon_security_probe probe.cc)
target_include_directories(beacon_security_probe PRIVATE ../src "${out}")
target_link_libraries(beacon_security_probe PRIVATE beacon_security protobuf::libprotobuf)
function(test_transport mode)
  add_test(NAME beacon_security_${mode}
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/transport.py"
            $<TARGET_FILE:beacon_security_probe> ${mode} $<TARGET_FILE:protobuf::protoc> $<TARGET_FILE:beacon_security_refresh>)
  set_tests_properties(beacon_security_${mode} PROPERTIES TIMEOUT 120)
endfunction()
test_transport(http)
if(BEACON_SECURITY_GRPC)
  target_compile_definitions(beacon_security_tests PRIVATE BEACON_SECURITY_GRPC)
  test_transport(grpc)
endif()
add_executable(beacon_security_refresh refresh.cc)
target_link_libraries(beacon_security_refresh PRIVATE beacon_security)
target_compile_definitions(beacon_security_refresh PRIVATE IMAGE="$<TARGET_FILE:beacon_test_image>")
add_dependencies(beacon_security_refresh beacon_test_image)
add_executable(beacon_security_overhead EXCLUDE_FROM_ALL overhead.cc)
target_link_libraries(beacon_security_overhead PRIVATE beacon_security)
