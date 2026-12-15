# SPDX-License-Identifier: Apache-2.0
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT OTELCPP_WITH_STL STREQUAL "CXX17"
   OR BUILD_SHARED_LIBS OR NOT OPENTELEMETRY_ABI_VERSION_NO EQUAL 1)
  message(FATAL_ERROR "Beacon Security requires Linux, CXX17 STL, static SDK and ABI v1")
endif()
if(NOT TARGET protobuf::libprotobuf)
  find_package(Protobuf 3.15 REQUIRED)
endif()
find_package(OpenSSL REQUIRED)
find_package(CURL 7.80 REQUIRED)
find_package(ZLIB REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(Threads REQUIRED)
option(BEACON_SECURITY_GRPC "Include unary gRPC delivery" OFF)

set(proto_dir "${CMAKE_CURRENT_SOURCE_DIR}/proto")
set(out "${CMAKE_CURRENT_BINARY_DIR}/generated")
set(package beacon/security/v1)
foreach(name common finding sbom export)
  list(APPEND inputs "${proto_dir}/${package}/${name}.proto")
  list(APPEND generated "${out}/${package}/${name}.pb.cc" "${out}/${package}/${name}.pb.h")
endforeach()
add_custom_command(OUTPUT ${generated}
  COMMAND ${CMAKE_COMMAND} -E make_directory "${out}"
  COMMAND protobuf::protoc -I "${proto_dir}" --cpp_out=${out} ${inputs}
  DEPENDS ${inputs} protobuf::protoc VERBATIM)

add_library(beacon_security STATIC src/security.cc src/model.cc src/inventory.cc
  src/config.cc src/http.cc ${generated})
add_library(beacon::security ALIAS beacon_security)
set_target_properties(beacon_security PROPERTIES EXPORT_NAME security)
target_compile_features(beacon_security PUBLIC cxx_std_17)
target_include_directories(beacon_security
  PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>" "$<INSTALL_INTERFACE:include>"
  PRIVATE "${out}")
target_link_libraries(beacon_security
  PUBLIC "$<BUILD_INTERFACE:opentelemetry_trace>" "$<INSTALL_INTERFACE:opentelemetry-cpp::trace>"
  PRIVATE protobuf::libprotobuf CURL::libcurl OpenSSL::Crypto ZLIB::ZLIB
          nlohmann_json::nlohmann_json Threads::Threads ${CMAKE_DL_LIBS})

if(BEACON_SECURITY_GRPC)
  target_sources(beacon_security PRIVATE src/grpc.cc)
  target_compile_definitions(beacon_security PRIVATE BEACON_SECURITY_GRPC)
endif()

if(OTELCPP_INSTALL)
  set(dest "${CMAKE_INSTALL_LIBDIR}/cmake/beacon-security")
  configure_file(beacon-security-config.cmake.in beacon-security-config.cmake @ONLY)
  install(TARGETS beacon_security EXPORT beacon-security-targets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(EXPORT beacon-security-targets NAMESPACE beacon:: DESTINATION ${dest})
  # Ship the digests of this build. The checked-in lock describes the reference
  # compiler used in CI, but a consumer may have another compatible protoc.
  configure_file(provenance.cmake.in provenance.cmake @ONLY)
  add_custom_command(
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/spec.lock" "${CMAKE_CURRENT_BINARY_DIR}/generated.sha256"
    COMMAND ${CMAKE_COMMAND} -Dprotoc=$<TARGET_FILE:protobuf::protoc>
            -P "${CMAKE_CURRENT_BINARY_DIR}/provenance.cmake"
    DEPENDS ${generated} spec.lock generated.sha256 "${CMAKE_CURRENT_BINARY_DIR}/provenance.cmake"
    VERBATIM)
  target_sources(beacon_security PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/spec.lock" "${CMAKE_CURRENT_BINARY_DIR}/generated.sha256")
  install(FILES "${CMAKE_CURRENT_BINARY_DIR}/beacon-security-config.cmake" SHA256SUMS
                "${CMAKE_CURRENT_BINARY_DIR}/spec.lock" "${CMAKE_CURRENT_BINARY_DIR}/generated.sha256"
          DESTINATION ${dest} COMPONENT beacon-security-provenance)
  install(DIRECTORY include/ DESTINATION include)
endif()
if(OTELCPP_BUILD_TESTING)
  add_subdirectory(tests)
endif()
