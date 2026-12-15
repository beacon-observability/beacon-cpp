# SPDX-License-Identifier: Apache-2.0
# Model an application which imported a different SDK before finding Security.
find_package(opentelemetry-cpp CONFIG REQUIRED)
set_property(TARGET opentelemetry-cpp::api PROPERTY INTERFACE_COMPILE_DEFINITIONS
             "OPENTELEMETRY_STL_VERSION=2017;OPENTELEMETRY_ABI_VERSION_NO=2")
