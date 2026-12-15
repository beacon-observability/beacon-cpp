#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from a checkout containing the pinned OTLP protocol submodule.
set -euo pipefail
cd "$(dirname "$0")/../.."
mode=${1:?specify trace, http or grpc}
out=${2:?specify an absolute build directory}
[[ $out = /* ]]
jobs=${JOBS:-3}
security=OFF
grpc=OFF
case "$mode" in
  trace) ;;
  http) security=ON ;;
  grpc) security=ON; grpc=ON ;;
  *) exit 2 ;;
esac
prefix=$out/installed-$mode
consumer=$out/consumer-$mode
if [[ $security = ON ]]; then
  (cd beacon/security && sha256sum -c --quiet SHA256SUMS)
  test "$(protoc --version)" = "libprotoc $(sed -n 's/^protoc=//p' beacon/security/spec.lock)"
fi
cmake -S . -B "$out" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_STANDARD=17 \
  -DOTELCPP_WITH_STL=CXX17 -DOTELCPP_BUILD_TESTING=ON -DOTELCPP_WITH_BENCHMARK=OFF \
  -DOTELCPP_WITH_EXAMPLES=OFF -DOTELCPP_WITH_FUNC_TESTS=OFF -DOTELCPP_WITH_OTLP_HTTP=ON \
  -DOTELCPP_WITH_HTTP_CLIENT_CURL=ON -DOTELCPP_PROTO_PATH="$PWD/third_party/opentelemetry-proto" \
  -DBEACON_SECURITY="$security" -DBEACON_SECURITY_GRPC="$grpc"
if [[ $security = ON ]]; then
  cmake --build "$out" --parallel "$jobs" --target beacon_security_tests \
    beacon_security_probe beacon_security_refresh beacon_security_overhead
  hashes=$PWD/beacon/security/generated.sha256
  (cd "$out/beacon/security/generated" && sha256sum -c "$hashes")
  ctest --test-dir "$out" --output-on-failure -R '^beacon_security_'
  for enabled in false true; do
    BEACON_SECURITY_ENABLED=$enabled BEACON_SECURITY_SBOM_ENABLED=false \
      BEACON_SECURITY_EXPORTER_MODE=none "$out/beacon/security/tests/beacon_security_overhead"
  done
else
  python3 beacon/acceptance/regressions.py "$out" --parallel "$jobs" --output "$out/regressions"
fi
cmake -S . -B "$out" -DOTELCPP_BUILD_TESTING=OFF
cmake --build "$out" --parallel "$jobs"
cmake --install "$out" --prefix "$prefix"
if [[ $security = ON ]]; then
  cmp beacon/security/spec.lock "$prefix/lib/cmake/beacon-security/spec.lock"
  if cmake -S beacon/security/example -B "$consumer-abi2" -DCMAKE_PREFIX_PATH="$prefix" \
      -DCMAKE_PROJECT_INCLUDE="$PWD/beacon/security/tests/incompatible-sdk.cmake" \
      -G Ninja >"$consumer-abi2.log" 2>&1; then
    echo "Security incorrectly accepted an ABI v2 SDK" >&2
    exit 1
  fi
  grep -q 'requires OpenTelemetry ABI v1' "$consumer-abi2.log"
  cmake -S beacon/security/example -B "$consumer" -DCMAKE_PREFIX_PATH="$prefix" \
    -DCMAKE_BUILD_TYPE=Release -G Ninja
  cmake --build "$consumer"
  "$consumer/report" | grep 'enabled=0 config_error=0 observed=0 scans=0'
  BEACON_SECURITY_ENABLED=true BEACON_SECURITY_EXPORTER_MODE=none \
    "$consumer/report" | grep 'enabled=1 config_error=0 observed=1 scans=1'
  python3 beacon/security/tests/transport.py "$out/beacon/security/tests/beacon_security_probe" \
    "$mode" "$(command -v protoc)" "$out/beacon/security/tests/beacon_security_refresh" "$consumer/report"
  stat -c '%n %s bytes' "$prefix/lib/libbeacon_security.a" "$consumer/report"
else
  test ! -e "$prefix/lib/libbeacon_security.a"
  cmake -S beacon/acceptance -B "$consumer" -DCMAKE_PREFIX_PATH="$prefix" \
    -DCMAKE_BUILD_TYPE=Release -G Ninja
  cmake --build "$consumer"
  "$consumer/beacon_cpp_otlp" http://127.0.0.1:1/v1/traces --expect-failure
fi
