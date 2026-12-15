# Security development validation

2026-12-15, Beacon C++ development candidate based on `fb90ce78`, Linux
x86_64, Debian 13, GCC 14.2, CMake 3.31.6, C++17 STL, Release static SDK,
ABI v1. Producer version `0.1.0-dev`. No release or other platform is certified.

## Reproduce

The [pinned specification](https://github.com/beacon-observability/beacon-spec/tree/bed177330af64af71d044e78f0533bd57c7ae4a8)
supplies the unchanged four protobuf sources, fingerprint and wire vectors,
and Apache-2.0 license. [spec.lock](spec.lock) records the revision and
generator. [Input hashes](SHA256SUMS) and [generated hashes](generated.sha256)
cover the 117 vendored files and eight C++ outputs respectively. The
OTLP submodule remains at `790608c4d51e6ffc12210b541e8514cbed9e91a4`.

Install the Debian packages listed in the [PR workflow](../../.github/workflows/security.yml).
From the repository root run the following.

```sh
git submodule update --init --depth 1 third_party/opentelemetry-proto
for mode in trace http grpc; do
  bash beacon/security/check.sh "$mode" "/tmp/beacon-$mode"
done
clang-format --dry-run -Werror beacon/security/{src/*,tests/*.cc,example/*.cc,include/beacon/security/*.h}
```

Local runs used an offline container with loopback, separate installed
prefixes and consumers, and a reused Ninja build directory. Dependencies were
protoc and Protobuf 3.21.12, libcurl 8.14.1, OpenSSL 3.5.10, zlib 1.3.1 and
nlohmann JSON 3.11.3. Python grpcio 1.51.1, grpc_python_plugin and h2 are
test tools only.

| Configuration | Local results |
| --- | --- |
| Trace only | 38 selected targets, 466 tests registered, 3 disabled, 0 failures. Installed consumer verified bounded connection refusal. No Security archive installed. |
| HTTP | 11 unit tests and HTTP suite passed. Unsupported gRPC produced a configuration diagnostic. Installed consumer passed disabled, local-only and mTLS runs. |
| HTTP + gRPC | 11 unit tests and both transport suites passed. Installed consumer sent both signals over mTLS to an interpreting gRPC service. HTTP/2 gateway tests verified 429 and 503 retry delays. |

Both bindings carried 33 shared requests with Logs disabled. Tests compare
decoded fields, types, optional and oneof presence, expected rejections and
round trips. The receiver interprets requests, checks hashes and compares
inventory after every step of 10 state scenarios. Negative requests enter
through a dedicated test probe. Coverage includes four fingerprint vectors,
11 valid and five invalid hash inputs, five partial responses, sampling,
redaction, span correlation, stable retries, splits versus quota, deadlines,
trickling bodies, slow TLS, missing client certificates, concurrent shutdown,
queue pressure and stalled inventory. An invalid UTF-8 loaded path fails a
scan. A separate empty list emits a valid empty snapshot.

## Size and overhead

Measured with `stat -c %s` and `du -sb`. Install trees include the upstream
SDK and CMake files. System libraries are external.

| Build | Installed tree (bytes) | Security archive (bytes) | Security example (bytes) |
| --- | ---: | ---: | ---: |
| Trace baseline | 15,890,165 | absent | n/a |
| HTTP | 16,880,149 | 965,598 | 1,039,960 |
| HTTP + gRPC | 16,904,173 | 989,622 | 1,053,512 |

Adding gRPC cost 24,024 archive bytes and 13,552 example bytes.
The [microbenchmark](tests/overhead.cc) measures construction and 100,000
reports with inventory and remote export disabled. One HTTP + gRPC run
measured 5.3 µs construction and 1 ns per call with Security off, and
927 µs construction and 2,622 ns per local observation with Security on.
These are indicative single-host measurements, including initial random ID
setup. They do not estimate production latency or transport throughput.

The [live report](../../owl-reports/cpp-security.md) separates DataKit
acknowledgements from Guance queries. Those HTTP runs used intermediate
binaries identified by SHA-256 before final sizing and redaction refinements.
The final installed consumers were tested locally. DataKit gRPC and backend
multipart behavior were not verified.
