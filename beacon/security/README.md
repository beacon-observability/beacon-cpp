# Beacon Security for C++

Opt-in feature for explicitly instrumented Linux x86_64 applications.
Security is absent from the default build. The optional static library exports
modeled findings and observed runtime dependencies independently of Trace and
Logs. A finding describes a flow. It does not establish exploitability.

## Build and use

Use the [Debian 13 prerequisites](../INSTALL.md), plus `libssl-dev` and
`zlib1g-dev`. Initialize the pinned OTLP submodule for the trace build.
From the repository root run the following.

```sh
# Git checkouts only. The release asset already includes the protocol sources.
git submodule update --init --depth 1 third_party/opentelemetry-proto
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_STANDARD=17 \
  -DOTELCPP_WITH_STL=CXX17 -DOTELCPP_BUILD_TESTING=OFF -DOTELCPP_WITH_BENCHMARK=OFF \
  -DOTELCPP_WITH_EXAMPLES=OFF -DOTELCPP_WITH_FUNC_TESTS=OFF \
  -DOTELCPP_WITH_OTLP_HTTP=ON -DOTELCPP_WITH_HTTP_CLIENT_CURL=ON \
  -DOTELCPP_PROTO_PATH="$PWD/third_party/opentelemetry-proto" \
  -DBEACON_SECURITY=ON -DBEACON_SECURITY_GRPC=ON
cmake --build build --parallel 3
cmake --install build --prefix "$PWD/build/prefix"
cmake -S beacon/security/example -B build/app -DCMAKE_PREFIX_PATH="$PWD/build/prefix"
cmake --build build/app
BEACON_SECURITY_ENABLED=true build/app/report
```

Omit `BEACON_SECURITY_GRPC` for HTTP only. The installed package exposes
`find_package(beacon-security CONFIG REQUIRED)` and `beacon::security`.
It keeps OpenTelemetry's targets, version and ABI v1. Protoc generates the four
message bindings during the SDK build. Their compiled code and descriptors are
in the archive. No runtime compiler, gRPC C-core, second TLS stack or log bridge
is needed. The optional unary gRPC transport uses libcurl with HTTP/2, including
h2c prior knowledge on loopback. This preserves HTTP error headers from gateways.
An unsupported gRPC mode sets `configuration_error` and disables remote delivery.

The [example](example/main.cc) models a synthetic request parameter supplied to
a file lookup. It reports the source type, parameter name, length and sink
location. It never opens a file or sends the parameter value. For a real
application, construct one `Security` per process with the same final SDK
Resource used by the tracer provider. Pass optional typed Security scope
attributes as the second argument. Set `OTEL_SERVICE_NAME` and
`OTEL_RESOURCE_ATTRIBUTES` through the SDK as usual. Scope is
`io.beacon.security`. Fingerprint v1 uses language `cpp` and falls back to
`unknown_service:cpp` if the Resource lacks a name.

Call `Report` at the modeled sink while its span is current. Each call captures
its own nanosecond observation time, occurrence ID and available trace, span
and flags. Spanless observations omit trace context. The application supplies
the rule (the example uses `path_traversal`), structural sink, sources and
coverage. There are no automatic hooks, classifiers or inferred exploit claims.
No assessment produces `unknown/analysis_unavailable`. Explicit statuses must
be `unknown`, `suspected` or `no_evidence`. The reason is a machine label of up
to 128 ASCII letters, digits, underscores, periods or hyphens. Sampling omits
source details after fingerprinting. Limit models to 256 sources and 4096 bytes
per label. Do not supply dynamic request values, secrets, SQL or script text.
By default, the Security copy includes only Resource service name, namespace,
version and instance ID, deployment environment, telemetry SDK name, language
and version, and process runtime name and version. The Security scope keeps
its name and version without copying any application attributes. To include
reviewed structural attributes, pass an explicit third argument, for example
`Security client(resource, scope, AttributePolicy{{"region"}, {"tested"}});`.
The sets select Resource and scope keys independently and preserve their types.
Opaque bytes, command lines, credential-bearing URLs and common secret keys
remain excluded. The host Resource and scope are never changed.

## Configuration

Set the following environment variables before constructing the client.
Remote delivery needs explicit enablement, mode and endpoint. For example,
with a local Security receiver and OTLP/HTTP trace receiver on DataKit:

```sh
cmake -S beacon/security/example -B build/app -DEXAMPLE_OTLP=ON
cmake --build build/app
export OTEL_LOGS_EXPORTER=none
export OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://127.0.0.1:9529/otel/v1/traces
export BEACON_SECURITY_ENABLED=true
export BEACON_SECURITY_EXPORTER_MODE=http
export BEACON_SECURITY_EXPORTER_ENDPOINT=http://127.0.0.1:9529
build/app/report "cpp-security-$(date -u +%Y%m%dT%H%M%SZ)"
```

All names below have the prefix `BEACON_SECURITY_`. Flags accept `true`,
`false`, `1` and `0`. Numeric overrides are positive decimal integers.

| Suffix | Default | Meaning |
| --- | --- | --- |
| ENABLED | false | Enable the Security lifecycle |
| SBOM_ENABLED | true | Collect loaded images |
| SBOM_REFRESH_SECONDS | 300 | Delay after a scan finishes |
| SBOM_RESEND_INTERVAL_SECONDS | 1800 | Unchanged inventory resend interval |
| EXPORT_NO_EVIDENCE_ENABLED | false | Include no_evidence observations |
| EXPORTER_MODE | none | none, http or grpc |
| EXPORTER_ENDPOINT | unset | HTTP base URL or gRPC http(s) authority |
| FINDINGS_EXPORTER_ENABLED / SBOM_EXPORTER_ENABLED | true | Independent remote gates |
| FINDINGS_EXPORTER_ENDPOINT / SBOM_EXPORTER_ENDPOINT | unset | Full HTTP URL or gRPC authority override |
| EXPORTER_HEADERS | unset | Comma-separated name=value pairs |
| EXPORTER_COMPRESSION | gzip | gzip or none |
| EXPORTER_TLS_CA_FILE | unset | PEM CA bundle, otherwise system trust |
| EXPORTER_TLS_CERT_FILE / EXPORTER_TLS_KEY_FILE | unset | Paired PEM client certificate and key |
| EXPORTER_TIMEOUT_MS | 10000 | Attempt deadline including connect, TLS and body |
| EXPORTER_RETRY_MAX_ATTEMPTS | 5 | Total attempts per event, maximum 100 |
| EXPORTER_RETRY_MAX_ELAPSED_MS | 30000 | Total operation budget including retry waits |
| EXPORTER_RETRY_INITIAL_BACKOFF_MS / EXPORTER_RETRY_MAX_BACKOFF_MS | 200 / 10000 | Jittered exponential backoff |
| EXPORTER_BATCH_MAX_EVENTS | 1000 | Findings per batch, maximum 1000 |
| EXPORTER_BATCH_MAX_BYTES | 1048576 | Complete uncompressed request for either signal, maximum 16 MiB |
| EXPORTER_BATCH_FLUSH_INTERVAL_MS | 5000 | Maximum batching delay |
| EXPORTER_QUEUE_SIZE | 1024 | Slots per signal, maximum 65536 |
| EXPORTER_QUEUE_MAX_BYTES | 8388608 | Encoded byte budget per signal, maximum 256 MiB |

Use HTTPS off loopback. Never embed credentials in a URL. Header values use
percent escapes such as `authorization=Bearer%20TOKEN` and `%2C` for comma.
A plus is literal. Invalid escapes, controls, duplicates and transport-owned
headers fail closed. No redirect, environment proxy or OTLP Logs fallback is
used. HTTP posts protobuf to `/v1/security/findings` and
`/v1/security/sbom/snapshots`. gRPC uses ExportFindings and PublishSbom under
`beacon.security.v1.SecurityExportService`.

## Inventory and delivery limits

The Linux scanner copies paths under `dl_iterate_phdr` and resolves names
after enumeration. It includes the executable (via `/proc/self/exe`), loader
and shared images visible to that iteration. It skips the virtual vDSO,
deduplicates exact loaded paths and exports only basenames. Distinct paths may
yield duplicate basenames. A filename or ELF build ID does not establish a
package version or artifact digest. Versions remain empty, hashes absent.
There is no inferred inventory for static archives, unverified manifests,
other loader namespaces or images loaded and unloaded between scans.
A failed scan, invalid UTF-8 or the 4096-image / 1 MiB path limit leaves the
previous publication baseline intact. Process start and uptime are omitted
when unknown. Initialize after fork and shut down before unloading the SDK.

One serial scanner and independent delivery workers keep I/O off the reporting
thread. First, changed, due and previously refused inventories are eligible.
All parts share a complete-list canonical SHA-256 and collection metadata.
Admission is atomic across parts. The monotonic resend clock starts at the
scan whose parts were all admitted. A later delivery failure is counted and
does not imply durable replay.

Queues include in-flight work and reserve the last eighth of finding capacity
for suspected observations. Byte budgets measure encoded work, excluding C++
allocator overhead. Each request and decompressed response is bounded. HTTP
requires 200 and protobuf media. gRPC requires HTTP/2, a successful status
and a single valid message. Explicit request size errors split finding batches.
Quota errors, temporary transport failures and retryable event rejections
retain the original IDs. Both retry hints and elapsed deadlines apply.
Malformed partial replies fail the remaining batch.

Use `Flush(timeout)` before `Shutdown(timeout)` to wait for an initial scan.
Flush includes findings admitted at entry and all parts of scans started by
then. Later reports and scans cannot extend that wait. Collection timestamps
use a wall-clock anchor and steady elapsed time, increase within the instance
and stay identical across all parts of one snapshot.
Shutdown stops admission and scanning and drains queued work until its deadline.
On timeout it cancels further attempts and accounts outstanding work once.
OS name resolution and loader locks can outlive caller shutdown. Workers retain
their own state, poll cancellation and check expiry before HTTP transmission.
Only a true return from `Shutdown` confirms that all workers have exited and
been joined. If it times out, keep the client and module alive and call it
again. Destroy the stopped client before unloading the module. The destructor's
one-second fallback alone does not guarantee safe unloading. No application
provider is closed.
`Inspect()` returns local IDs, inventory hash, scan, filtering and configuration
diagnostics. Per signal, refused counts failed admission, lost counts terminal
loss after admission, and accepted reflects receiver acknowledgement. None of
these counters alone establishes backend storage. No diagnostic payload file
or disk replay queue is written.

See [validation](VALIDATION.md) for the pinned contract, build matrix,
measurements and backend evidence. To disable, unset `BEACON_SECURITY_ENABLED`.
To remove the feature, rebuild without `BEACON_SECURITY` in a fresh prefix.
