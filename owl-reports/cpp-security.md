# Synthetic C++ Security acceptance

On 2026-12-15 Guance returned matching synthetic events and invocation
correlation. A second run verified the final inventory following a real unload.
Some filters reported missing inverted indexes. Positive matches establish
only the returned records.

- DataKit `2.20.0_iss-3465-new-proto`, commit `f0282b8b9c`, loopback port 9529.
- Guance site `openway.guance.com`, Owl gateway `owl-api.guance.com`, workspace
  `otel`. No DataKit or workspace configuration changes.
- Debian 13 builds based on `fb90ce78` using the [wire contract](../beacon/security/spec.lock)
  at `bed177330af64af71d044e78f0533bd57c7ae4a8`.
- A loopback recording relay forwarded the original protobuf bytes and returned
  the actual status, media type and body. Both Security routes returned HTTP
  200, application/x-protobuf with empty successful responses. OTLP/HTTP
  Trace returned 200. Logs were off. Successful forward counters rose by one
  each for security_logging, tracing and custom_object in the first run, and
  by two custom_object points in the second. Counters are aggregate.
- Owl tools were owl.data.show_dql_namespace, owl.data.check_dql and
  owl.data.query. Responses were checked for success, identity and warnings.

## Invocation and inventory

[Example](../beacon/security/example/main.cc) with EXAMPLE_OTLP enabled.
Executable SHA-256 `50d55f2240dec48609a06312f5af19864b9db04d4eda367e933bc6bbe13990ed`.
Query UTC 06:17:51–06:20:53 (1797315471000–1797315653000 ms).

| Field | Matched value |
| --- | --- |
| Service/run | cpp-security-20261215T061850Z-787325 |
| Instance | 5f72ecd5c21720d7f43623e6e6b2b679 |
| Finding event | da1344fabd083efa5800c56d5f49c89c |
| Finding time (ns) | 1797315532068112443 |
| Trace / span / flags | 7e99c06e580791e214c883c5a7f1f64f / 5411020af955178f / 3 |
| SBOM event | 88f973183d0faf06d3c3a4a20899e879 |
| Collection | 41c1b7b267f9c47a353758ba04b2ea8e |
| SBOM time (ns) | 1797315532068065553 |
| Complete-list SHA-256 | e40d46e9bea8f903a292d0ff862c9c17c8b02b67b4036342645daddb67ab491a |

The SL service query and T trace query each returned one item with
`partial=false`. Finding ID, rule, integer fingerprint version and time_ns,
boolean evidence_sampled, instance, service and invocation trace/span matched
the decoded requests. The CO tracing_service object contained the matching
event ID in event_ids and collection ID inside app_dependencies_loaded.
All 39 dependencies, integer count, nanosecond observation time and
independently recomputed full-list hash matched.

## Inventory replacement

[Refresh probe](../beacon/security/tests/refresh.cc), two-second refresh,
HTTP mode and the same receiver. Executable SHA-256
`41e4bc77dbb24d4cda877f74939ae09dbd5adb33f7e562747812505a1bff7386`.
Query UTC 06:22:00–06:25:05 (1797315720000–1797315905000 ms).
Service `cpp-refresh-20261215T062259Z-7b631d`, instance
`1a2e068bc3ac0e2988bde2cd456b934f`.

| State | Event ID | Collection ID | Count |
| --- | --- | --- | ---: |
| Loaded | 251475e9ce11ad1319680c3f4977169e | a995267aa3767b0125cf17c3ff020232 | 39 |
| Unloaded | 69e49bae38c2dfa3571644d402f15e38 | 23051f995c9ce9ee991d41ebe919dd5f | 38 |

DataKit accepted both requests. The third scan was unchanged.
The first CO lookup was empty. A later lookup matched the second event,
collection, instance, all 38 dependencies and snapshot hash
`f5a1601efcf96b6ca28790ec6a96509c61b8e37762b47fd5520454c3e87e40ce`.
The test library was absent. The intermediate loaded state was observed on
the wire and was not independently queried before replacement.

## Repeat and interpret

Use the [example](../beacon/security/README.md) with a new service and
an authorized workspace. Capture the IDs and validate and execute the
following DQL with a narrow external time window, substituting the new IDs.

```text
SL::*:(*) { service = "SERVICE" } LIMIT 10
SL::beacon_security:(*) { event_id = "EVENT" } LIMIT 5
T::*:(*) { trace_id = "TRACE" } LIMIT 10
CO::tracing_service:(*) { instance_id = "INSTANCE" } LIMIT 10
```

The direct SL event_id and CO instance_id filters returned `partial=true`
with DQLFieldIndexMissing. Coverage was unknown. A nested collection text
filter did not locate the object, so collection identity was verified in
the returned object. Repeat with indexed filters before drawing conclusions
about missing data. No backend credentials, raw requests or customer data
are included.
