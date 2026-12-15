// SPDX-License-Identifier: Apache-2.0
#include <iostream>
#include "beacon/security/security.h"
#include "opentelemetry/sdk/trace/tracer_provider.h"
#include "opentelemetry/trace/scope.h"
#ifdef EXAMPLE_OTLP
#  include "opentelemetry/exporters/otlp/otlp_http_exporter_factory.h"
#  include "opentelemetry/sdk/trace/simple_processor_factory.h"
#endif

using namespace std::chrono_literals;
namespace sdk = opentelemetry::sdk;

void ModelFileLookup(beacon::security::Security &security, const std::string &synthetic_name)
{
  // The application knows that a request parameter supplies this path.
  // Report only the structural relationship, without reading the file.
  beacon::security::Observation event;
  event.rule = "path_traversal";
  event.sink = {"lookup", "file_path", "demo.cc:lookup", "read", "source", ""};
  event.sources.push_back(
      {"http.request.parameter", "document", static_cast<uint32_t>(synthetic_name.size())});
  security.Report(event);
}

int main(int argc, char **argv)
{
  const std::string service = argc > 1 ? argv[1] : "beacon-cpp-example";
  auto resource             = sdk::resource::Resource::Create({{"service.name", service}});
  std::vector<std::unique_ptr<sdk::trace::SpanProcessor>> processors;
#ifdef EXAMPLE_OTLP
  processors.push_back(sdk::trace::SimpleSpanProcessorFactory::Create(
      opentelemetry::exporter::otlp::OtlpHttpExporterFactory::Create()));
#endif
  sdk::trace::TracerProvider provider(std::move(processors), resource);
  beacon::security::Security security(resource);
  auto span = provider.GetTracer("example")->StartSpan("lookup");
  {
    opentelemetry::trace::Scope scope(span);
    ModelFileLookup(security, "synthetic.txt");
  }
  span->End();
  const bool flushed = security.Flush(3s);
  const bool closed  = security.Shutdown(1s);
  provider.Shutdown();
  auto status = security.Inspect();
  std::cout << "enabled=" << status.enabled << " config_error=" << status.configuration_error
            << " observed=" << status.observed << " scans=" << status.scans
            << " findings_accepted=" << status.findings.accepted
            << " parts_accepted=" << status.sbom.accepted << " instance=" << status.instance_id
            << " event=" << status.last_event_id << " collection=" << status.last_collection_id
            << " hash=" << status.inventory_hash
            << " lost=" << status.findings.lost + status.sbom.lost << '\n';
  return !flushed || !closed || status.configuration_error || status.findings.lost ||
         status.sbom.lost || status.scan_errors;
}
