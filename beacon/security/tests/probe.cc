// SPDX-License-Identifier: Apache-2.0
#include <fstream>
#include <iostream>
#include <thread>
#include "internal.h"
#include "opentelemetry/sdk/trace/tracer_provider.h"
#include "opentelemetry/trace/scope.h"

using namespace beacon::security;
using namespace beacon::security::detail;
using namespace std::chrono_literals;
namespace sdk = opentelemetry::sdk;

// Transport-level input includes intentionally invalid requests, which Report
// must never produce. Drive the actual transport without producer filtering.
int Replay()
{
  auto o        = Configure();
  auto open     = [&](const std::string &endpoint) { return Http(o, endpoint); };
  auto findings = open(o.findings), sbom = open(o.sbom);
  Cancellation cancel;
  std::string path;
  while (std::getline(std::cin, path))
  {
    auto until = Clock::now() + 3s;
    std::ifstream in(path + "/request.bin", std::ios::binary);
    Reply reply;
    if (path.find("/finding-") != std::string::npos)
    {
      v1::ExportFindingsRequest r;
      if (!r.ParseFromIstream(&in))
        return 1;
      reply = findings->Send(r, until, cancel);
    }
    else
    {
      v1::PublishSbomRequest r;
      if (!r.ParseFromIstream(&in))
        return 1;
      reply = sbom->Send(r, until, cancel);
    }
    if (reply.status != Status::Accepted)
      return 2;
    std::cout << reply.partial.rejected_events();
    for (auto &rejected : reply.partial.rejected())
      std::cout << ":" << rejected.event_id();
    std::cout << std::endl;
  }
  return 0;
}

int main(int argc, char **argv)
{
  std::string mode = argc > 1 ? argv[1] : "normal";
  if (mode == "vectors")
    return Replay();
  auto resource = sdk::resource::Resource::Create({{"service.name", "probe"},
                                                   {"process.command_args", "private-value"},
                                                   {"process.command_line", "private-value"},
                                                   {"label", "private-value"},
                                                   {"count", int64_t{41}}});
  sdk::trace::TracerProvider provider(std::vector<std::unique_ptr<sdk::trace::SpanProcessor>>{},
                                      resource);
  sdk::common::AttributeMap scope;
  scope["tested"] = true;
  scope["operator"] = std::string("private-value");
  Security client(resource, scope, {{"count"}, {"tested"}});
  Observation o;
  o.rule = "path_traversal";
  o.sink = {"lookup", "file_path", "demo.cc:lookup", "read", "source", ""};
  o.sources.push_back({"http.request.parameter", "document", 0});
  auto span = provider.GetTracer("test")->StartSpan("request");
  char id[16], trace[32];
  auto ctx = span->GetContext();
  ctx.span_id().ToLowerBase16(id);
  ctx.trace_id().ToLowerBase16(trace);
  {
    opentelemetry::trace::Scope active(span);
    client.Report(o);
  }
  span->End();
  client.Report(o);
  if (mode == "priority")
  {
    for (int i = 0; i < 6; ++i)
      client.Report(o);
  }
  o.assessment = Assessment{"suspected", "synthetic"};
  client.Report(o);
  if (mode == "pressure")
  {
    for (int i = 0; i < 100; ++i)
      client.Report(o);
  }
  if (mode == "rescan")
  {
    // The next periodic publication stalls while the original findings finish.
    if (!client.Flush(2400ms) || client.Inspect().scans < 2 || client.Inspect().sbom.accepted != 1)
      return 7;
    client.Shutdown(100ms);
  }
  else if (mode == "watermark")
  {
    std::thread later([&] {
      std::this_thread::sleep_for(100ms);
      client.Report(o);
    });
    bool flushed = client.Flush(900ms);
    later.join();
    if (!flushed || client.Inspect().findings.accepted != 3)
      return 5;
    client.Shutdown(150ms);
  }
  else if (mode == "cancel" || mode == "pressure")
  {
    client.Flush(120ms);
    auto start = Clock::now();
    std::thread other([&] { client.Shutdown(40ms); });
    client.Shutdown(40ms);
    other.join();
    if (Clock::now() - start > 250ms)
      return 3;
  }
  else
  {
    client.Flush(5s);
    client.Shutdown(1s);
  }
  // A timed-out shutdown cancels once, but callers can still wait for worker exit.
  if (!client.Shutdown(2s) || !client.Shutdown(0ms))
    return 6;
  auto d  = client.Inspect();
  auto &f = d.findings;
  std::cout << f.admitted << " " << f.accepted << " " << f.lost << " " << f.refused << " "
            << d.sbom.accepted << " " << d.sbom.lost << " " << d.scans << " "
            << d.configuration_error << " " << std::string(trace, 32) << " " << std::string(id, 16)
            << " " << static_cast<int>(ctx.trace_flags().flags()) << std::endl;
  provider.Shutdown();
  if (!resource.GetAttributes().count("process.command_args"))
    return 4;
  return f.accepted + f.lost != f.admitted || d.sbom.accepted + d.sbom.lost != d.sbom.admitted;
}
