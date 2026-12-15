// SPDX-License-Identifier: Apache-2.0
#include <chrono>
#include <iostream>
#include "beacon/security/security.h"

int main()
{
  using namespace std::chrono;
  auto resource =
      opentelemetry::sdk::resource::Resource::Create({{"service.name", "synthetic-overhead"}});
  beacon::security::Observation observation;
  observation.rule = "path_traversal";
  observation.sink = {"lookup", "file_path", "demo.cc:lookup", "read", "source", ""};
  observation.sources.push_back({"http.request.parameter", "document", 0});
  const auto start = steady_clock::now();
  beacon::security::Security client(resource);
  const auto ready         = steady_clock::now();
  constexpr int iterations = 100000;
  for (int i = 0; i < iterations; ++i)
    client.Report(observation);
  const auto end   = steady_clock::now();
  const auto stats = client.Inspect();
  std::cout << "enabled=" << stats.enabled
            << " construct_ns=" << duration_cast<nanoseconds>(ready - start).count()
            << " report_ns=" << duration_cast<nanoseconds>(end - ready).count() / iterations
            << " observed=" << stats.observed << '\n';
  return 0;
}
