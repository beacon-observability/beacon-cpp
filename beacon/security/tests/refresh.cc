// SPDX-License-Identifier: Apache-2.0
#include <dlfcn.h>
#include <iostream>
#include <thread>
#include "beacon/security/security.h"

// Run in a separate process to verify replacement after a real unload.
int main(int argc, char **argv)
{
  using namespace std::chrono_literals;
  if (argc != 2)
    return 2;
  auto *image = dlopen(IMAGE, RTLD_NOW);
  if (!image)
    return 3;
  auto resource = opentelemetry::sdk::resource::Resource::Create({{"service.name", argv[1]}});
  beacon::security::Security client(resource);
  if (!client.Flush(2s))
    return 4;
  auto first = client.Inspect();
  if (first.sbom.accepted == 0 || dlclose(image) != 0)
    return 5;
  auto limit = std::chrono::steady_clock::now() + 6s;
  while (client.Inspect().scans < 3 && std::chrono::steady_clock::now() < limit)
    std::this_thread::sleep_for(20ms);
  if (!client.Flush(2s) || !client.Shutdown(1s))
    return 6;
  auto last = client.Inspect();
  std::cout << first.instance_id << " " << first.last_collection_id << " "
            << last.last_collection_id << " " << first.inventory_hash << " " << last.inventory_hash
            << " " << last.scans << "\n";
  return last.scans < 3 || last.sbom.lost || last.sbom.refused ||
         first.inventory_hash == last.inventory_hash ||
         first.last_collection_id == last.last_collection_id;
}
