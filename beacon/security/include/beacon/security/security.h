// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "opentelemetry/sdk/common/attribute_utils.h"
#include "opentelemetry/sdk/resource/resource.h"

namespace beacon::security
{

// All strings describe the model. Never supply request values or dynamic paths.
struct Source
{
  std::string type, name;
  std::optional<uint32_t> value_length;
};

struct Sink
{
  std::string function, role, location, operation, path_role, input_part;
};

struct Assessment
{
  std::string status, reason;
};

struct Observation
{
  std::string rule;
  Sink sink;
  std::vector<Source> sources;
  std::optional<Assessment> assessment;  // absent means analysis unavailable
  bool sampled  = true;
  bool complete = false;
};

struct Counts
{
  uint64_t admitted = 0, accepted = 0, lost = 0, refused = 0;
};

struct Diagnostics
{
  bool enabled = false, configuration_error = false;
  uint64_t observed = 0, filtered = 0, invalid = 0, scans = 0, scan_errors = 0;
  Counts findings, sbom;
  std::string last_event_id, instance_id, inventory_hash, last_collection_id;
};

// Extra, reviewed structural labels, matched exactly and independently.
// Credential filters and the exclusion of opaque byte strings always apply.
struct AttributePolicy
{
  std::set<std::string> resource, scope;
};

class Security final
{
public:
  // Reads BEACON_SECURITY_* once. Disabled by default. No global provider changes.
  explicit Security(const opentelemetry::sdk::resource::Resource &resource,
                    const opentelemetry::sdk::common::AttributeMap &scope_attributes = {},
                    const AttributePolicy &policy                                    = {});
  ~Security();
  Security(const Security &)            = delete;
  Security &operator=(const Security &) = delete;

  // Call at the modeled sink, with the invocation span active.
  void Report(const Observation &observation) noexcept;
  Diagnostics Inspect() const;
  // Waits for previously admitted work, including any current inventory scan.
  // Completion includes terminal failures. Check Inspect() for losses.
  bool Flush(std::chrono::milliseconds timeout) noexcept;
  // True confirms all workers have been joined. After false, retry Shutdown
  // before unloading the SDK. Inspect() reports delivery losses separately.
  bool Shutdown(std::chrono::milliseconds timeout) noexcept;

private:
  struct State;
  std::shared_ptr<State> state_;
  Diagnostics initial_;
};

}  // namespace beacon::security
