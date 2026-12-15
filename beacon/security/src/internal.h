// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <google/protobuf/io/coded_stream.h>
#include <algorithm>
#include <atomic>
#include <map>
#include <mutex>
#include <set>
#include "beacon/security/security.h"
#include "beacon/security/v1/export.pb.h"

namespace beacon::security::detail
{
using Clock                     = std::chrono::steady_clock;
using Time                      = Clock::time_point;
using Ms                        = std::chrono::milliseconds;
using Inventory                 = std::vector<v1::Component>;
inline constexpr char Version[] = "0.1.0-dev";

struct Options
{
  std::string mode, findings, sbom, ca, cert, key;
  std::map<std::string, std::string> headers;
  bool gzip = true, inventory = true, no_evidence = false, error = false;
  Ms timeout{10000}, elapsed{30000}, initial{200}, backoff{10000}, flush{5000};
  Ms refresh{300000}, resend{1800000};
  size_t attempts = 5, events = 1000, bytes = 1048576, slots = 1024, capacity = 8388608;
};

bool Enabled();
Options Configure();
std::string Id();
std::string ProcessId();
int64_t Now();

// Anchor once per process instance. Wall-clock adjustments after the first
// sample cannot reorder snapshots, even when the steady clock has coarse ticks.
struct CollectionClock
{
  Time origin{};
  int64_t anchor = 0, last = 0;
  int64_t Next(Time steady, int64_t wall)
  {
    if (!last)
    {
      origin = steady;
      anchor = wall;
    }
    auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(steady - origin);
    last         = std::max<int64_t>(last + 1, anchor + elapsed.count());
    return last;
  }
};
v1::ExportContext Context(const opentelemetry::sdk::resource::Resource &,
                          const opentelemetry::sdk::common::AttributeMap &,
                          const AttributePolicy & = {});
std::string Fingerprint(const std::string &app, const std::string &language, const Observation &);
v1::Finding Capture(const Observation &, const v1::ExportContext &, const std::string &instance);
bool Valid(const v1::Finding &);
bool Valid(const v1::SbomSnapshot &);
std::string Hash(const Inventory &);
Inventory Scan();
// All embedded fields in the v1 requests use single-byte tags.
inline size_t Embedded(size_t size)
{
  return 1 + google::protobuf::io::CodedOutputStream::VarintSize64(size) + size;
}
std::vector<v1::SbomSnapshot> Partition(const Inventory &,
                                        const v1::ExportContext &,
                                        const std::string &instance,
                                        int64_t time,
                                        const std::string &hash,
                                        size_t limit);

struct Publication
{
  std::string hash;
  Time last{};
  bool retry = false;
  bool Due(const std::string &next, Time start, Ms resend) const
  {
    return retry || hash != next || start - last >= resend;
  }
  void Record(const std::string &next, Time start, bool admitted)
  {
    retry = !admitted;
    if (admitted)
    {
      hash = next;
      last = start;
    }
  }
};

struct Policy
{
  std::set<std::string> retry, failed;
};
Policy Validate(const v1::PartialSuccess &, const std::set<std::string> &ids);

enum class Status
{
  Accepted,
  Retry,
  Split,
  Failed
};
struct Reply
{
  Status status = Status::Failed;
  Ms delay{0};
  v1::PartialSuccess partial;
};
struct Cancellation
{
  std::atomic<bool> stopped{false};
  void Stop() { stopped = true; }
};
class Transport
{
public:
  virtual ~Transport()                                                        = default;
  virtual Reply Send(const v1::ExportFindingsRequest &, Time, Cancellation &) = 0;
  virtual Reply Send(const v1::PublishSbomRequest &, Time, Cancellation &)    = 0;
};
Ms RetryAfter(const std::string &);
std::unique_ptr<Transport> Http(const Options &, const std::string &endpoint);
inline constexpr size_t ResponseLimit = 1048576;
struct RpcHeaders
{
  std::string status, message, encoding;
};
std::string RpcPath(const google::protobuf::Descriptor *);
std::string Frame(std::string, bool);
Status Unframe(const RpcHeaders &, std::string &);
}  // namespace beacon::security::detail
