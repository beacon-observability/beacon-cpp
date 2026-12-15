// SPDX-License-Identifier: Apache-2.0
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <unistd.h>
#include <algorithm>
#include <cctype>
#include <codecvt>
#include <locale>
#include <nlohmann/json.hpp>
#include <type_traits>
#include "internal.h"
#include "opentelemetry/trace/tracer.h"

namespace beacon::security::detail
{
namespace
{
std::string Hex(const unsigned char *bytes, size_t count)
{
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  for (size_t i = 0; i < count; ++i)
  {
    result += digits[bytes[i] >> 4];
    result += digits[bytes[i] & 15];
  }
  return result;
}
std::string Digest(const std::string &bytes)
{
  unsigned char hash[SHA256_DIGEST_LENGTH];
  if (!SHA256(reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size(), hash))
    throw std::runtime_error("SHA256");
  return Hex(hash, sizeof(hash));
}

// C++ input is UTF-8. Normalize isolated UTF-16 surrogates carried as WTF-8
// only for fingerprint segments. Snapshot hashing instead rejects invalid UTF-8.
std::string Segment(std::string value)
{
  for (size_t i = 0; i + 2 < value.size(); ++i)
    if (value[i] == '\xed' && (value[i + 1] & 0xe0) == 0xa0 && (value[i + 2] & 0xc0) == 0x80)
      value.replace(i, 3, "\xef\xbf\xbd");
  return value;
}

// Reject invalid UTF-8 and credential-bearing URL attributes before they
// reach protobuf logging or serialization. Callers supply structural labels.
bool SafeText(const std::string &text)
{
  auto scheme = text.find("://");
  if (scheme != std::string::npos && text.find('@', scheme + 3) < text.find('/', scheme + 3))
    return false;
  if (text.size() > 4096 || text.find_first_of("\r\n") != std::string::npos)
    return false;
  return std::all_of(text.begin(), text.end(), [](unsigned char c) { return c < 128; }) ||
         !nlohmann::json(text).dump().empty();
}

template <class T>
void Attribute(v1::AttributeValue &out, const T &v)
{
  if constexpr (std::is_same_v<T, bool>)
    out.set_bool_value(v);
  else if constexpr (std::is_integral_v<T>)
  {
    if constexpr (std::is_same_v<T, uint64_t>)
      if (v > INT64_MAX)
        throw std::invalid_argument("attribute overflow");
    out.set_int_value(v);
  }
  else if constexpr (std::is_same_v<T, double>)
    out.set_double_value(v);
  else if constexpr (std::is_same_v<T, std::string>)
  {
    if (!SafeText(v))
      throw std::invalid_argument("invalid attribute");
    out.set_string_value(v);
  }
  else if constexpr (std::is_same_v<T, std::vector<uint8_t>>)
    out.set_bytes_value(v.data(), v.size());
  else
  {
    auto *array = out.mutable_array_value();
    for (const auto &item : v)
      Attribute(*array->add_values(), item);
  }
}

template <class T>
void Attributes(T &out,
                const opentelemetry::sdk::common::AttributeMap &attrs,
                const std::set<std::string> &approved,
                const std::set<std::string> &extra)
{
  for (const auto &[key, value] : attrs)
  {
    if ((!approved.count(key) && !extra.count(key)) ||
        std::holds_alternative<std::vector<uint8_t>>(value))
      continue;
    auto lower = key;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    if (lower == "process.command_args" || lower == "process.command_line" ||
        lower == "process.command" || lower == "process.owner" ||
        lower.find("apikey") != std::string::npos ||
        lower.find("password") != std::string::npos ||
        lower.find("authorization") != std::string::npos ||
        lower.find("token") != std::string::npos || lower.find("secret") != std::string::npos ||
        lower.find("api_key") != std::string::npos || lower.find("api.key") != std::string::npos ||
        lower.find("api-key") != std::string::npos ||
        lower.find("credential") != std::string::npos || !SafeText(key))
      continue;
    // Query strings may contain arbitrary or encoded credential names.
    auto unsafe = [](const std::string &s) {
      return !SafeText(s) ||
             (s.find("://") != std::string::npos && s.find('?') != std::string::npos);
    };
    if (const auto *s = std::get_if<std::string>(&value); s && unsafe(*s))
      continue;
    if (const auto *items = std::get_if<std::vector<std::string>>(&value);
        items && std::any_of(items->begin(), items->end(), unsafe))
      continue;
    auto *entry = out.add_attributes();
    entry->set_key(key);
    std::visit([&](const auto &v) { Attribute(*entry->mutable_value(), v); }, value);
  }
}
}  // namespace

std::string Id()
{
  unsigned char bytes[16];
  if (RAND_bytes(bytes, sizeof(bytes)) != 1)
    throw std::runtime_error("random ID");
  return Hex(bytes, sizeof(bytes));
}

std::string ProcessId()
{
  static std::mutex mutex;
  static pid_t pid = 0;
  static std::string id;
  std::lock_guard<std::mutex> lock(mutex);
  if (pid != getpid())
  {
    id  = Id();
    pid = getpid();
  }
  return id;
}

int64_t Now()
{
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

v1::ExportContext Context(const opentelemetry::sdk::resource::Resource &resource,
                          const opentelemetry::sdk::common::AttributeMap &scope,
                          const AttributePolicy &policy)
{
  v1::ExportContext ctx;
  auto *producer = ctx.mutable_producer();
  producer->set_language("cpp");
  producer->set_language_version(std::to_string(__cplusplus));
  producer->set_implementation("beacon-cpp");
  producer->set_implementation_version(Version);
  ctx.mutable_scope()->set_name("io.beacon.security");
  ctx.mutable_scope()->set_version(Version);
  static const std::set<std::string> identity = {
      "service.name",         "service.namespace",      "service.version",
      "service.instance.id",  "deployment.environment", "deployment.environment.name",
      "telemetry.sdk.name",   "telemetry.sdk.language", "telemetry.sdk.version",
      "process.runtime.name", "process.runtime.version"};
  Attributes(*ctx.mutable_scope(), scope, {}, policy.scope);
  Attributes(*ctx.mutable_resource(), resource.GetAttributes(), identity, policy.resource);
  return ctx;
}

std::string Fingerprint(const std::string &app, const std::string &language, const Observation &o)
{
  std::string bytes;
  auto add = [&](const std::string &value) {
    auto s = Segment(value);
    for (int shift = 24; shift >= 0; shift -= 8)
      bytes.push_back(static_cast<char>(s.size() >> shift));
    bytes += s;
  };
  add("1");
  add(app);
  add(language);
  add(o.rule);
  add(o.sink.role);
  add(o.sink.function);
  add(o.sink.location);
  add(o.sink.operation);
  add(o.sink.path_role);
  add(o.sink.input_part);
  std::map<std::u16string, std::string> signatures;
  std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t> utf16;
  for (const auto &src : o.sources)
  {
    auto sig = Segment(src.type + "|" + src.name);
    signatures.emplace(utf16.from_bytes(sig), sig);
  }
  for (auto &entry : signatures)
    add(entry.second);
  return "finding-" + Digest(bytes);
}

v1::Finding Capture(const Observation &o, const v1::ExportContext &ctx, const std::string &instance)
{
  v1::Finding f;
  f.set_time_unix_nano(Now());
  auto span = opentelemetry::trace::Tracer::GetCurrentSpan()->GetContext();
  if (span.IsValid())
  {
    char trace[32], id[16];
    span.trace_id().ToLowerBase16(trace);
    span.span_id().ToLowerBase16(id);
    f.mutable_trace()->set_trace_id(trace, sizeof(trace));
    f.mutable_trace()->set_span_id(id, sizeof(id));
    f.mutable_trace()->set_trace_flags(span.trace_flags().flags());
  }
  if (o.sources.size() > 256)
    throw std::invalid_argument("source count");
  for (auto *label : {&o.rule, &o.sink.function, &o.sink.role, &o.sink.location, &o.sink.operation,
                      &o.sink.path_role, &o.sink.input_part})
  {
    if (!SafeText(*label))
      throw std::invalid_argument("invalid label");
  }
  for (const auto &source : o.sources)
  {
    if (!SafeText(source.type) || !SafeText(source.name))
      throw std::invalid_argument("invalid source");
  }
  std::string ns, name;
  for (const auto &a : ctx.resource().attributes())
  {
    if (a.key() == "service.name")
      name = a.value().string_value();
    if (a.key() == "service.namespace")
      ns = a.value().string_value();
  }
  f.set_event_id(Id());
  f.set_instance_id(instance);
  f.set_finding_id(Fingerprint(
      "app-" + Digest(ns + "|" + (name.empty() ? "unknown_service:cpp" : name)), "cpp", o));
  f.set_fingerprint_version(1);
  f.set_rule(o.rule);
  auto *sink = f.mutable_sink();
  sink->set_role(o.sink.role);
  sink->set_function(o.sink.function);
  sink->set_location(o.sink.location);
  sink->set_operation(o.sink.operation);
  sink->set_path_role(o.sink.path_role);
  sink->set_input_part(o.sink.input_part);
  f.mutable_coverage()->set_evidence_sampled(o.sampled);
  f.mutable_coverage()->set_collection_complete(o.complete);
  f.mutable_attack_evidence()->set_status(o.assessment ? o.assessment->status : "unknown");
  f.mutable_attack_evidence()->set_reason(o.assessment ? o.assessment->reason
                                                       : "analysis_unavailable");
  if (o.sampled)
    for (auto &source : o.sources)
    {
      auto *s = f.mutable_evidence()->add_sources();
      s->set_id(std::to_string(f.evidence().sources_size()));
      s->set_type(source.type);
      s->set_name(source.name);
      if (source.value_length)
        s->set_value_length(*source.value_length);
    }
  return f;
}

bool Valid(const v1::Finding &f)
{
  const auto &a = f.attack_evidence();
  return !f.event_id().empty() && f.time_unix_nano() > 0 && !f.instance_id().empty() &&
         !f.finding_id().empty() && f.fingerprint_version() == 1 && !f.rule().empty() &&
         f.has_sink() && f.has_coverage() && f.has_attack_evidence() &&
         (a.status() == "suspected" || a.status() == "unknown" || a.status() == "no_evidence") &&
         a.reason().size() <= 128 &&
         a.reason().find_first_not_of(
             "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") ==
             std::string::npos;
}

std::string Hash(const Inventory &items)
{
  std::vector<std::string> objects;
  for (const auto &item : items)
  {
    if (item.name().empty())
      throw std::invalid_argument("missing component name");
    nlohmann::json object = {{"name", item.name()}, {"version", item.version()}};
    if (item.has_identity_hash())
      object["identity_hash"] = item.identity_hash();
    if (item.has_artifact_sha256())
      object["artifact_sha256"] = item.artifact_sha256();
    objects.push_back(object.dump());
  }
  std::sort(objects.begin(), objects.end());
  std::string canonical = "[";
  for (const auto &s : objects)
  {
    if (canonical.size() > 1)
      canonical += ",";
    canonical += s;
  }
  return Digest(canonical + "]");
}

bool Valid(const v1::SbomSnapshot &s)
{
  if (s.event_id().empty() || s.instance_id().empty() || s.collection_id().empty() ||
      s.time_unix_nano() <= 0 || s.snapshot_hash().size() != 64 ||
      s.snapshot_hash().find_first_not_of("0123456789abcdef") != std::string::npos ||
      s.has_part_count() != s.has_part_index())
    return false;
  for (const auto &d : s.dependencies())
    if (d.name().empty())
      return false;
  if (s.has_part_count())
    return s.part_count() >= 2 && s.part_index() < s.part_count();
  return Hash({s.dependencies().begin(), s.dependencies().end()}) == s.snapshot_hash();
}

Policy Validate(const v1::PartialSuccess &p, const std::set<std::string> &ids)
{
  if (p.rejected_events() != static_cast<unsigned>(p.rejected_size()) || p.retry_after_ms() < 0)
    throw std::invalid_argument("invalid rejection count or hint");
  Policy policy;
  auto remaining = ids;
  for (auto &e : p.rejected())
  {
    if (!remaining.erase(e.event_id()))
      throw std::invalid_argument("invalid rejection id");
    (e.retryable() ? policy.retry : policy.failed).insert(e.event_id());
  }
  return policy;
}
}  // namespace beacon::security::detail
