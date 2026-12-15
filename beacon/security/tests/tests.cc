// SPDX-License-Identifier: Apache-2.0
#include <dlfcn.h>
#include <google/protobuf/util/json_util.h>
#include <google/protobuf/util/message_differencer.h>
#include <gtest/gtest.h>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <functional>
#include <nlohmann/json.hpp>
#include <thread>
#include "internal.h"

namespace beacon::security::detail
{
using namespace std::chrono_literals;
using Json = nlohmann::json;
using google::protobuf::util::MessageDifferencer;
using opentelemetry::sdk::resource::Resource;
const std::string root = VECTORS "security-wire-v1/";

std::string Read(const std::string &path)
{
  std::ifstream in(path, std::ios::binary);
  if (!in)
    throw std::runtime_error(path);
  return {std::istreambuf_iterator<char>(in), {}};
}

template <class R>
R RoundTrip(const std::string &dir)
{
  R actual, expected, result;
  EXPECT_TRUE(actual.ParseFromString(Read(dir + "/request.bin")));
  EXPECT_TRUE(
      google::protobuf::util::JsonStringToMessage(Read(dir + "/request.json"), &expected).ok());
  actual.DiscardUnknownFields();
  EXPECT_TRUE(MessageDifferencer::Equals(actual, expected));
  EXPECT_TRUE(result.ParseFromString(expected.SerializeAsString()));
  EXPECT_TRUE(MessageDifferencer::Equals(result, expected));
  EXPECT_TRUE(result.context().has_resource());
  return result;
}

TEST(Wire, Requests)
{
  auto manifest = Json::parse(Read(root + "manifest.json"));
  for (const auto &v : manifest["vectors"])
  {
    std::string name = v["name"];
    SCOPED_TRACE(name);
    bool valid = true;
    if (name.find("finding") == 0)
    {
      auto r = RoundTrip<v1::ExportFindingsRequest>(root + name);
      ASSERT_GT(r.findings_size(), 0);
      for (const auto &f : r.findings())
        valid &= Valid(f) && f.instance_id() == r.findings(0).instance_id();
    }
    else
    {
      auto r = RoundTrip<v1::PublishSbomRequest>(root + name);
      valid  = r.has_snapshot() && Valid(r.snapshot());
    }
    EXPECT_EQ(valid, v["valid"].get<bool>());
  }
}

TEST(Wire, Partial)
{
  auto file = Json::parse(Read(root + "partial-success-v1.json"));
  for (const auto &v : file["vectors"])
  {
    SCOPED_TRACE(v["name"].dump());
    v1::ExportFindingsResponse response;
    ASSERT_TRUE(google::protobuf::util::JsonStringToMessage(v["response"].dump(), &response).ok());
    auto ids = v["request_event_ids"].get<std::set<std::string>>();
    if (v["valid"] == false)
    {
      EXPECT_THROW(Validate(response.partial_success(), ids), std::invalid_argument);
    }
    else
    {
      auto result = Validate(response.partial_success(), ids);
      EXPECT_EQ(result.retry, v["retry_event_ids"].get<std::set<std::string>>());
      EXPECT_EQ(result.failed, v["failed_event_ids"].get<std::set<std::string>>());
    }
  }
}

// nlohmann rejects unpaired surrogates while parsing. Retain their original
// code units as WTF-8 in test input so the actual canonicalizers see them.
Json Inputs(const std::string &file)
{
  auto text = Read(file);
  for (auto token : {"\\ud800", "\\udc00", "\\udfff"})
  {
    // Leave the valid U+10000 surrogate pair in the ordering vector intact.
    for (size_t pos = 0; (pos = text.find(token, pos)) != std::string::npos; pos += 6)
    {
      if (text.compare(pos, 12, "\\ud800\\udc00") == 0 ||
          (pos >= 6 && text.compare(pos - 6, 12, "\\ud800\\udc00") == 0))
        continue;
      text[pos] = '@';
    }
  }
  auto result                         = Json::parse(text);
  std::function<void(Json &)> restore = [&](Json &j) {
    if (j.is_string())
    {
      auto &s = j.get_ref<std::string &>();
      for (auto pair :
           {std::make_pair("@ud800", "\xed\xa0\x80"), std::make_pair("@udc00", "\xed\xb0\x80"),
            std::make_pair("@udfff", "\xed\xbf\xbf")})
      {
        auto pos = s.find(pair.first);
        if (pos != std::string::npos)
          s.replace(pos, 6, pair.second);
      }
    }
    else if (j.is_structured())
      for (auto &item : j)
        restore(item);
  };
  restore(result);
  return result;
}

TEST(Wire, Fingerprints)
{
  auto file = Inputs(VECTORS "fingerprint-v1.json");
  for (auto &v : file["vectors"])
  {
    auto &in = v["input"], &s = in["sink"];
    Observation o;
    o.rule = in["rule"];
    o.sink = {s["function"],  s["role"],      s["location"],
              s["operation"], s["path_role"], s["input_part"]};
    for (std::string sig : in["source_signatures"])
    {
      auto split = sig.find('|');
      o.sources.push_back({sig.substr(0, split), sig.substr(split + 1), {}});
    }
    EXPECT_EQ(Fingerprint(in["application_id"], in["language"], o),
              v["expected"].get<std::string>());
  }
}

std::string HashInput(const Json &rows)
{
  Inventory items;
  for (auto &row : rows)
  {
    auto &item = items.emplace_back();
    item.set_name(row.value("name", ""));
    item.set_version(row.value("version", ""));
    if (row.contains("identity_hash"))
      item.set_identity_hash(row["identity_hash"].get<std::string>());
    if (row.contains("artifact_sha256"))
      item.set_artifact_sha256(row["artifact_sha256"].get<std::string>());
  }
  return Hash(items);
}

TEST(Wire, SnapshotHashes)
{
  auto file = Inputs(root + "snapshot-hash-v1.json");
  for (auto &v : file["vectors"])
    EXPECT_EQ(HashInput(v["dependencies"]), v["sha256"].get<std::string>());
  for (auto &v : file["invalid_inputs"])
    EXPECT_THROW(HashInput(v["dependencies"]), std::exception);
}

TEST(Wire, StructuralInputs)
{
  auto resource = Resource::Create({{"service.name", "demo"},
                                    {"process.command_line", "sensitive"},
                                    {"operator", "sensitive"},
                                    {"api.key", "sensitive"},
                                    {"apiKey", "sensitive"},
                                    {"process.owner", "sensitive"},
                                    {"process.command", "sensitive"},
                                    {"service.url", "https://host/path?token=sensitive"},
                                    {"vcs.repository.url.full", "https://sensitive@host/"}});
  opentelemetry::sdk::common::AttributeMap attributes;
  attributes["label"]  = std::string("sensitive");
  attributes["opaque"] = std::vector<uint8_t>{1, 2, 3};
  auto defaults        = Context(resource, attributes);
  EXPECT_EQ(defaults.scope().attributes_size(), 0);
  EXPECT_EQ(defaults.SerializeAsString().find("sensitive"), std::string::npos);
  attributes["values"]  = std::vector<int64_t>{0, 1};
  attributes["enabled"] = false;
  attributes["apikey"]  = std::string("sensitive");
  attributes["url"]     = std::string("https://host/?key=sensitive");
  attributes["urls"]    = std::vector<std::string>{"safe", "https://host/path?t=sensitive"};
  AttributePolicy policy{{"apiKey", "process.owner", "service.url", "vcs.repository.url.full"},
                         {"values", "enabled", "opaque", "apikey", "url", "urls"}};
  auto ctx = Context(resource, attributes, policy);
  EXPECT_EQ(attributes.size(), 7);
  EXPECT_EQ(resource.GetAttributes().count("apiKey"), 1);
  EXPECT_EQ(ctx.SerializeAsString().find("sensitive"), std::string::npos);
  ASSERT_EQ(ctx.scope().attributes_size(), 2);
  for (const auto &entry : ctx.scope().attributes())
  {
    if (entry.key() == "values")
      EXPECT_EQ(entry.value().array_value().values_size(), 2);
    else
    {
      EXPECT_EQ(entry.key(), "enabled");
      EXPECT_TRUE(entry.value().has_bool_value());
      EXPECT_FALSE(entry.value().bool_value());
    }
  }
  EXPECT_TRUE(std::any_of(defaults.resource().attributes().begin(),
                          defaults.resource().attributes().end(),
                          [](const auto &entry) { return entry.key() == "service.name"; }));
  Observation o;
  o.rule       = "custom";
  o.sources    = {{"parameter", "id", 0}};
  auto sampled = Capture(o, ctx, "instance");
  EXPECT_TRUE(sampled.evidence().sources(0).has_value_length());
  o.sampled    = false;
  auto reduced = Capture(o, ctx, "instance");
  EXPECT_FALSE(reduced.has_evidence());
  EXPECT_EQ(reduced.finding_id(), sampled.finding_id());
  o.sink.location = "https://user:password@host/";
  EXPECT_THROW(Capture(o, ctx, "instance"), std::invalid_argument);
}

TEST(Inventory, LoadedImages)
{
  auto present = [] {
    auto items = Scan();
    for (auto &item : items)
    {
      EXPECT_TRUE(item.version().empty());
      EXPECT_FALSE(item.has_artifact_sha256());
      EXPECT_NE(item.name(), "linux-vdso.so.1");
      EXPECT_NE(item.name(), "libbeacon_security.a");
    }
    return std::any_of(items.begin(), items.end(),
                       [](auto &item) { return item.name() == "libbeacon_test_image.so"; });
  };
  EXPECT_FALSE(present());
  auto *handle = dlopen(IMAGE, RTLD_NOW);
  ASSERT_NE(handle, nullptr);
  EXPECT_TRUE(present());
  EXPECT_EQ(dlclose(handle), 0);
  EXPECT_FALSE(present());
}

TEST(Inventory, Publication)
{
  Publication p;
  auto now = Clock::now();
  EXPECT_TRUE(p.Due("one", now, 5s));
  p.Record("one", now, true);
  EXPECT_FALSE(p.Due("one", now + 4s, 5s));
  EXPECT_TRUE(p.Due("one", now + 5s, 5s));
  EXPECT_TRUE(p.Due("two", now + 1s, 5s));
  p.Record("two", now + 1s, false);
  EXPECT_TRUE(p.Due("one", now + 2s, 5s));
  EXPECT_EQ(p.hash, "one");
}

TEST(Inventory, Partitions)
{
  auto ctx   = Context(Resource::Create({}), {});
  auto empty = Partition({}, ctx, "instance", 1, Hash({}), 8192);
  ASSERT_EQ(empty.size(), 1);
  EXPECT_TRUE(Valid(empty[0]));
  EXPECT_FALSE(empty[0].has_part_index());
  Inventory items(200);
  int n = 0;
  for (auto &d : items)
    d.set_name(std::string(100, 'x') + std::to_string(++n));
  auto hash  = Hash(items);
  auto limit = Embedded(ctx.ByteSizeLong()) + Embedded(empty.front().ByteSizeLong()) + 145;
  CollectionClock clock;
  auto start     = Clock::now();
  auto first     = clock.Next(start, 9000);
  auto timestamp = clock.Next(start + 10ns, 1000);
  EXPECT_EQ(timestamp, first + 10);
  EXPECT_GT(clock.Next(start + 10ns, 900), timestamp);
  auto parts = Partition(items, ctx, "instance", timestamp, hash, limit);
  ASSERT_EQ(parts.size(), items.size());
  std::set<std::string> ids;
  for (size_t i = 0; i < parts.size(); ++i)
  {
    auto &s = parts[i];
    EXPECT_TRUE(Valid(s));
    v1::PublishSbomRequest request;
    *request.mutable_context()  = ctx;
    *request.mutable_snapshot() = s;
    EXPECT_LE(request.ByteSizeLong(), limit);
    EXPECT_EQ(s.time_unix_nano(), timestamp);
    EXPECT_EQ(s.collection_id(), parts.front().collection_id());
    EXPECT_EQ(s.part_count(), parts.size());
    EXPECT_EQ(s.part_index(), i);
    EXPECT_EQ(s.snapshot_hash(), hash);
    EXPECT_EQ(s.dependencies(0).name(), items[i].name());
    EXPECT_TRUE(ids.insert(s.event_id()).second);
  }
  EXPECT_TRUE(Partition(items, ctx, "instance", 1, hash, 100).empty());
}

TEST(Inventory, FailedScanIsNotAnEmptyInventory)
{
  // A loaded path that cannot be encoded as UTF-8 invalidates the entire scan.
  auto path = std::filesystem::temp_directory_path() / ("beacon-" + Id() + "-\xff.so");
  std::filesystem::create_symlink(IMAGE, path);
  auto *image = dlopen(path.c_str(), RTLD_NOW);
  std::filesystem::remove(path);
  ASSERT_NE(image, nullptr);
  setenv("BEACON_SECURITY_ENABLED", "true", 1);
  setenv("BEACON_SECURITY_EXPORTER_MODE", "none", 1);
  Security client(Resource::Create({}));
  EXPECT_TRUE(client.Flush(2s));
  EXPECT_EQ(client.Inspect().scan_errors, 1);
  EXPECT_EQ(client.Inspect().scans, 0);
  EXPECT_TRUE(client.Inspect().inventory_hash.empty());
  EXPECT_EQ(dlclose(image), 0);
}

TEST(Runtime, LocalAndDisabled)
{
  auto resource = Resource::Create({{"service.name", "test"}});
  unsetenv("BEACON_SECURITY_ENABLED");
  Security off(resource);
  off.Report({});
  EXPECT_FALSE(off.Inspect().enabled);
  setenv("BEACON_SECURITY_ENABLED", "true", 1);
  setenv("BEACON_SECURITY_EXPORTER_MODE", "invalid", 1);
  Security local(resource);
  Observation o;
  o.rule = "test";
  local.Report(o);
  o.assessment = Assessment{"no_evidence", ""};
  local.Report(o);
  o.assessment = Assessment{"bad", ""};
  local.Report(o);
  ASSERT_TRUE(local.Flush(2s));
  auto d = local.Inspect();
  EXPECT_TRUE(d.configuration_error);
  EXPECT_EQ(d.observed, 1);
  EXPECT_EQ(d.invalid, 1);
  EXPECT_EQ(d.filtered, 1);
  EXPECT_EQ(d.scans, 1);
  EXPECT_EQ(d.findings.admitted, 0);
  EXPECT_EQ(d.instance_id, ProcessId());
}

TEST(Configuration, Independent)
{
  setenv("BEACON_SECURITY_EXPORTER_MODE", "http", 1);
  setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "https://ignored", 1);
  EXPECT_TRUE(Configure().sbom.empty());
  setenv("BEACON_SECURITY_EXPORTER_ENDPOINT", "http://localhost:8080/", 1);
  setenv("BEACON_SECURITY_FINDINGS_EXPORTER_ENDPOINT", "http://user:x@test", 1);
  auto o = Configure();
  EXPECT_TRUE(o.error);
  EXPECT_TRUE(o.findings.empty());
  EXPECT_EQ(o.sbom, "http://localhost:8080/v1/security/sbom/snapshots");
  unsetenv("BEACON_SECURITY_FINDINGS_EXPORTER_ENDPOINT");
  for (auto raw : {"x=%0A", "host=xx", "content-type=x", "x=%z", "x=1,X=2", "x", "x=%00"})
  {
    setenv("BEACON_SECURITY_EXPORTER_HEADERS", raw, 1);
    EXPECT_TRUE(Configure().error);
  }
  unsetenv("BEACON_SECURITY_EXPORTER_HEADERS");
  setenv("BEACON_SECURITY_EXPORTER_MODE", "grpc", 1);
#ifndef BEACON_SECURITY_GRPC
  EXPECT_TRUE(Configure().error);
#else
  EXPECT_FALSE(Configure().error);
#endif
}
}  // namespace beacon::security::detail
