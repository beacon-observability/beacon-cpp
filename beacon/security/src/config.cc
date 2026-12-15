// SPDX-License-Identifier: Apache-2.0
#include <curl/curl.h>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <stdexcept>
#include "internal.h"

namespace beacon::security::detail
{
namespace
{
std::string Env(std::string name, const char *fallback = "")
{
  auto *v = std::getenv(("BEACON_SECURITY_" + name).c_str());
  return v ? v : fallback;
}
void Check(bool ok)
{
  if (!ok)
    throw std::invalid_argument("invalid security configuration");
}
bool Flag(const std::string &name, bool fallback = true)
{
  auto v = Env(name, fallback ? "true" : "false");
  if (v == "true" || v == "1")
    return true;
  Check(v == "false" || v == "0");
  return false;
}
int Number(const std::string &key, int fallback, int maximum = 86400000)
{
  auto value = Env(key);
  if (value.empty())
    return fallback;
  int n      = 0;
  auto end   = value.data() + value.size();
  auto parse = std::from_chars(value.data(), end, n);
  Check(parse.ec == std::errc{} && parse.ptr == end && n > 0 && n <= maximum);
  return n;
}
std::string Trim(const std::string &v)
{
  const auto start = v.find_first_not_of(" ");
  return start == std::string::npos ? "" : v.substr(start, v.find_last_not_of(" ") - start + 1);
}
std::string Decode(const std::string &value)
{
  std::string result;
  for (size_t i = 0; i < value.size(); i++)
  {
    auto ch = static_cast<unsigned char>(value[i]);
    if (ch == '%')
    {
      Check(i + 2 < value.size());
      auto digits = value.data() + i + 1;
      auto parsed = std::from_chars(digits, digits + 2, ch, 16);
      Check(parsed.ec == std::errc{} && parsed.ptr == digits + 2);
      i += 2;
    }
    Check(ch >= 32 && ch <= 126);
    result += static_cast<char>(ch);
  }
  return result;
}
void Headers(Options &o, std::string raw)
{
  static const std::set<std::string> reserved = {
      "content-type", "accept",     "content-encoding",    "content-length",
      "host",         "user-agent", "connection",          "transfer-encoding",
      "te",           "expect",     "proxy-authorization", "accept-encoding",
      "upgrade",      "trailer"};
  if (raw.empty())
    return;
  Check(raw.size() <= 8192);
  size_t start = 0;
  while (true)
  {
    auto end  = raw.find(',', start);
    auto pair = raw.substr(start, end - start);
    auto sep  = pair.find('=');
    Check(sep != std::string::npos);
    auto name = Trim(pair.substr(0, sep));
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    Check(!name.empty() &&
          name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789._-") == std::string::npos &&
          !reserved.count(name) && name.rfind("grpc-", 0) != 0 &&
          !(name.size() >= 4 && name.compare(name.size() - 4, 4, "-bin") == 0));
    Check(o.headers.emplace(name, Decode(Trim(pair.substr(sep + 1)))).second);
    if (end == std::string::npos)
      break;
    start = end + 1;
  }
}
std::string Endpoint(const std::string &signal, const std::string &path, Options &o)
{
  try
  {
    if (!Flag(signal + "_EXPORTER_ENABLED"))
      return {};
    auto url = Env(signal + "_EXPORTER_ENDPOINT");
    if (url.empty())
    {
      url = Env("EXPORTER_ENDPOINT");
      if (url.empty())
        return {};
      while (!url.empty() && url.back() == '/')
        url.pop_back();
      if (o.mode == "http")
        url += path;
    }
    Check(url.size() <= 4096 && (url.rfind("http://", 0) == 0 || url.rfind("https://", 0) == 0));
    for (unsigned char c : url)
      Check(c > 32 && c < 127);
    Check(url.find_first_of("@?#\\") == std::string::npos);
    auto start     = url.find("://") + 3;
    auto slash     = url.find('/', start);
    auto authority = url.substr(start, slash - start);
    Check(!authority.empty() && authority.back() != ':' &&
          authority.find('%') == std::string::npos);
    if (o.mode == "grpc")
      Check(slash == std::string::npos);
    std::unique_ptr<CURLU, decltype(&curl_url_cleanup)> parsed(curl_url(), curl_url_cleanup);
    Check(parsed && curl_url_set(parsed.get(), CURLUPART_URL, url.c_str(), 0) == CURLUE_OK);
    char *port = nullptr;
    if (curl_url_get(parsed.get(), CURLUPART_PORT, &port, 0) == CURLUE_OK)
    {
      bool valid = std::string(port) != "0";
      curl_free(port);
      Check(valid);
    }
    Check(url.rfind("https://", 0) == 0 || (o.ca.empty() && o.key.empty()));
    return url;
  }
  catch (const std::invalid_argument &)
  {
    o.error = true;
    return {};
  }
}
}  // namespace

bool Enabled()
{
  return Flag("ENABLED", false);
}

Options Configure()
{
  Options o;
  try
  {
    o.inventory   = Flag("SBOM_ENABLED");
    o.no_evidence = Flag("EXPORT_NO_EVIDENCE_ENABLED", false);
    o.refresh     = std::chrono::seconds(Number("SBOM_REFRESH_SECONDS", 300, 86400));
    o.resend      = std::chrono::seconds(Number("SBOM_RESEND_INTERVAL_SECONDS", 1800, 2592000));
    o.mode        = Env("EXPORTER_MODE", "none");
    if (o.mode == "none")
      return o;
#ifdef BEACON_SECURITY_GRPC
    Check(o.mode == "grpc" || o.mode == "http");
#else
    Check(o.mode == "http");
#endif
    o.ca   = Env("EXPORTER_TLS_CA_FILE");
    o.cert = Env("EXPORTER_TLS_CERT_FILE");
    o.key  = Env("EXPORTER_TLS_KEY_FILE");
    Check(o.cert.empty() == o.key.empty());
    auto compression = Env("EXPORTER_COMPRESSION", "gzip");
    Check(compression == "gzip" || compression == "none");
    o.gzip = compression == "gzip";
    Headers(o, Env("EXPORTER_HEADERS"));
    o.timeout  = Ms(Number("EXPORTER_TIMEOUT_MS", 10000));
    o.elapsed  = Ms(Number("EXPORTER_RETRY_MAX_ELAPSED_MS", 30000));
    o.initial  = Ms(Number("EXPORTER_RETRY_INITIAL_BACKOFF_MS", 200));
    o.backoff  = Ms(Number("EXPORTER_RETRY_MAX_BACKOFF_MS", 10000));
    o.attempts = Number("EXPORTER_RETRY_MAX_ATTEMPTS", 5, 100);
    o.events   = Number("EXPORTER_BATCH_MAX_EVENTS", 1000, 1000);
    o.bytes    = Number("EXPORTER_BATCH_MAX_BYTES", 1048576, 16777216);
    o.flush    = Ms(Number("EXPORTER_BATCH_FLUSH_INTERVAL_MS", 5000));
    o.capacity = Number("EXPORTER_QUEUE_MAX_BYTES", 8388608, 268435456);
    o.slots    = Number("EXPORTER_QUEUE_SIZE", 1024, 65536);
    o.findings = Endpoint("FINDINGS", "/v1/security/findings", o);
    if (o.inventory)
      o.sbom = Endpoint("SBOM", "/v1/security/sbom/snapshots", o);
  }
  catch (const std::invalid_argument &)
  {
    o.error = true;
  }
  return o;
}
}  // namespace beacon::security::detail
