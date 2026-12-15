// SPDX-License-Identifier: Apache-2.0
#include <curl/curl.h>
#include <strings.h>
#include <zlib.h>
#include <algorithm>
#include <charconv>
#include <cstring>
#include <ctime>
#include <stdexcept>
#include "internal.h"

namespace beacon::security::detail
{
Ms RetryAfter(const std::string &hint)
{
  if (hint.empty())
    return Ms(0);
  uint64_t seconds = 0;
  auto end         = hint.data() + hint.size();
  auto parse       = std::from_chars(hint.data(), end, seconds);
  if (parse.ptr == end && parse.ec == std::errc{})
    return std::chrono::seconds(std::min<uint64_t>(seconds, 86400));
  if (parse.ec == std::errc::result_out_of_range)
    return std::chrono::hours(24);
  auto date = curl_getdate(hint.c_str(), nullptr);
  return std::chrono::seconds(std::clamp<int64_t>(date - std::time(nullptr), 0, 86400));
}

namespace
{

std::string Gzip(const std::string &raw)
{
  z_stream stream{};
  if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, MAX_WBITS + 16, 8,
                   Z_DEFAULT_STRATEGY) != Z_OK)
    throw std::runtime_error("compression");
  std::unique_ptr<z_stream, decltype(&deflateEnd)> guard(&stream, deflateEnd);
  std::string output(deflateBound(&stream, raw.size()), '\0');
  stream.next_in   = reinterpret_cast<Bytef *>(const_cast<char *>(raw.data()));
  stream.avail_in  = raw.size();
  stream.next_out  = reinterpret_cast<Bytef *>(output.data());
  stream.avail_out = output.size();
  if (deflate(&stream, Z_FINISH) != Z_STREAM_END)
    throw std::runtime_error("compression");
  output.resize(stream.total_out);
  return output;
}

struct Transfer
{
  Time until;
  Cancellation &cancel;
  std::string body, hint;
  size_t headers = 0;
  RpcHeaders rpc;
  bool Expired() const { return cancel.stopped || Clock::now() >= until; }
  static int Before(void *arg, char *, char *, int, int) noexcept
  {
    return static_cast<Transfer *>(arg)->Expired() ? CURL_PREREQFUNC_ABORT : CURL_PREREQFUNC_OK;
  }
  static int Progress(void *arg, curl_off_t, curl_off_t downloaded, curl_off_t, curl_off_t) noexcept
  {
    return static_cast<Transfer *>(arg)->Expired() ||
           downloaded > static_cast<curl_off_t>(ResponseLimit);
  }
  static size_t Header(char *data, size_t n, size_t count, void *arg) noexcept
  {
    auto &t    = *static_cast<Transfer *>(arg);
    size_t len = n * count;
    if ((t.headers += len) > 65536)
      return 0;
    try
    {
      std::string line(data, len);
      auto sep = line.find(':');
      if (sep == std::string::npos)
        return len;
      auto name = line.substr(0, sep);
      auto v    = line.substr(sep + 1);
      v.erase(v.find_last_not_of(" \t\r\n") + 1);
      v.erase(0, v.find_first_not_of(" \t"));
      if (strcasecmp(name.c_str(), "retry-after") == 0)
        t.hint = v;
      if (strcasecmp(name.c_str(), "grpc-status") == 0)
      {
        if (!t.rpc.status.empty())
          return 0;
        t.rpc.status = v;
      }
      if (strcasecmp(name.c_str(), "grpc-message") == 0)
      {
        // gRPC percent-encodes status text. Inspect only size markers locally.
        auto *decoded = curl_easy_unescape(nullptr, v.data(), static_cast<int>(v.size()), nullptr);
        if (decoded)
        {
          std::unique_ptr<char, decltype(&curl_free)> text(decoded, curl_free);
          t.rpc.message = text.get();
        }
      }
      if (strcasecmp(name.c_str(), "grpc-encoding") == 0)
        t.rpc.encoding = v;
    }
    catch (...)
    {
      return 0;
    }
    return len;
  }
  static size_t Write(char *data, size_t n, size_t count, void *arg) noexcept
  {
    auto &t = *static_cast<Transfer *>(arg);
    if (t.Expired() || n * count > ResponseLimit - t.body.size())
      return 0;
    try
    {
      t.body.append(data, n * count);
    }
    catch (...)
    {
      return 0;
    }
    return n * count;
  }
};

class HttpTransport final : public Transport
{
  const Options &options_;
  std::string url_;
  using Headers = std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)>;

  static void Header(Headers &headers_, const std::string &line)
  {
    auto *p = curl_slist_append(headers_.get(), line.c_str());
    if (!p)
      throw std::bad_alloc();
    headers_.release();
    headers_.reset(p);
  }

  template <class Response, class Request>
  Reply Post(const Request &request, Time deadline, Cancellation &cancel)
  {
    Transfer transfer{deadline, cancel, {}, {}, 0, {}};
    auto body = request.SerializeAsString();
    if (options_.gzip)
      body = Gzip(body);
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> easy(curl_easy_init(), curl_easy_cleanup);
    std::unique_ptr<CURLM, decltype(&curl_multi_cleanup)> multi(curl_multi_init(),
                                                                curl_multi_cleanup);
    if (!easy || !multi || transfer.Expired())
      return {};
    auto set = [&](CURLoption option, auto value) {
      if (curl_easy_setopt(easy.get(), option, value) != CURLE_OK)
        throw std::runtime_error("HTTP option");
    };
    auto url = url_;
    Headers headers{nullptr, curl_slist_free_all};
    Header(headers, "Expect:");
    Header(headers, std::string("User-Agent: beacon-cpp/") + Version);
    for (auto &[k, v] : options_.headers)
      Header(headers, k + (v.empty() ? ";" : ": " + v));
#ifdef BEACON_SECURITY_GRPC
    if (options_.mode == "grpc")
    {
      url += RpcPath(request.GetDescriptor());
      body = Frame(std::move(body), options_.gzip);
      set(CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE));
      Header(headers, "Content-Type: application/grpc");
      Header(headers, "TE: trailers");
      Header(headers, "grpc-accept-encoding: gzip");
      if (options_.gzip)
        Header(headers, "grpc-encoding: gzip");
      auto ms = std::max(1L, std::chrono::duration_cast<Ms>(deadline - Clock::now()).count());
      Header(headers, "grpc-timeout: " + std::to_string(ms) + "m");
    }
    else
#endif
    {
      Header(headers, "Content-Type: application/x-protobuf");
      Header(headers, "Accept: application/x-protobuf");
      if (options_.gzip)
        Header(headers, "Content-Encoding: gzip");
    }
    set(CURLOPT_URL, url.c_str());
    set(CURLOPT_NOSIGNAL, 1L);
    set(CURLOPT_PROXY, "");
    set(CURLOPT_HTTPHEADER, headers.get());
    set(CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    set(CURLOPT_POSTFIELDS, body.data());
    set(CURLOPT_ACCEPT_ENCODING, "gzip");
    set(CURLOPT_MAXFILESIZE_LARGE, static_cast<curl_off_t>(ResponseLimit));
    set(CURLOPT_WRITEFUNCTION, &Transfer::Write);
    set(CURLOPT_WRITEDATA, &transfer);
    set(CURLOPT_HEADERFUNCTION, &Transfer::Header);
    set(CURLOPT_HEADERDATA, &transfer);
    set(CURLOPT_NOPROGRESS, 0L);
    set(CURLOPT_XFERINFOFUNCTION, &Transfer::Progress);
    set(CURLOPT_XFERINFODATA, &transfer);
    set(CURLOPT_PREREQFUNCTION, &Transfer::Before);
    set(CURLOPT_PREREQDATA, &transfer);
    set(CURLOPT_TIMEOUT_MS,
        std::max(1L, std::chrono::duration_cast<Ms>(deadline - Clock::now()).count()));
    if (!options_.ca.empty())
      set(CURLOPT_CAINFO, options_.ca.c_str());
    if (!options_.cert.empty())
    {
      set(CURLOPT_SSLCERT, options_.cert.c_str());
      set(CURLOPT_SSLKEY, options_.key.c_str());
    }
    if (curl_multi_add_handle(multi.get(), easy.get()) != CURLM_OK)
      return {};
    int running = 0;
    while (!transfer.Expired() && curl_multi_perform(multi.get(), &running) == CURLM_OK && running)
    {
      if (curl_multi_poll(multi.get(), nullptr, 0, 10, nullptr) != CURLM_OK)
        break;
    }
    int left  = 0;
    auto *msg = curl_multi_info_read(multi.get(), &left);
    auto code = msg && msg->msg == CURLMSG_DONE ? msg->data.result : CURLE_OPERATION_TIMEDOUT;
    curl_multi_remove_handle(multi.get(), easy.get());
    if (cancel.stopped)
      return {};
    long status = 0;
    curl_easy_getinfo(easy.get(), CURLINFO_RESPONSE_CODE, &status);
    Reply reply;
    reply.delay = RetryAfter(transfer.hint);
    if (status == 413)
      reply.status = Status::Split;
    else if (status == 429 || status == 503)
      reply.status = Status::Retry;
    else if (status >= 400)
      reply.status = Status::Failed;
    else if (code == CURLE_OPERATION_TIMEDOUT || code == CURLE_COULDNT_CONNECT ||
             code == CURLE_COULDNT_RESOLVE_HOST || code == CURLE_RECV_ERROR ||
             code == CURLE_SEND_ERROR || code == CURLE_GOT_NOTHING || code == CURLE_PARTIAL_FILE)
      reply.status = Status::Retry;
    else if (code == CURLE_OK && status == 200 && !transfer.Expired())
    {
      char *media = nullptr;
      curl_easy_getinfo(easy.get(), CURLINFO_CONTENT_TYPE, &media);
      Response response;
      if (!media)
        return reply;
      const auto type = std::string(media).substr(0, std::strcspn(media, ";"));
#ifdef BEACON_SECURITY_GRPC
      if (options_.mode == "grpc")
      {
        long version = 0;
        curl_easy_getinfo(easy.get(), CURLINFO_HTTP_VERSION, &version);
        if (version != CURL_HTTP_VERSION_2_0 ||
            (strcasecmp(type.c_str(), "application/grpc") != 0 &&
             strcasecmp(type.c_str(), "application/grpc+proto") != 0))
          return reply;
        auto result = Unframe(transfer.rpc, transfer.body);
        if (result != Status::Accepted)
        {
          reply.status = result;
          return reply;
        }
      }
      else
#endif
          if (strcasecmp(type.c_str(), "application/x-protobuf") != 0)
        return reply;
      if (response.ParseFromString(transfer.body))
      {
        reply.status  = Status::Accepted;
        reply.partial = response.partial_success();
      }
    }
    return reply;
  }

public:
  HttpTransport(const Options &options, std::string url) : options_(options), url_(std::move(url))
  {
    // Global curl state belongs to the embedding process, including the OTLP
    // exporter. Initialize once before any worker can open an easy handle.
    static const auto initialized = curl_global_init(CURL_GLOBAL_DEFAULT);
    if (initialized != CURLE_OK)
      throw std::runtime_error("curl unavailable");
    if (options.mode == "grpc" &&
        !(curl_version_info(CURLVERSION_NOW)->features & CURL_VERSION_HTTP2))
      throw std::invalid_argument("HTTP/2 unavailable");
  }
  Reply Send(const v1::ExportFindingsRequest &r, Time t, Cancellation &c) override
  {
    return Post<v1::ExportFindingsResponse>(r, t, c);
  }
  Reply Send(const v1::PublishSbomRequest &r, Time t, Cancellation &c) override
  {
    return Post<v1::PublishSbomResponse>(r, t, c);
  }
};
}  // namespace
std::unique_ptr<Transport> Http(const Options &o, const std::string &url)
{
  return std::make_unique<HttpTransport>(o, url);
}
}  // namespace beacon::security::detail
