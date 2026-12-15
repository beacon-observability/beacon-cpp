// SPDX-License-Identifier: Apache-2.0
#include <zlib.h>
#include "internal.h"

namespace beacon::security::detail
{
// Unary gRPC over the shared HTTP/2 client. Keep HTTP response headers visible
// even when a gateway rejects the request before producing a gRPC response.
std::string RpcPath(const google::protobuf::Descriptor *input)
{
  auto *file    = input->file();
  auto *service = file->FindServiceByName("SecurityExportService");
  for (int i = 0; service && i < service->method_count(); ++i)
  {
    auto *method = service->method(i);
    if (method->input_type() == input)
      return "/" + service->full_name() + "/" + method->name();
  }
  throw std::logic_error("missing Security RPC");
}

std::string Frame(std::string body, bool gzip)
{
  std::string frame(5, '\0');
  frame[0] = gzip ? 1 : 0;
  for (int i = 0; i < 4; ++i)
    frame[4 - i] = static_cast<char>(body.size() >> (8 * i));
  return frame + body;
}

Status Unframe(const RpcHeaders &headers, std::string &body)
{
  if (headers.status == "8" &&
      (headers.message == "too_large" ||
       headers.message.rfind("Received message larger than max", 0) == 0 ||
       headers.message.rfind("grpc: received message larger than max", 0) == 0 ||
       headers.message == "Received message exceeds the maximum configured message size."))
    return Status::Split;
  if (headers.status == "4" || headers.status == "8" || headers.status == "14")
    return Status::Retry;
  if (headers.status != "0" || body.size() < 5)
    return Status::Failed;
  uint32_t length = 0;
  for (int i = 1; i <= 4; ++i)
    length = (length << 8) | static_cast<unsigned char>(body[i]);
  if (length != body.size() - 5)
    return Status::Failed;
  if (body[0] == 0)
  {
    body.erase(0, 5);
    return Status::Accepted;
  }
  if (body[0] != 1 || headers.encoding != "gzip")
    return Status::Failed;
  std::string decoded(ResponseLimit, '\0');
  z_stream stream{};
  stream.next_in   = reinterpret_cast<Bytef *>(body.data() + 5);
  stream.avail_in  = length;
  stream.next_out  = reinterpret_cast<Bytef *>(decoded.data());
  stream.avail_out = decoded.size();
  if (inflateInit2(&stream, MAX_WBITS + 16) != Z_OK)
    return Status::Failed;
  bool valid = inflate(&stream, Z_FINISH) == Z_STREAM_END && stream.avail_in == 0;
  inflateEnd(&stream);
  if (!valid)
    return Status::Failed;
  decoded.resize(stream.total_out);
  body.swap(decoded);
  return Status::Accepted;
}
}  // namespace beacon::security::detail
