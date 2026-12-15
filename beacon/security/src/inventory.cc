// SPDX-License-Identifier: Apache-2.0
#include <limits.h>
#include <link.h>
#include <sys/auxv.h>
#include <unistd.h>
#include <cstring>
#include <stdexcept>
#include "internal.h"

namespace beacon::security::detail
{
namespace
{
// Avoid allocation, filesystem I/O and application callbacks under the loader lock.
struct Images
{
  std::vector<char> paths = std::vector<char>(1024 * 1024);
  size_t used             = 0;
  size_t count            = 0;
  uintptr_t vdso          = getauxval(AT_SYSINFO_EHDR);
};
int CopyImage(dl_phdr_info *image, size_t, void *arg) noexcept
{
  auto &images = *static_cast<Images *>(arg);
  if (images.vdso && image->dlpi_addr == images.vdso)
    return 0;
  const char *path = image->dlpi_name ? image->dlpi_name : "";
  size_t n         = strnlen(path, PATH_MAX);
  if (++images.count > 4096 || n == PATH_MAX || n + 1 > images.paths.size() - images.used)
    return 1;
  std::memcpy(images.paths.data() + images.used, path, n + 1);
  images.used += n + 1;
  return 0;
}
}  // namespace

Inventory Scan()
{
  Images images;
  if (dl_iterate_phdr(CopyImage, &images) != 0)
    throw std::runtime_error("inventory limit");
  Inventory items;
  std::set<std::string> seen;
  for (size_t i = 0; i < images.used;)
  {
    std::string path(images.paths.data() + i);
    i += path.size() + 1;
    if (path.empty())
    {
      char exe[PATH_MAX];
      auto n = readlink("/proc/self/exe", exe, sizeof(exe));
      if (n <= 0 || n == PATH_MAX)
        throw std::runtime_error("executable unavailable");
      path.assign(exe, n);
    }
    if (!seen.insert(path).second)
      continue;
    auto &item = items.emplace_back();
    item.set_name(path.substr(path.rfind('/') + 1));
  }
  return items;
}

std::vector<v1::SbomSnapshot> Partition(const Inventory &items,
                                        const v1::ExportContext &context,
                                        const std::string &instance,
                                        int64_t time,
                                        const std::string &hash,
                                        size_t limit)
{
  v1::SbomSnapshot base;
  base.set_instance_id(instance);
  base.set_collection_id(Id());
  base.set_event_id(Id());
  base.set_time_unix_nano(time);
  base.set_snapshot_hash(hash);

  // Count the shared context without duplicating it for every queued part.
  const auto context_size = Embedded(context.ByteSizeLong());
  auto fits               = [&](size_t bytes) { return context_size + Embedded(bytes) <= limit; };
  size_t total            = base.ByteSizeLong();
  for (auto &item : items)
    total += Embedded(item.ByteSizeLong());
  if (fits(total))
  {
    for (auto &item : items)
      *base.add_dependencies() = item;
    return {std::move(base)};
  }
  if (items.size() < 2)
    return {};

  // The number of dependencies bounds the encoded width of the final count.
  base.set_part_count(items.size());
  std::vector<v1::SbomSnapshot> parts;
  size_t current = 0;
  for (const auto &item : items)
  {
    auto size = Embedded(item.ByteSizeLong());
    if (parts.empty() || !fits(current + size))
    {
      base.set_part_index(parts.size());
      base.set_event_id(Id());
      current = base.ByteSizeLong();
      if (!fits(current + size))
        return {};
      parts.push_back(base);
    }
    *parts.back().add_dependencies() = item;
    current += size;
  }
  for (auto &part : parts)
    part.set_part_count(parts.size());
  return parts;
}
}  // namespace beacon::security::detail
