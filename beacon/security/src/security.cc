// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <condition_variable>
#include <future>
#include <list>
#include <random>
#include <thread>
#include "internal.h"

namespace beacon::security
{
using namespace detail;

namespace
{
template <class T>
struct Channel
{
  struct Item
  {
    T event;
    size_t bytes;
    Time queued;
    uint64_t sequence;
    bool boundary = false;
  };
  std::list<Item> queue;
  std::unique_ptr<Transport> transport;
  Cancellation cancellation;
  // Includes records held by the worker until its terminal accounting.
  size_t pending = 0, bytes = 0;
  Counts counts;
  // One FIFO worker per channel. Keep the earliest sequence in flight until
  // all partial retries and splits in that batch have reached a terminal state.
  uint64_t active = 0;
  bool Passed(uint64_t target) const
  {
    return (!active || active > target) && (queue.empty() || queue.front().sequence > target);
  }
  void Admit(std::list<Item> &items, size_t size)
  {
    counts.admitted += items.size();
    pending += items.size();
    bytes += size;
    queue.splice(queue.end(), items);
  }
  void Abandon()
  {
    counts.lost += pending;
    pending = bytes = 0;
    queue.clear();
  }
};

std::unique_ptr<Transport> Open(Options &o, const std::string &url)
{
  if (url.empty())
    return {};
  try
  {
    return Http(o, url);
  }
  catch (...)
  {
    o.error = true;
    return {};
  }
}

// ProcessId is shared by all Security clients in this process.
int64_t CollectionTime()
{
  static std::mutex mutex;
  static CollectionClock clock;
  std::lock_guard<std::mutex> lock(mutex);
  return clock.Next(Clock::now(), Now());
}

Time Deadline(Ms timeout)
{
  return Clock::now() + std::clamp(timeout, Ms::zero(), Ms(86400000));
}
}  // namespace

struct Security::State : std::enable_shared_from_this<State>
{
  Options options = Configure();
  v1::ExportContext context;
  const size_t context_size;
  Diagnostics diagnostics;
  Channel<v1::Finding> findings;
  Channel<v1::SbomSnapshot> sbom;
  std::mutex mutex;
  std::condition_variable changed;
  bool closing = false, abandoned = false;
  uint64_t scans_started = 0, scans_finished = 0, flush_until = 0;

  struct Worker
  {
    std::thread thread;
    std::shared_future<void> exited;
    ~Worker()
    {
      // Only possible if the facade was destroyed after a timeout. Its
      // workers retain State until their last access. No successful Shutdown
      // takes this path.
      if (thread.joinable())
        thread.detach();
    }
  };
  std::list<Worker> workers;

  explicit State(v1::ExportContext ctx)
      : context(std::move(ctx)), context_size(Embedded(context.ByteSizeLong()))
  {
    diagnostics.enabled             = true;
    diagnostics.instance_id         = ProcessId();
    findings.transport              = Open(options, options.findings);
    sbom.transport                  = Open(options, options.sbom);
    diagnostics.configuration_error = options.error;
  }

  void Start()
  {
    std::lock_guard<std::mutex> lock(mutex);
    // Each worker retains State until it exits. A blocked OS lookup or loader
    // lock can outlive the caller's deadline without referencing the facade.
    auto launch = [this](auto run) {
      std::promise<void> exit;
      auto &worker  = workers.emplace_back();
      worker.exited = exit.get_future();
      worker.thread =
          std::thread([self = shared_from_this(), run, exit = std::move(exit)]() mutable {
            exit.set_value_at_thread_exit();
            try
            {
              run();
            }
            catch (...)
            {
              std::lock_guard<std::mutex> guard(self->mutex);
              self->diagnostics.configuration_error = true;
              self->Abandon();
            }
          });
    };
    if (findings.transport)
      launch([this] { Work(findings); });
    if (sbom.transport)
      launch([this] { Work(sbom); });
    if (options.inventory)
    {
      ++scans_started;
      launch([this] { Collect(); });
    }
  }

  void Report(const Observation &o)
  {
    auto f = Capture(o, context, diagnostics.instance_id);
    std::lock_guard<std::mutex> lock(mutex);
    if (closing)
      return;
    if (!Valid(f))
    {
      ++diagnostics.invalid;
      return;
    }
    if (!options.no_evidence && f.attack_evidence().status() == "no_evidence")
    {
      ++diagnostics.filtered;
      return;
    }
    ++diagnostics.observed;
    diagnostics.last_event_id = f.event_id();
    if (!findings.transport)
      return;
    bool priority = f.attack_evidence().status() == "suspected";
    size_t slots  = options.slots - (priority ? 0 : options.slots / 8);
    size_t budget = options.capacity - (priority ? 0 : options.capacity / 8);
    auto size     = Embedded(f.ByteSizeLong());
    if (findings.pending >= slots || findings.bytes + size > budget ||
        context_size + size > options.bytes)
    {
      ++findings.counts.refused;
      return;
    }
    std::list<Channel<v1::Finding>::Item> entry;
    entry.push_back({std::move(f), size, Clock::now(), findings.counts.admitted + 1});
    findings.Admit(entry, size);
    changed.notify_all();
  }

  void Collect()
  {
    Publication publication;
    std::unique_lock<std::mutex> lock(mutex);
    while (!closing)
    {
      const auto generation = scans_started;
      lock.unlock();
      auto start  = Clock::now();
      int64_t now = CollectionTime();
      try
      {
        auto items = Scan();
        auto hash  = Hash(items);
        bool due   = sbom.transport && publication.Due(hash, start, options.resend);
        std::list<Channel<v1::SbomSnapshot>::Item> batch;
        size_t bytes = 0;
        if (due)
        {
          auto parts = Partition(items, context, diagnostics.instance_id, now, hash, options.bytes);
          for (auto &part : parts)
          {
            auto size = context_size + Embedded(part.ByteSizeLong());
            bytes += size;
            batch.push_back({std::move(part), size, start, generation});
          }
        }
        lock.lock();
        ++diagnostics.scans;
        diagnostics.inventory_hash = hash;
        if (due && !closing)
        {
          bool fits = !batch.empty() && sbom.pending + batch.size() <= options.slots &&
                      bytes + sbom.bytes <= options.capacity;
          if (fits)
          {
            diagnostics.last_collection_id = batch.front().event.collection_id();
            sbom.Admit(batch, bytes);
          }
          else
            sbom.counts.refused += std::max<size_t>(1, batch.size());
          publication.Record(hash, start, fits);
        }
      }
      catch (...)
      {
        if (!lock.owns_lock())
          lock.lock();
        ++diagnostics.scan_errors;
      }
      scans_finished = generation;
      changed.notify_all();
      if (!changed.wait_for(lock, options.refresh, [this] { return closing; }))
        ++scans_started;
    }
    scans_finished = scans_started;
    changed.notify_all();
  }

  template <class T>
  void Complete(Channel<T> &channel, const T &event, bool success)
  {
    const auto size =
        Embedded(event.ByteSizeLong()) + (std::is_same_v<T, v1::Finding> ? 0 : context_size);
    std::lock_guard<std::mutex> lock(mutex);
    if (abandoned)
      return;
    --channel.pending;
    channel.bytes -= size;
    ++(success ? channel.counts.accepted : channel.counts.lost);
    changed.notify_all();
  }

  template <class T>
  void Deliver(Channel<T> &channel, std::vector<T> batch, Time deadline, size_t attempt = 1)
  {
    auto backoff = options.initial;
    for (; !batch.empty() && attempt <= options.attempts && Clock::now() < deadline &&
           !channel.cancellation.stopped;
         ++attempt)
    {
      Reply reply;
      auto until = std::min(deadline, Clock::now() + options.timeout);
      try
      {
        if constexpr (std::is_same_v<T, v1::Finding>)
        {
          v1::ExportFindingsRequest request;
          *request.mutable_context() = context;
          for (const auto &e : batch)
            *request.add_findings() = e;
          if (request.ByteSizeLong() > options.bytes)
            reply.status = Status::Split;
          else
            reply = channel.transport->Send(request, until, channel.cancellation);
        }
        else
        {
          v1::PublishSbomRequest request;
          *request.mutable_context()  = context;
          *request.mutable_snapshot() = batch.front();
          reply = channel.transport->Send(request, until, channel.cancellation);
        }
        if (Clock::now() > deadline)
          break;
        if (reply.status == Status::Accepted)
        {
          std::set<std::string> ids;
          for (const auto &e : batch)
            ids.insert(e.event_id());
          auto policy = Validate(reply.partial, ids);
          batch.erase(std::remove_if(batch.begin(), batch.end(),
                                     [&](const T &e) {
                                       if (policy.retry.count(e.event_id()))
                                         return false;
                                       Complete(channel, e, !policy.failed.count(e.event_id()));
                                       return true;
                                     }),
                      batch.end());
          reply.delay = std::max(reply.delay, Ms(reply.partial.retry_after_ms()));
        }
      }
      catch (...)
      {
        break;
      }
      if (batch.empty() || attempt == options.attempts || reply.status == Status::Failed)
        break;
      if (reply.status == Status::Split && batch.size() == 1)
        break;
      thread_local std::mt19937 random(std::random_device{}());
      backoff     = std::min(backoff, options.backoff);
      auto jitter = Ms(std::uniform_int_distribution<int64_t>(0, backoff.count())(random));
      auto wait   = std::max(jitter, reply.delay);
      backoff *= 2;
      auto now = Clock::now();
      if (wait >= std::chrono::duration_cast<Ms>(deadline - now))
        break;
      std::unique_lock<std::mutex> lock(mutex);
      if (changed.wait_until(lock, now + wait, [&] { return abandoned; }))
        return;
      if (reply.status == Status::Split)
      {
        lock.unlock();
        auto middle = batch.begin() + batch.size() / 2;
        Deliver(channel, {batch.begin(), middle}, deadline, attempt + 1);
        Deliver(channel, {middle, batch.end()}, deadline, attempt + 1);
        return;
      }
    }
    for (auto &e : batch)
      Complete(channel, e, false);
  }

  template <class T>
  void Work(Channel<T> &channel)
  {
    std::unique_lock<std::mutex> lock(mutex);
    for (;;)
    {
      changed.wait(lock, [&] { return closing || !channel.queue.empty(); });
      if (channel.queue.empty())
        return;
      if constexpr (std::is_same_v<T, v1::Finding>)
      {
        changed.wait_until(lock, channel.queue.front().queued + options.flush, [&] {
          return closing || channel.queue.front().sequence <= flush_until ||
                 channel.queue.size() >= options.events ||
                 context_size + channel.bytes >= options.bytes;
        });
        if (channel.queue.empty())
          return;
      }
      channel.active = channel.queue.front().sequence;
      std::vector<T> batch;
      size_t bytes = context_size;
      while (!channel.queue.empty() && batch.size() < options.events)
      {
        auto &item = channel.queue.front();
        if (!batch.empty() && bytes + item.bytes > options.bytes)
          break;
        bytes += item.bytes;
        batch.push_back(std::move(item.event));
        bool boundary = item.boundary;
        channel.queue.pop_front();
        if (boundary)
          break;
        if constexpr (std::is_same_v<T, v1::SbomSnapshot>)
          break;
      }
      lock.unlock();
      Deliver(channel, std::move(batch), Clock::now() + options.elapsed);
      lock.lock();
      channel.active = 0;
      changed.notify_all();
    }
  }

  void Abandon()
  {
    if (abandoned)
      return;
    closing = abandoned = true;
    findings.cancellation.Stop();
    sbom.cancellation.Stop();
    findings.Abandon();
    sbom.Abandon();
    changed.notify_all();
  }

  bool Flush(Time until)
  {
    std::unique_lock<std::mutex> lock(mutex);
    const auto target = findings.counts.admitted;
    const auto scan   = scans_started;
    flush_until       = target;
    if (!findings.queue.empty())
      findings.queue.back().boundary = true;
    changed.notify_all();
    return changed.wait_until(lock, until, [&] {
      return abandoned || (findings.Passed(target) && scans_finished >= scan && sbom.Passed(scan));
    }) && !abandoned;
  }

  bool Shutdown(Time until)
  {
    std::unique_lock<std::mutex> lock(mutex);
    closing = true;
    changed.notify_all();
    // The list is fixed after Start. Wait without holding the state mutex so
    // workers can finish, including their thread-local destructors. Only the
    // join itself is serialized between concurrent shutdown callers.
    for (auto &worker : workers)
    {
      lock.unlock();
      auto status = worker.exited.wait_until(until);
      lock.lock();
      if (status != std::future_status::ready)
      {
        Abandon();
        return false;
      }
      if (worker.thread.joinable())
        worker.thread.join();
    }
    return true;
  }
};

Security::Security(const opentelemetry::sdk::resource::Resource &resource,
                   const opentelemetry::sdk::common::AttributeMap &scope,
                   const AttributePolicy &policy)
{
  try
  {
    if (!Enabled())
      return;
    state_ = std::make_shared<State>(Context(resource, scope, policy));
    state_->Start();
  }
  catch (...)
  {
    Shutdown(Ms(0));
    state_.reset();
    initial_.configuration_error = true;
  }
}

Security::~Security()
{
  Shutdown(Ms(1000));
}

void Security::Report(const Observation &o) noexcept
{
  if (!state_)
    return;
  try
  {
    state_->Report(o);
  }
  catch (...)
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    ++state_->diagnostics.invalid;
  }
}

Diagnostics Security::Inspect() const
{
  if (!state_)
    return initial_;
  std::lock_guard<std::mutex> lock(state_->mutex);
  auto result     = state_->diagnostics;
  result.findings = state_->findings.counts;
  result.sbom     = state_->sbom.counts;
  return result;
}

bool Security::Flush(Ms timeout) noexcept
{
  return !state_ || state_->Flush(Deadline(timeout));
}
bool Security::Shutdown(Ms timeout) noexcept
{
  return !state_ || state_->Shutdown(Deadline(timeout));
}
}  // namespace beacon::security
