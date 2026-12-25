/*
 * Copyright (C) 2006 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef __FDEVENT_H
#define __FDEVENT_H

#include <stddef.h>
#include <stdint.h>

#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <variant>
#include <vector>

#include <android-base/thread_annotations.h>
#include <android-base/threads.h>

#include "adb_unique_fd.h"
#include "safe_cxx.h"

// Events that may be observed
#define FDE_READ 0x0001
#define FDE_WRITE 0x0002
#define FDE_ERROR 0x0004
#define FDE_TIMEOUT 0x0008

struct fdevent;

typedef void (*fd_func)(int fd, unsigned events, void *userdata);
typedef void (*fd_func2)(struct fdevent* fde, unsigned events, void* userdata);

std::string dump_fde(const fdevent& fde);

// What an fdevent calls. The user data is an untyped pointer: whoever creates the fdevent promises
// that it stays valid until the fdevent is destroyed.
class ADB_OWNER FdeCallback {
  public:
    FdeCallback() = default;
    FdeCallback(const FdeCallback&) = delete;
    FdeCallback& operator=(const FdeCallback&) = delete;

    __unsafe void set(std::variant<fd_func, fd_func2> func, void* arg) {
        func_ = func;
        arg_ = arg;
    }
    // The callback may destroy |fde|, and this object with it.
    __unsafe void call(fdevent* fde, int fd, unsigned events) const {
        if (auto f = std::get_if<fd_func>(&func_)) {
            (*f)(fd, events, arg_);
        } else if (auto f = std::get_if<fd_func2>(&func_)) {
            (*f)(fde, events, arg_);
        }
    }

  private:
    std::variant<fd_func, fd_func2> func_;
    void* arg_ = nullptr;
};

struct fdevent final {
    fdevent() = default;
    fdevent(const fdevent&) = delete;
    fdevent& operator=(const fdevent&) = delete;

    uint64_t id = 0;

    unique_fd fd;

    uint16_t state = 0;
    std::optional<std::chrono::milliseconds> timeout;
    std::chrono::steady_clock::time_point last_active{};

    FdeCallback callback;
};

// An event that a poll returned. Names its fdevent by fd and id, not by address: an earlier handler
// may have destroyed it, and a new one may live at the same address.
struct fdevent_event {
    int fd = -1;
    uint64_t id = 0;
    unsigned events = 0;
    fdevent_event(const fdevent& fde, unsigned ev)
        : fd(fde.fd.get()), id(fde.id), events(ev) {}
};

// The functions waiting to run on the looper. The one part of an fdevent_context that other
// threads touch, so it has the lock.
class ADB_OWNER RunQueue {
  public:
    __unsafe RunQueue() : state_(new State()) {}
    __unsafe ~RunQueue() { delete state_; }
    RunQueue(const RunQueue&) = delete;
    RunQueue& operator=(const RunQueue&) = delete;

    // Trusted: a std::function may hold anything, including state its caller keeps using. As
    // before, whoever calls fdevent_run_on_looper answers for what the function captures.
    __unsafe void push(std::function<void()> fn);
    // The oldest function, or nullopt when there is none.
    __unsafe std::optional<std::function<void()>> pop();

  private:
    struct __unsafe State {
        std::mutex mutex;
        std::deque<std::function<void()>> queue GUARDED_BY(mutex);
    };
    State* state_ = nullptr;
};


struct fdevent_context {
  public:
    virtual ~fdevent_context() = default;

    // Allocate and initialize a new fdevent object.
    // Trusted: the result points into this context until Destroy, and |arg| must live as long.
    __unsafe fdevent* Create(unique_fd fd, std::variant<fd_func, fd_func2> func,
                             void* arg) ADB_LIFETIMEBOUND;

    // Deallocate an fdevent object, returning the file descriptor that was owned by it.
    // Note that this calls Set, which is a virtual method, so destructors that call this must be
    // final.
    // Trusted: every pointer to |fde| dangles afterwards.
    __unsafe unique_fd Destroy(fdevent* fde);

  protected:
    virtual void Register(fdevent*) = 0;
    virtual void Unregister(fdevent*) = 0;

  public:
    // Change which events should cause notifications.
    virtual void Set(fdevent* fde, unsigned events) = 0;
    void Add(fdevent* fde, unsigned events);
    void Del(fdevent* fde, unsigned events);

    // Set a timeout on an fdevent.
    // If no events are triggered by the timeout, an FDE_TIMEOUT will be generated.
    // Note timeouts are not defused automatically; if a timeout is set on an fdevent, it will
    // trigger repeatedly every |timeout| ms.
    void SetTimeout(fdevent* fde, std::optional<std::chrono::milliseconds> timeout);

  protected:
    // Calls the fdevent that |event| was for. False if it has been destroyed since. Trusted: the
    // callback may destroy its fdevent and change the map; nothing here is used after it returns.
    __unsafe bool Invoke(const fdevent_event& event);

    std::optional<std::chrono::milliseconds> CalculatePollDuration();
    void HandleEvents(const std::vector<fdevent_event>& events);

  private:
    // Run all pending functions enqueued via Run().
    void FlushRunQueue();

  public:
    // Loop until TerminateLoop is called, handling events.
    // Implementations should call FlushRunQueue on every iteration, and check the value of
    // terminate_loop_ to determine whether to stop.
    virtual void Loop() = 0;

    // Queue an operation to be run on the looper thread.
    void Run(std::function<void()> fn);

    // Test-only functionality:
    void TerminateLoop();
    virtual size_t InstalledCount() = 0;

    std::optional<uint64_t> looper_thread_id_ = std::nullopt;

  protected:
    // Interrupt the run loop.
    virtual void Interrupt() = 0;

    // Assert that the caller is executing in the context of the execution
    // thread that invoked Loop().
    void CheckLooperThread() const;

    std::atomic<bool> terminate_loop_ = false;

    std::map<int, fdevent> installed_fdevents_;

  private:
    uint64_t fdevent_id_ = 0;
    RunQueue run_queue_;
};

// Backwards compatibility shims that forward to the global fdevent_context.
// Trusted: an fdevent* comes from fdevent_create and is good until fdevent_release or
// fdevent_destroy, which the checker cannot follow through the global context.
__unsafe UncheckedPtr<fdevent> fdevent_create(int fd, fd_func func,
                                 void* arg);
__unsafe UncheckedPtr<fdevent> fdevent_create(int fd, fd_func2 func,
                                 void* arg);

__unsafe unique_fd fdevent_release(fdevent* fde);
__unsafe void fdevent_destroy(fdevent* fde);

__unsafe void fdevent_set(fdevent *fde, unsigned events);
__unsafe void fdevent_add(fdevent *fde, unsigned events);
__unsafe void fdevent_del(fdevent *fde, unsigned events);
__unsafe void fdevent_set_timeout(fdevent* fde, std::optional<std::chrono::milliseconds> timeout);
__unsafe void fdevent_loop();

// Queue an operation to run on the looper event thread.
__unsafe void fdevent_run_on_looper(std::function<void()> fn);

// The following functions are used only for tests.
__unsafe void fdevent_terminate_loop();
__unsafe size_t fdevent_installed_count();
__unsafe void fdevent_reset();

__unsafe UncheckedPtr<fdevent_context> fdevent_get_ambient();

// We use macro so _FILE_ and _FUNCTION_ get the proper value if the check fails.

// Assert that the caller is executing in the context of the execution
// thread that invoked Loop().
#define CHECK_LOOPER_THREAD()                     \
    if (fdevent_get_ambient()->looper_thread_id_) \
    CHECK_EQ(*fdevent_get_ambient()->looper_thread_id_, android::base::GetThreadId())

// Assert that the caller is NOT executing in the context of the execution
// thread that invoked Loop().
#define CHECK_NOT_LOOPER_THREAD()                 \
    if (fdevent_get_ambient()->looper_thread_id_) \
    CHECK_NE(*fdevent_get_ambient()->looper_thread_id_, android::base::GetThreadId())

#endif
