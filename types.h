/*
 * Copyright (C) 2018 The Android Open Source Project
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

#pragma once

#include <string.h>

#include <algorithm>
#include <memory>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include <android-base/logging.h>

#include "fdevent/fdevent.h"
#include "safe_cxx.h"
#include "sysdeps/uio.h"

// Copies all of |from| to the start of |to|, which must have room for it.
__unsafe inline void copy_bytes(std::span<char> to, std::span<const char> from) {
    CHECK_LE(from.size(), to.size());
    if (!from.empty()) memcpy(to.data(), from.data(), from.size());
}

// Essentially std::vector<char>, except without zero initialization or reallocation.
// Features a position attribute to allow sequential read/writes for copying between Blocks.
struct Block {
    using iterator = char*;

    Block() = default;

    explicit Block(size_t size) { allocate(size); }

    explicit Block(const std::string& s) : Block(s.begin(), s.end()) {}

    // Trusted: the iterators must be a range, as for any container's range constructor.
    template <typename Iterator>
    __unsafe Block(Iterator begin, Iterator end) : Block(static_cast<size_t>(end - begin)) {
        std::copy(begin, end, data_.get());
    }

    Block(const Block& copy) = delete;
    // A moved-from Block has no data_, which is what makes it empty: size(), capacity() and
    // position() read 0 without it.
    Block(Block&& move) noexcept = default;

    Block& operator=(const Block& copy) = delete;
    Block& operator=(Block&& move) noexcept = default;

    ~Block() = default;

    void resize(size_t new_size) {
        if (!data_) {
            allocate(new_size);
        } else {
            CHECK_GE(capacity_, new_size);
            size_ = new_size;
        }
    }

    template <typename InputIt>
    __unsafe void assign(InputIt begin, InputIt end) {
        clear();
        allocate(end - begin);
        std::copy(begin, end, data_.get());
    }

    // A copy of |bytes|.
    void assign(std::span<const char> bytes) {
        clear();
        allocate(bytes.size());
        copy_bytes(this->bytes(), bytes);
    }

    void clear() {
        data_ = nullptr;
        capacity_ = 0;
        size_ = 0;
        position_ = 0;
    }

    bool is_full() const { return remaining() == 0; }

    size_t remaining() const { return size() - position(); }

    // Trusted: the size is at most what is left in each block, and position_ <= size_ in both.
    __unsafe size_t fillFrom(Block& from) {
        size_t size = std::min(remaining(), from.remaining());
        if (data_ && from.data_) {
            memcpy(data_.get() + position_, from.data_.get() + from.position_, size);
            position_ += size;
            from.position_ += size;
        }
        return size;
    }

    // Drops the first |len| bytes and moves the rest to the front.
    __unsafe void drop_front(size_t len) {
        CHECK_LE(len, size());
        if (data_) {
            memmove(data_.get(), data_.get() + len, size_ - len);
            size_ -= len;
        }
    }

    void rewind() { position_ = 0; }
    size_t position() const { return data_ ? position_ : 0; }

    size_t capacity() const { return data_ ? capacity_ : 0; }
    size_t size() const { return data_ ? size_ : 0; }
    bool empty() const { return size() == 0; }

    // The contents. Checked code uses these: a span knows its size, data() does not.
    __unsafe std::span<char> bytes() ADB_LIFETIMEBOUND { return {data_.get(), size()}; }
    __unsafe std::span<const char> bytes() const ADB_LIFETIMEBOUND { return {data_.get(), size()}; }

    __unsafe char* data() ADB_LIFETIMEBOUND { return data_.get(); }
    __unsafe const char* data() const ADB_LIFETIMEBOUND { return data_.get(); }

#ifndef __SAFE_CXX__
    // Not for checked code: raw iterators, and with them the checker refuses to put a Block in a
    // container.
    __unsafe char* begin() ADB_LIFETIMEBOUND { return data_.get(); }
    __unsafe const char* begin() const ADB_LIFETIMEBOUND { return data_.get(); }

    __unsafe char* end() ADB_LIFETIMEBOUND { return data_.get() + size(); }
    __unsafe const char* end() const ADB_LIFETIMEBOUND { return data_.get() + size(); }

#endif

    __unsafe char& operator[](size_t idx) ADB_LIFETIMEBOUND { return data_.get()[checked(idx)]; }
    __unsafe const char& operator[](size_t idx) const ADB_LIFETIMEBOUND {
        return data_.get()[checked(idx)];
    }

    __unsafe bool operator==(const Block& rhs) const {
        return size() == rhs.size() && (empty() || memcmp(data(), rhs.data(), size()) == 0);
    }

  private:
    // Checked callers rely on operator[] not reading past the end, so it stops the program.
    __unsafe size_t checked(size_t idx) const {
        if (idx >= size()) __builtin_trap();
        return idx;
    }

    __unsafe void allocate(size_t size) {
        CHECK(data_ == nullptr);
        if (size != 0) {
            // This isn't std::make_unique because that's equivalent to `new char[size]()`, which
            // value-initializes the array instead of leaving it uninitialized. As an optimization,
            // call new without parentheses to avoid this costly initialization.
            data_.reset(new char[size]);
            capacity_ = size;
            size_ = size;
            position_ = 0;
        }
    }

    std::unique_ptr<char[]> ADB_NULLABLE data_;
    size_t capacity_ = 0;
    size_t size_ = 0;
    size_t position_ = 0;
};

struct amessage {
    uint32_t command = 0;     /* command identifier constant      */
    uint32_t arg0 = 0;        /* first argument                   */
    uint32_t arg1 = 0;        /* second argument                  */
    uint32_t data_length = 0; /* length of payload (0 is allowed) */
    uint32_t data_check = 0;  /* checksum of data payload         */
    uint32_t magic = 0;       /* command ^ 0xffffffff             */
};

// The header as it goes over the wire: the bytes of the struct, little-endian on every host adb has.
__unsafe inline std::span<char> message_bytes(amessage& msg ADB_LIFETIMEBOUND) {
    return {reinterpret_cast<char*>(&msg), sizeof(msg)};
}
__unsafe inline std::span<const char> message_bytes(const amessage& msg ADB_LIFETIMEBOUND) {
    return {reinterpret_cast<const char*>(&msg), sizeof(msg)};
}

struct apacket {
    using payload_type = Block;
    amessage msg;
    payload_type payload;
};

struct IOVector {
    using value_type = char;
    using block_type = Block;
    using size_type = size_t;

    IOVector() = default;

    explicit IOVector(block_type&& block) { append(std::move(block)); }

    IOVector(const IOVector& copy) = delete;
    // A moved-from IOVector has an empty chain_, which is what makes it empty: the counters below
    // mean nothing without it, and append() starts them over.
    IOVector(IOVector&& move) noexcept = default;

    IOVector& operator=(const IOVector& copy) = delete;
    IOVector& operator=(IOVector&& move) noexcept = default;

    // The unread bytes of the first block; empty when there is none.
    std::span<const char> front() const ADB_LIFETIMEBOUND {
        if (start_index_ >= chain_.size()) {
            return {};
        }

        return block_bytes(start_index_);
    }

    __unsafe const value_type* front_data() const ADB_LIFETIMEBOUND { return front().data(); }

    size_type front_size() const { return front().size(); }

    size_type size() const { return chain_.empty() ? 0 : chain_length_ - begin_offset_; }
    bool empty() const { return size() == 0; }

    // Return the last block so the caller can still reuse its allocated capacity
    // or it can be simply ignored.
    block_type clear();

    void drop_front(size_type len);

    // Split the first |len| bytes out of this chain into its own.
    IOVector take_front(size_type len);

    // Add a nonempty block to the chain.
    void append(block_type&& block) {
        if (block.size() == 0) {
            return;
        }
        if (chain_.empty()) {
            chain_length_ = 0;
            begin_offset_ = 0;
            start_index_ = 0;
        }
        chain_length_ += block.size();
        chain_.push_back(std::move(block));
    }

    void trim_front();

  private:
    __unsafe void trim_chain_front();

    // Drop the front block from the chain, and update chain_length_ appropriately.
    void pop_front_block();

    // The bytes of chain_[i] that have not been dropped.
    std::span<const char> block_bytes(size_t i) const ADB_LIFETIMEBOUND {
        std::span<const char> bytes = chain_[i].bytes();
        return i == start_index_ ? bytes.subspan(begin_offset_) : bytes;
    }

    // Trusted: CollectionType is any resizable array of char, and the caller has sized it.
    template <typename CollectionType>
    __unsafe static void copy_to(CollectionType& out, size_t offset, std::span<const char> from) {
        CHECK_LE(offset + from.size(), out.size());
        if (!from.empty()) memcpy(&out[offset], from.data(), from.size());
    }

  public:
    // Copy all of the blocks into a single block.
    template <typename CollectionType = block_type>
    CollectionType coalesce() const& {
        CollectionType result;
        if (size() == 0) {
            return result;
        }

        result.resize(size());

        size_t offset = 0;
        for (size_t i = start_index_; i < chain_.size(); ++i) {
            copy_to(result, offset, block_bytes(i));
            offset += block_bytes(i).size();
        }

        return result;
    }

    block_type coalesce() &&;

    // Trusted: hands |f| a pointer and a length that is valid for the call.
    template <typename FunctionType>
    __unsafe auto coalesced(FunctionType&& f) const {
        if (chain_.size() == start_index_ + 1) {
            // If we only have one block, we can use it directly.
            return f(front().data(), size());
        } else {
            // Otherwise, copy to a single block.
            auto data = coalesce();
            return f(data.data(), data.size());
        }
    }

    // Writes all of the blocks with one writev(2); returns what it returns.
    __unsafe ssize_t write_to(borrowed_fd fd) const;

#ifndef __SAFE_CXX__
    // Get a list of iovecs that can be used to write out all of the blocks. Not for checked code:
    // each iovec is a raw pointer into this chain.
    std::vector<adb_iovec> iovecs() const {
        std::vector<adb_iovec> result;
        result.reserve(chain_.size() - start_index_);
        for (size_t i = start_index_; size() != 0 && i < chain_.size(); ++i) {
            const std::span<const char> bytes = block_bytes(i);
            adb_iovec iov;
            iov.iov_base = const_cast<char*>(bytes.data());
            iov.iov_len = bytes.size();
            result.emplace_back(iov);
        }
        return result;
    }
#endif

  private:
    // Total length of all of the blocks in the chain.
    size_t chain_length_ = 0;

    size_t begin_offset_ = 0;
    size_t start_index_ = 0;
    std::vector<block_type> chain_;
};

// An implementation of weak pointers tied to the fdevent run loop.
//
// This allows for code to submit a request for an object, and upon receiving
// a response, know whether the object is still alive, or has been destroyed
// because of other reasons. We keep a list of living weak_ptrs in each object,
// and clear the weak_ptrs when the object is destroyed. This is safe, because
// we require that both the destructor of the referent and the get method on
// the weak_ptr are executed on the main thread.
//
// Trusted: an object and its weak_ptrs point at each other, which no checked class may do.
template <typename T>
struct ADB_OWNER enable_weak_from_this;

template <typename T>
struct ADB_OWNER weak_ptr {
    weak_ptr() = default;
    __unsafe explicit weak_ptr(T* ptr) { reset(ptr); }
    __unsafe weak_ptr(const weak_ptr& copy) { reset(copy.get()); }

    __unsafe weak_ptr(weak_ptr&& move) {
        reset(move.get());
        move.reset();
    }

    __unsafe ~weak_ptr() { reset(); }

    __unsafe weak_ptr& operator=(const weak_ptr& copy) {
        if (&copy == this) {
            return *this;
        }

        reset(copy.get());
        return *this;
    }

    __unsafe weak_ptr& operator=(weak_ptr&& move) {
        if (&move == this) {
            return *this;
        }

        reset(move.get());
        move.reset();
        return *this;
    }

    __unsafe T* get() const ADB_LIFETIMEBOUND {
        CHECK_LOOPER_THREAD();
        return ptr_;
    }

    __unsafe void reset(T* ptr = nullptr) {
        CHECK_LOOPER_THREAD();

        if (ptr == ptr_) {
            return;
        }

        if (ptr_) {
            std::erase_if(ptr_->weak_ptrs_, [this](const auto& weak) { return weak.get() == this; });
        }

        ptr_ = ptr;
        if (ptr_) {
            ptr_->weak_ptrs_.push_back(this);
        }
    }

  private:
    friend struct enable_weak_from_this<T>;
    T* ptr_ = nullptr;
};

template <typename T>
struct ADB_OWNER enable_weak_from_this {
    enable_weak_from_this() = default;
    enable_weak_from_this(const enable_weak_from_this&) = delete;
    enable_weak_from_this& operator=(const enable_weak_from_this&) = delete;

    __unsafe ~enable_weak_from_this() {
        if (!weak_ptrs_.empty()) {
            CHECK_LOOPER_THREAD();
            for (auto& weak : weak_ptrs_) {
                weak->ptr_ = nullptr;
            }
            weak_ptrs_.clear();
        }
    }

    __unsafe ::weak_ptr<T> weak() ADB_LIFETIMEBOUND { return ::weak_ptr<T>(static_cast<T*>(this)); }

    __unsafe void schedule_deletion() {
        fdevent_run_on_looper([this]() { delete static_cast<T*>(this); });
    }

  private:
    friend struct ::weak_ptr<T>;
    std::vector<UncheckedPtr<::weak_ptr<T>>> weak_ptrs_;
};
