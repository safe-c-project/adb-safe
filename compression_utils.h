/*
 * Copyright (C) 2020 The Android Open Source Project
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

#include <algorithm>
#include <memory>
#include <span>
#include <string>

#include <android-base/logging.h>

#include <brotli/decode.h>
#include <brotli/encode.h>
#include <lz4frame.h>
#include <zstd.h>

#include "safe_cxx.h"
#include "types.h"

enum class DecodeResult {
    Error,
    Done,
    NeedInput,
    MoreOutput,
};

enum class EncodeResult {
    Error,
    Done,
    NeedInput,
    MoreOutput,
};

// How far one call into a compression library got.
struct CodecStep {
    size_t result = 0;  // what the library returned
    size_t consumed = 0;
    size_t produced = 0;
};

// The caller's output buffer. Trusted: it must outlive the decoder it is given to, as must the
// decoder the spans that Decode hands out, which are parts of the buffer.
class ADB_OWNER OutputBuffer {
  public:
    __unsafe explicit OutputBuffer(std::span<char> bytes)
        : data_(bytes.data()), size_(bytes.size()) {}
    OutputBuffer(const OutputBuffer&) = delete;
    OutputBuffer& operator=(const OutputBuffer&) = delete;

    __unsafe std::span<char> bytes() ADB_LIFETIMEBOUND { return {data_.get(), size_}; }
    // *output = the first |len| bytes.
    __unsafe void set_front(std::span<char>* output, size_t len) { *output = bytes().first(len); }

  private:
    UncheckedPtr<char> data_;
    size_t size_ = 0;
};

struct Decoder {
    void Append(Block&& block) { input_buffer_.append(std::move(block)); }
    bool Finish() {
        bool old = std::exchange(finished_, true);
        if (old) {
            LOG(FATAL) << "Decoder::Finish called while already finished?";
            return false;
        }
        return true;
    }

    virtual DecodeResult Decode(std::span<char>* output) = 0;

  protected:
    __unsafe explicit Decoder(std::span<char> output_buffer) : output_buffer_(output_buffer) {}
    ~Decoder() = default;

    bool finished_ = false;
    IOVector input_buffer_;
    OutputBuffer output_buffer_;
};

struct Encoder {
    void Append(Block input) { input_buffer_.append(std::move(input)); }
    bool Finish() {
        bool old = std::exchange(finished_, true);
        if (old) {
            LOG(FATAL) << "Decoder::Finish called while already finished?";
            return false;
        }
        return true;
    }

    virtual EncodeResult Encode(Block* output) = 0;

  protected:
    explicit Encoder(size_t output_block_size) : output_block_size_(output_block_size) {}
    ~Encoder() = default;

    const size_t output_block_size_ = 0;
    bool finished_ = false;
    IOVector input_buffer_;
};

// Moves bytes from the front of |input| into |output| until one of them runs out, and returns how
// many.
inline size_t copy_front(IOVector& input, std::span<char> output) {
    size_t copied = 0;
    while (copied < output.size() && !input.empty()) {
        const std::span<const char> front = input.front();
        const size_t len = std::min(output.size() - copied, front.size());
        copy_bytes(output.subspan(copied), front.first(len));
        copied += len;
        input.drop_front(len);
    }
    return copied;
}

struct NullDecoder final : public Decoder {
    __unsafe explicit NullDecoder(std::span<char> output_buffer)
        : Decoder(output_buffer) {}

    DecodeResult Decode(std::span<char>* output) final {
        const size_t copied = copy_front(input_buffer_, output_buffer_.bytes());
        output_buffer_.set_front(output, copied);
        if (input_buffer_.empty()) {
            return finished_ ? DecodeResult::Done : DecodeResult::NeedInput;
        }
        return DecodeResult::MoreOutput;
    }
};

struct NullEncoder final : public Encoder {
    explicit NullEncoder(size_t output_block_size) : Encoder(output_block_size) {}

    EncodeResult Encode(Block* output) final {
        output->clear();
        output->resize(output_block_size_);
        const size_t copied = copy_front(input_buffer_, output->bytes());
        output->resize(copied);

        if (input_buffer_.empty()) {
            return finished_ ? EncodeResult::Done : EncodeResult::NeedInput;
        }
        return EncodeResult::MoreOutput;
    }
};

struct BrotliDecoder final : public Decoder {
    __unsafe explicit BrotliDecoder(std::span<char> output_buffer)
        : Decoder(output_buffer),
          decoder_(BrotliDecoderCreateInstance(nullptr, nullptr, nullptr),
                   BrotliDecoderDestroyInstance) {}

    DecodeResult Decode(std::span<char>* output) final {
        const CodecStep step = Step(decoder_.get(), input_buffer_.front(), output_buffer_.bytes());
        input_buffer_.drop_front(step.consumed);
        output_buffer_.set_front(output, step.produced);

        switch (static_cast<BrotliDecoderResult>(step.result)) {
            case BROTLI_DECODER_RESULT_SUCCESS:
                // We need to wait for ID_DONE from the other end.
                return finished_ ? DecodeResult::Done : DecodeResult::NeedInput;
            case BROTLI_DECODER_RESULT_ERROR:
                return DecodeResult::Error;
            case BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT:
                // Brotli guarantees as one of its invariants that if it returns NEEDS_MORE_INPUT,
                // it will consume the entire input buffer passed in, so we don't have to worry
                // about bytes left over in the front block with more input remaining.
                if (finished_) {
                    // No more input will be appended: the stream was truncated.
                    if (input_buffer_.empty()) {
                        LOG(ERROR) << "Brotli stream ended early";
                        return DecodeResult::Error;
                    }
                    return DecodeResult::MoreOutput;
                }
                return DecodeResult::NeedInput;
            case BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT:
                return DecodeResult::MoreOutput;
        }
        return DecodeResult::Error;
    }

  private:
    __unsafe static CodecStep Step(BrotliDecoderState* state, std::span<const char> in,
                                    std::span<char> out) {
        size_t available_in = in.size();
        const uint8_t* next_in = reinterpret_cast<const uint8_t*>(in.data());
        size_t available_out = out.size();
        uint8_t* next_out = reinterpret_cast<uint8_t*>(out.data());
        BrotliDecoderResult r = BrotliDecoderDecompressStream(
                state, &available_in, &next_in, &available_out, &next_out, nullptr);
        return {static_cast<size_t>(r), in.size() - available_in, out.size() - available_out};
    }

    std::unique_ptr<BrotliDecoderState, void (*)(BrotliDecoderState*)> decoder_;
};

struct BrotliEncoder final : public Encoder {
    __unsafe explicit BrotliEncoder(size_t output_block_size)
        : Encoder(output_block_size),
          output_block_(output_block_size_),
          output_bytes_left_(output_block_size_),
          encoder_(BrotliEncoderCreateInstance(nullptr, nullptr, nullptr),
                   BrotliEncoderDestroyInstance) {
        BrotliEncoderSetParameter(encoder_.get(), BROTLI_PARAM_QUALITY, 1);
    }

    EncodeResult Encode(Block* output) final {
        output->clear();

        while (true) {
            const CodecStep step =
                    Step(encoder_.get(), finished_, input_buffer_.front(),
                         output_block_.bytes().subspan(output_block_size_ - output_bytes_left_));
            if (!step.result) {
                return EncodeResult::Error;
            }

            input_buffer_.drop_front(step.consumed);
            output_bytes_left_ -= step.produced;

            if (IsFinished()) {
                output_block_.resize(output_block_size_ - output_bytes_left_);
                *output = std::move(output_block_);
                return EncodeResult::Done;
            } else if (output_bytes_left_ == 0) {
                *output = std::move(output_block_);
                output_block_.resize(output_block_size_);
                output_bytes_left_ = output_block_size_;
                return EncodeResult::MoreOutput;
            } else if (input_buffer_.empty()) {
                return EncodeResult::NeedInput;
            }
        }
    }

  private:
    __unsafe static CodecStep Step(BrotliEncoderState* state, bool finish, std::span<const char> in,
                                    std::span<char> out) {
        size_t available_in = in.size();
        const uint8_t* next_in = reinterpret_cast<const uint8_t*>(in.data());
        size_t available_out = out.size();
        uint8_t* next_out = reinterpret_cast<uint8_t*>(out.data());
        bool ok = BrotliEncoderCompressStream(
                state, finish ? BROTLI_OPERATION_FINISH : BROTLI_OPERATION_PROCESS,
                &available_in, &next_in, &available_out, &next_out, nullptr);
        return {ok, in.size() - available_in, out.size() - available_out};
    }
    __unsafe bool IsFinished() const { return BrotliEncoderIsFinished(encoder_.get()); }

    Block output_block_;
    size_t output_bytes_left_ = 0;
    std::unique_ptr<BrotliEncoderState, void (*)(BrotliEncoderState*)> encoder_;
};

__unsafe inline std::string lz4_error(size_t rc) {
    return LZ4F_getErrorName(rc);
}
__unsafe inline bool lz4_failed(size_t rc) {
    return LZ4F_isError(rc);
}

struct LZ4Decoder final : public Decoder {
    __unsafe explicit LZ4Decoder(std::span<char> output_buffer)
        : Decoder(output_buffer), decoder_(nullptr, nullptr) {
        LZ4F_dctx* dctx;
        if (LZ4F_createDecompressionContext(&dctx, LZ4F_VERSION) != 0) {
            LOG(FATAL) << "failed to initialize LZ4 decompression context";
        }
        decoder_ = std::unique_ptr<LZ4F_dctx, decltype(&LZ4F_freeDecompressionContext)>(
                dctx, LZ4F_freeDecompressionContext);
    }

    DecodeResult Decode(std::span<char>* output) final {
        const CodecStep step = Step(decoder_.get(), input_buffer_.front(), output_buffer_.bytes());
        if (lz4_failed(step.result)) {
            LOG(ERROR) << "LZ4F_decompress failed: " << lz4_error(step.result);
            return DecodeResult::Error;
        }

        input_buffer_.drop_front(step.consumed);

        if (step.result == 0) {
            if (!input_buffer_.empty()) {
                LOG(ERROR) << "LZ4 stream hit end before reading all data";
                return DecodeResult::Error;
            }
            lz4_done_ = true;
        }

        output_buffer_.set_front(output, step.produced);

        if (finished_) {
            // With no input left, a frame that is not done and gives no output never will.
            if (input_buffer_.empty() && !lz4_done_ && step.produced == 0) {
                LOG(ERROR) << "LZ4 stream ended early";
                return DecodeResult::Error;
            }
            return input_buffer_.empty() && lz4_done_ ? DecodeResult::Done
                                                      : DecodeResult::MoreOutput;
        }

        return DecodeResult::NeedInput;
    }

  private:
    __unsafe static CodecStep Step(LZ4F_dctx* state, std::span<const char> in,
                                    std::span<char> out) {
        size_t available_in = in.size();
        size_t available_out = out.size();
        size_t rc = LZ4F_decompress(state, out.data(), &available_out, in.data(),
                                    &available_in, nullptr);
        return {rc, available_in, available_out};
    }

    bool lz4_done_ = false;
    std::unique_ptr<LZ4F_dctx, LZ4F_errorCode_t (*)(LZ4F_dctx*)> decoder_;
};

struct LZ4Encoder final : public Encoder {
    __unsafe explicit LZ4Encoder(size_t output_block_size)
        : Encoder(output_block_size), encoder_(nullptr, nullptr) {
        LZ4F_cctx* cctx;
        if (LZ4F_createCompressionContext(&cctx, LZ4F_VERSION) != 0) {
            LOG(FATAL) << "failed to initialize LZ4 compression context";
        }
        encoder_ = std::unique_ptr<LZ4F_cctx, decltype(&LZ4F_freeCompressionContext)>(
                cctx, LZ4F_freeCompressionContext);
        Block header(LZ4F_HEADER_SIZE_MAX);
        size_t rc = LZ4F_compressBegin(encoder_.get(), header.data(), header.size(), nullptr);
        if (LZ4F_isError(rc)) {
            LOG(FATAL) << "LZ4F_compressBegin failed: " << LZ4F_getErrorName(rc);
        }
        header.resize(rc);
        output_buffer_.append(std::move(header));
    }

    // As an optimization, only emit a block if we have an entire output block ready, or we're done.
    bool OutputReady() const {
        return output_buffer_.size() >= output_block_size_ || lz4_finalized_;
    }

    // TODO: Switch the output type to IOVector to remove a copy?
    EncodeResult Encode(Block* output) final {
        size_t available_in = input_buffer_.front_size();

        // LZ4 makes no guarantees about being able to recover from trying to compress with an
        // insufficiently large output buffer. LZ4F_compressBound tells us how much buffer we
        // need to compress a given number of bytes, but the smallest value seems to be bigger
        // than SYNC_DATA_MAX, so we need to buffer ourselves.

        // Input size chosen to be a local maximum for LZ4F_compressBound (i.e. the block size).
        constexpr size_t max_input_size = 65536;
        const size_t encode_block_size = CompressBound(max_input_size);

        if (available_in != 0) {
            if (lz4_finalized_) {
                LOG(ERROR) << "LZ4Encoder received data after Finish?";
                return EncodeResult::Error;
            }

            available_in = std::min(available_in, max_input_size);

            Block encode_block(encode_block_size);
            const size_t rc =
                    Update(encoder_.get(), input_buffer_.front().first(available_in), encode_block.bytes());
            if (lz4_failed(rc)) {
                LOG(ERROR) << "LZ4F_compressUpdate failed: " << lz4_error(rc);
                return EncodeResult::Error;
            }

            input_buffer_.drop_front(available_in);

            encode_block.resize(rc);
            output_buffer_.append(std::move(encode_block));
        }

        if (finished_ && !lz4_finalized_) {
            lz4_finalized_ = true;

            Block final_block(encode_block_size + 4);
            const size_t rc = End(encoder_.get(), final_block.bytes());
            if (lz4_failed(rc)) {
                LOG(ERROR) << "LZ4F_compressEnd failed: " << lz4_error(rc);
                return EncodeResult::Error;
            }

            final_block.resize(rc);
            output_buffer_.append(std::move(final_block));
        }

        if (OutputReady()) {
            size_t len = std::min(output_block_size_, output_buffer_.size());
            *output = output_buffer_.take_front(len).coalesce();
        } else {
            output->clear();
        }

        if (lz4_finalized_ && output_buffer_.empty()) {
            return EncodeResult::Done;
        } else if (OutputReady()) {
            return EncodeResult::MoreOutput;
        }
        return EncodeResult::NeedInput;
    }

  private:
    __unsafe static size_t CompressBound(size_t size) { return LZ4F_compressBound(size, nullptr); }
    __unsafe static size_t Update(LZ4F_cctx* state, std::span<const char> in,
                                  std::span<char> out) {
        return LZ4F_compressUpdate(state, out.data(), out.size(), in.data(), in.size(),
                                   nullptr);
    }
    __unsafe static size_t End(LZ4F_cctx* state, std::span<char> out) {
        return LZ4F_compressEnd(state, out.data(), out.size(), nullptr);
    }

    bool lz4_finalized_ = false;
    std::unique_ptr<LZ4F_cctx, LZ4F_errorCode_t (*)(LZ4F_cctx*)> encoder_;
    IOVector output_buffer_;
};

__unsafe inline std::string zstd_error(size_t rc) {
    return ZSTD_getErrorName(rc);
}
__unsafe inline bool zstd_failed(size_t rc) {
    return ZSTD_isError(rc);
}

struct ZstdDecoder final : public Decoder {
    __unsafe explicit ZstdDecoder(std::span<char> output_buffer)
        : Decoder(output_buffer), decoder_(ZSTD_createDStream(), ZSTD_freeDStream) {
        if (!decoder_) {
            LOG(FATAL) << "failed to initialize Zstd decompression context";
        }
    }

    DecodeResult Decode(std::span<char>* output) final {
        const CodecStep step = Step(decoder_.get(), input_buffer_.front(), output_buffer_.bytes());
        const size_t rc = step.result;
        if (zstd_failed(rc)) {
            LOG(ERROR) << "ZSTD_decompressStream failed: " << zstd_error(rc);
            return DecodeResult::Error;
        }

        input_buffer_.drop_front(step.consumed);
        if (rc == 0) {
            if (!input_buffer_.empty()) {
                LOG(ERROR) << "Zstd stream hit end before reading all data";
                return DecodeResult::Error;
            }
            zstd_done_ = true;
        }

        output_buffer_.set_front(output, step.produced);

        if (finished_) {
            return input_buffer_.empty() && zstd_done_ ? DecodeResult::Done
                                                       : DecodeResult::MoreOutput;
        }
        return DecodeResult::NeedInput;
    }

  private:
    __unsafe static CodecStep Step(ZSTD_DStream* state, std::span<const char> in_bytes,
                                    std::span<char> out_bytes) {
        ZSTD_inBuffer in{in_bytes.data(), in_bytes.size(), 0};
        ZSTD_outBuffer out{out_bytes.data(), out_bytes.size(), 0};
        size_t rc = ZSTD_decompressStream(state, &out, &in);
        return {rc, in.pos, out.pos};
    }

    bool zstd_done_ = false;
    std::unique_ptr<ZSTD_DStream, size_t (*)(ZSTD_DStream*)> decoder_;
};

struct ZstdEncoder final : public Encoder {
    __unsafe explicit ZstdEncoder(size_t output_block_size)
        : Encoder(output_block_size), encoder_(ZSTD_createCStream(), ZSTD_freeCStream) {
        if (!encoder_) {
            LOG(FATAL) << "failed to initialize Zstd compression context";
        }
        ZSTD_CCtx_setParameter(encoder_.get(), ZSTD_c_compressionLevel, 1);
    }

    EncodeResult Encode(Block* output) final {
        output->resize(output_block_size_);

        const CodecStep step =
                Step(encoder_.get(), finished_, input_buffer_.front(), output->bytes());
        const size_t rc = step.result;
        if (zstd_failed(rc)) {
            LOG(ERROR) << "ZSTD_compressStream2 failed: " << zstd_error(rc);
            return EncodeResult::Error;
        }

        input_buffer_.drop_front(step.consumed);
        output->resize(step.produced);

        if (rc == 0) {
            // Zstd finished flushing its data.
            if (finished_) {
                if (!input_buffer_.empty()) {
                    LOG(ERROR) << "ZSTD_compressStream2 finished early";
                    return EncodeResult::Error;
                }
                return EncodeResult::Done;
            } else {
                return input_buffer_.empty() ? EncodeResult::NeedInput : EncodeResult::MoreOutput;
            }
        } else {
            return EncodeResult::MoreOutput;
        }
    }

  private:
    __unsafe static CodecStep Step(ZSTD_CStream* state, bool finish, std::span<const char> in_bytes,
                                    std::span<char> out_bytes) {
        ZSTD_inBuffer in{in_bytes.data(), in_bytes.size(), 0};
        ZSTD_outBuffer out{out_bytes.data(), out_bytes.size(), 0};
        size_t rc = ZSTD_compressStream2(state, &out, &in,
                                         finish ? ZSTD_e_end : ZSTD_e_continue);
        return {rc, in.pos, out.pos};
    }

    std::unique_ptr<ZSTD_CStream, size_t (*)(ZSTD_CStream*)> encoder_;
};
