// Minimal C++ implementation of the qdrant-sec v2 canonical encoding (design doc §2.1).
//
//   message    := domain_tag field*
//   domain_tag := u32be(len) || utf8(domain)
//   u8 / u16be / u32be / u64be, bool := 0x00 | 0x01
//   bytes/str  := u32be(len) || raw
//   list<T>    := u32be(count) || T*
//   digest32   := 32 raw bytes
//   f64        := IEEE754 big-endian bits, NaN/Inf rejected
//
// The reader is strict: truncation, oversized lengths, invalid bools, non-finite floats and
// trailing bytes are decode errors. All lengths are checked before allocation.
#pragma once

#include <cmath>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "sha256.hpp"

namespace qsec {

struct DecodeError : public std::runtime_error {
    explicit DecodeError(const char* what) : std::runtime_error(what) {}
};

class CanonicalWriter {
  public:
    explicit CanonicalWriter(const std::string& domain) { str(domain); }

    CanonicalWriter& u8(uint8_t v) {
        buf_.push_back(static_cast<char>(v));
        return *this;
    }
    CanonicalWriter& u16(uint16_t v) {
        u8(static_cast<uint8_t>(v >> 8));
        return u8(static_cast<uint8_t>(v));
    }
    CanonicalWriter& u32(uint32_t v) {
        for (int i = 3; i >= 0; i--)
            u8(static_cast<uint8_t>(v >> (8 * i)));
        return *this;
    }
    CanonicalWriter& u64(uint64_t v) {
        for (int i = 7; i >= 0; i--)
            u8(static_cast<uint8_t>(v >> (8 * i)));
        return *this;
    }
    CanonicalWriter& boolean(bool v) { return u8(v ? 1 : 0); }
    CanonicalWriter& bytes(const std::string& v) {
        if (v.size() > 0xFFFFFFFFull)
            throw std::length_error("canonical field too large");
        u32(static_cast<uint32_t>(v.size()));
        buf_.append(v);
        return *this;
    }
    CanonicalWriter& str(const std::string& v) { return bytes(v); }
    CanonicalWriter& digest(const Digest32& d) {
        buf_.append(reinterpret_cast<const char*>(d.data()), d.size());
        return *this;
    }
    CanonicalWriter& f64(double v) {
        if (!std::isfinite(v))
            throw std::domain_error("non-finite float");
        uint64_t bits;
        static_assert(sizeof(bits) == sizeof(v), "f64 size");
        std::memcpy(&bits, &v, sizeof(bits));
        return u64(bits);
    }

    const std::string& data() const { return buf_; }
    std::string take() { return std::move(buf_); }

  private:
    std::string buf_;
};

class CanonicalReader {
  public:
    CanonicalReader(const std::string& buf, const std::string& domain) : buf_(buf), pos_(0) {
        std::string got = bytes(domain.size());
        if (got != domain)
            throw DecodeError("domain mismatch");
    }

    uint8_t u8() {
        need(1);
        return static_cast<uint8_t>(buf_[pos_++]);
    }
    uint16_t u16() {
        uint16_t hi = u8();
        uint16_t lo = u8();
        return static_cast<uint16_t>((hi << 8) | lo);
    }
    uint32_t u32() {
        need(4);
        uint32_t v = 0;
        for (int i = 0; i < 4; i++)
            v = (v << 8) | static_cast<uint8_t>(buf_[pos_++]);
        return v;
    }
    uint64_t u64() {
        need(8);
        uint64_t v = 0;
        for (int i = 0; i < 8; i++)
            v = (v << 8) | static_cast<uint8_t>(buf_[pos_++]);
        return v;
    }
    bool boolean() {
        uint8_t v = u8();
        if (v > 1)
            throw DecodeError("invalid bool");
        return v == 1;
    }
    std::string bytes(size_t max_len) {
        uint32_t len = u32();
        if (len > max_len)
            throw DecodeError("field exceeds limit");
        need(len);
        std::string out = buf_.substr(pos_, len);
        pos_ += len;
        return out;
    }
    std::string str(size_t max_len) {
        std::string s = bytes(max_len);
        if (!valid_utf8(s))
            throw DecodeError("invalid utf-8");
        return s;
    }
    Digest32 digest() {
        need(32);
        Digest32 d{};
        std::memcpy(d.data(), buf_.data() + pos_, 32);
        pos_ += 32;
        return d;
    }
    double f64() {
        uint64_t bits = u64();
        double v;
        std::memcpy(&v, &bits, sizeof(v));
        if (!std::isfinite(v))
            throw DecodeError("non-finite float");
        return v;
    }
    // Reads a list count and checks it against both a caller bound and the bytes that remain
    // (each element needs at least `min_elem_bytes`), so a forged count cannot force a huge
    // allocation.
    uint32_t list_count(uint32_t max_count, size_t min_elem_bytes) {
        uint32_t n = u32();
        if (n > max_count)
            throw DecodeError("list exceeds limit");
        if (min_elem_bytes > 0 && static_cast<uint64_t>(n) * min_elem_bytes > remaining())
            throw DecodeError("truncated");
        return n;
    }
    size_t remaining() const { return buf_.size() - pos_; }
    void finish() const {
        if (pos_ != buf_.size())
            throw DecodeError("trailing bytes");
    }

  private:
    void need(size_t n) const {
        if (n > buf_.size() - pos_)
            throw DecodeError("truncated");
    }

    static bool valid_utf8(const std::string& s) {
        size_t i = 0;
        const size_t n = s.size();
        while (i < n) {
            unsigned char c = static_cast<unsigned char>(s[i]);
            size_t extra;
            uint32_t cp;
            if (c < 0x80) {
                i++;
                continue;
            }
            else if ((c & 0xE0) == 0xC0) {
                extra = 1;
                cp    = c & 0x1F;
            }
            else if ((c & 0xF0) == 0xE0) {
                extra = 2;
                cp    = c & 0x0F;
            }
            else if ((c & 0xF8) == 0xF0) {
                extra = 3;
                cp    = c & 0x07;
            }
            else {
                return false;
            }
            if (i + extra >= n)
                return false;
            for (size_t k = 1; k <= extra; k++) {
                unsigned char cc = static_cast<unsigned char>(s[i + k]);
                if ((cc & 0xC0) != 0x80)
                    return false;
                cp = (cp << 6) | (cc & 0x3F);
            }
            if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
                cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
                return false;
            i += extra + 1;
        }
        return true;
    }

    const std::string& buf_;
    size_t pos_;
};

}  // namespace qsec
