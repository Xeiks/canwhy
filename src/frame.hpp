#pragma once

#include <array>
#include <chrono>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <span>

namespace canwhy {

// Whatever the log counts from, usually the Unix epoch.
using Timestamp = std::chrono::microseconds;

struct CanId {
    std::uint32_t value = 0;
    bool extended = false;  // 29 bits instead of 11

    auto operator<=>(const CanId&) const = default;
};

inline constexpr std::size_t kMaxFrameLength = 8;  // classic CAN

struct Frame {
    std::uint64_t line = 0;  // where the frame is in the log, from 1
    Timestamp time{};
    bool timed = false;  // false when the log has no timestamp for it
    CanId id;
    std::uint8_t length = 0;
    std::array<std::uint8_t, kMaxFrameLength> data{};

    std::span<const std::uint8_t> bytes() const { return {data.data(), length}; }
};

}  // namespace canwhy
