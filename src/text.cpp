#include "text.hpp"

#include <algorithm>
#include <charconv>
#include <format>

namespace canwhy {
namespace {

constexpr std::size_t kStandardDigits = 3;
constexpr std::size_t kExtendedDigits = 8;
constexpr std::uint32_t kMaxStandardId = 0x7FF;
constexpr std::uint32_t kMaxExtendedId = 0x1FFFFFFF;

}  // namespace

std::string toText(CanId id) { return id.extended ? std::format("{:08X}", id.value) : std::format("{:03X}", id.value); }

std::optional<CanId> parseCanId(std::string_view digits) {
    std::uint32_t value = 0;
    const char* end = digits.data() + digits.size();
    const auto [stopped, error] = std::from_chars(digits.data(), end, value, 16);
    const bool extended = digits.size() == kExtendedDigits;
    const bool rightSize = extended || digits.size() == kStandardDigits;
    if (error != std::errc{} || stopped != end || !rightSize || value > (extended ? kMaxExtendedId : kMaxStandardId)) {
        return std::nullopt;
    }
    return CanId{value, extended};
}

std::string toText(std::chrono::microseconds duration) {
    using Milliseconds = std::chrono::duration<double, std::milli>;
    return std::format("{} ms", Milliseconds(duration).count());
}

std::vector<Frame> withoutRepeats(std::vector<Frame> frames) {
    const auto end = std::unique(frames.begin(), frames.end(),
                                 [](const Frame& left, const Frame& right) { return left.line == right.line; });
    frames.erase(end, frames.end());
    return frames;
}

}  // namespace canwhy
