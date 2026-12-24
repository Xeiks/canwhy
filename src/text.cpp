#include "text.hpp"

#include <algorithm>
#include <format>

namespace canwhy {

std::string toText(CanId id) { return id.extended ? std::format("{:08X}", id.value) : std::format("{:03X}", id.value); }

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
