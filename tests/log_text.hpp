#pragma once

#include <gtest/gtest.h>

#include <algorithm>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "finding.hpp"
#include "log_line.hpp"

namespace canwhy {

// The frames of a log written in a test, one per line.
inline std::vector<Frame> framesOf(const std::string& log) {
    std::vector<Frame> frames;
    std::istringstream input(log);
    std::string text;
    for (std::uint64_t number = 1; std::getline(input, text); ++number) {
        LogLine line = parseLogLine(text);
        if (line.kind == LineKind::DataFrame) {
            line.frame.line = number;
            frames.push_back(line.frame);
        } else {
            EXPECT_EQ(line.kind, LineKind::Blank) << text;
        }
    }
    return frames;
}

inline std::vector<std::string_view> kindsOf(const std::vector<Finding>& findings) {
    std::vector<std::string_view> kinds;
    std::transform(findings.begin(), findings.end(), std::back_inserter(kinds),
                   [](const Finding& finding) { return finding.kind; });
    return kinds;
}

inline std::vector<std::uint64_t> linesOf(const Finding& finding) {
    std::vector<std::uint64_t> lines;
    std::transform(finding.frames.begin(), finding.frames.end(), std::back_inserter(lines),
                   [](const Frame& frame) { return frame.line; });
    return lines;
}

using Kinds = std::vector<std::string_view>;
using Lines = std::vector<std::uint64_t>;
using Bytes = std::vector<std::uint8_t>;

}  // namespace canwhy
