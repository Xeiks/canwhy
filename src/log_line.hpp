#pragma once

#include <string_view>

#include "frame.hpp"

namespace canwhy {

enum class LineKind {
    DataFrame,
    OtherFrame,  // CAN FD, remote and error frames: valid, but not a part of the protocols followed here
    Blank,
    Malformed,
};

struct LogLine {
    LineKind kind = LineKind::Malformed;
    std::string_view interface;  // points into the parsed text
    Frame frame;                 // the line number is left to the caller
};

// Reads a line written by candump: "(1.000000) can0 7E0#023E00" from `candump -l`,
// or "  can0  7E0   [3]  02 3E 00" from the console, with or without a timestamp in front.
LogLine parseLogLine(std::string_view text);

}  // namespace canwhy
