#pragma once

#include <string>
#include <vector>

#include "frame.hpp"

namespace canwhy {

// "7E0" or "18DA10F1", as candump writes it.
std::string toText(CanId id);

// "12 ms", or "0.4 ms" when it is not a whole number.
std::string toText(std::chrono::microseconds duration);

// The frames of a finding without those that were given twice in a row.
std::vector<Frame> withoutRepeats(std::vector<Frame> frames);

}  // namespace canwhy
