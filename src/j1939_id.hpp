#pragma once

#include <cstdint>
#include <string>

#include "frame.hpp"

namespace canwhy {

inline constexpr std::uint8_t kGlobalAddress = 0xFF;  // to everybody

// What J1939 puts into a 29-bit identifier. The priority is not needed here.
struct J1939Id {
    std::uint32_t pgn = 0;
    std::uint8_t source = 0;
    std::uint8_t destination = kGlobalAddress;
};

J1939Id parseJ1939Id(CanId id);

// "0x21", or "everybody" for the global address.
std::string addressText(std::uint8_t address);

}  // namespace canwhy
