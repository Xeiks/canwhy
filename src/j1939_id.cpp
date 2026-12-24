#include "j1939_id.hpp"

#include <format>

namespace canwhy {

J1939Id parseJ1939Id(CanId id) {
    constexpr std::uint32_t kFirstBroadcastFormat = 0xF0;  // below it the group byte is a destination
    const auto source = static_cast<std::uint8_t>(id.value);
    const auto group = static_cast<std::uint8_t>(id.value >> 8);
    const std::uint32_t format = (id.value >> 16) & 0xFF;
    const std::uint32_t pgn = (id.value >> 8) & 0x3FFFF;  // two page bits, the format and the group
    if (format < kFirstBroadcastFormat) {
        return {pgn & ~0xFFU, source, group};
    }
    return {pgn, source, kGlobalAddress};
}

std::string addressText(std::uint8_t address) {
    return address == kGlobalAddress ? "everybody" : std::format("0x{:02X}", address);
}

}  // namespace canwhy
