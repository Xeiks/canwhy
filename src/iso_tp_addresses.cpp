#include "iso_tp_addresses.hpp"

#include "text.hpp"

namespace canwhy {
namespace {

// 11-bit identifiers of ISO 15765-4, the same as in OBD-II.
constexpr CanId kFunctionalRequest{0x7DF, false};
constexpr std::uint32_t kFirstRequest = 0x7E0;
constexpr std::uint32_t kLastResponse = 0x7EF;
constexpr std::uint32_t kResponseBit = 0x008;

// 29-bit identifiers: priority 6, the kind of addressing, then the target and the source address.
constexpr std::uint32_t kPhysicalPrefix = 0x18DA;
constexpr std::uint32_t kFunctionalPrefix = 0x18DB;

constexpr std::uint32_t swapAddresses(std::uint32_t id) {
    return (id & 0xFFFF0000) | (id & 0xFF00) >> 8 | (id & 0x00FF) << 8;
}

}  // namespace

std::optional<IsoTpPair> parseIsoTpPair(std::string_view text) {
    const std::size_t colon = text.find(':');
    if (colon == std::string_view::npos) {
        return std::nullopt;
    }
    const auto tester = parseCanId(text.substr(0, colon));
    const auto ecu = parseCanId(text.substr(colon + 1));
    if (!tester || !ecu || tester == ecu) {
        return std::nullopt;
    }
    return IsoTpPair{*tester, *ecu};
}

std::optional<CanId> IsoTpAddresses::peerOf(CanId id) const {
    for (const IsoTpPair& pair : additional_) {
        if (id == pair.tester) {
            return pair.ecu;
        }
        if (id == pair.ecu) {
            return pair.tester;
        }
    }
    if (isFunctional(id)) {
        return id;
    }
    if (!id.extended && id.value >= kFirstRequest && id.value <= kLastResponse) {
        return CanId{id.value ^ kResponseBit, false};
    }
    if (id.extended && id.value >> 16 == kPhysicalPrefix) {
        return CanId{swapAddresses(id.value), true};
    }
    return std::nullopt;
}

bool isFunctional(CanId id) { return id == kFunctionalRequest || (id.extended && id.value >> 16 == kFunctionalPrefix); }

}  // namespace canwhy
