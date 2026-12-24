#include "trouble_codes.hpp"

#include <array>
#include <format>
#include <string_view>

#include "j1939_id.hpp"

namespace canwhy {
namespace {

constexpr std::size_t kLampBytes = 2;
constexpr std::size_t kCodeBytes = 4;
constexpr std::uint32_t kNoSpn = 0;
constexpr std::uint32_t kPaddingSpn = 0x7FFFF;
constexpr unsigned kUnknownCount = 0x7F;

struct Lamp {
    unsigned shift;  // of its two bits in the first byte
    std::string_view name;
};

constexpr std::array kLamps = {
    Lamp{6, "malfunction"},
    Lamp{4, "red stop"},
    Lamp{2, "amber warning"},
    Lamp{0, "protect"},
};

std::string describeLamps(std::uint8_t status) {
    constexpr unsigned kOn = 1;
    std::string names;
    for (const Lamp& lamp : kLamps) {
        if ((status >> lamp.shift & 3U) == kOn) {
            names += names.empty() ? "" : ", ";
            names += lamp.name;
        }
    }
    return "lamps on: " + (names.empty() ? "none" : names);
}

// Four bytes: 19 bits of SPN with the lowest byte first, 5 bits of FMI, a conversion bit and a 7-bit counter.
std::string describeCode(std::span<const std::uint8_t> bytes) {
    const std::uint32_t spn = bytes[0] | std::uint32_t{bytes[1]} << 8 | (std::uint32_t{bytes[2]} >> 5) << 16;
    const unsigned fmi = bytes[2] & 0x1F;
    const unsigned count = bytes[3] & 0x7F;
    if ((spn == kNoSpn && fmi == 0) || spn == kPaddingSpn) {
        return "";
    }
    const std::string code = std::format("SPN {} FMI {}", spn, fmi);
    return count == kUnknownCount ? code : std::format("{}, seen {} time{}", code, count, count == 1 ? "" : "s");
}

}  // namespace

std::string describeTroubleCodes(std::span<const std::uint8_t> payload) {
    if (payload.size() < kLampBytes) {
        return "";
    }
    std::string text;
    for (auto rest = payload.subspan(kLampBytes); rest.size() >= kCodeBytes; rest = rest.subspan(kCodeBytes)) {
        const std::string code = describeCode(rest);
        text += code.empty() ? "" : code + "; ";
    }
    return text.empty() ? "" : text + describeLamps(payload[0]);
}

void TroubleCodes::handle(std::uint8_t source, std::span<const std::uint8_t> payload, const Frame& last) {
    std::string description = describeTroubleCodes(payload);
    std::string& active = active_[source];
    if (description == active) {
        return;
    }
    active = std::move(description);
    report_({finding_kind::kTroubleCodes,
             Severity::Note,
             "address " + addressText(source),
             active.empty() ? "The node has no active trouble codes any more."
                            : "The node reports active trouble codes: " + active + ".",
             {last}});
}

}  // namespace canwhy
