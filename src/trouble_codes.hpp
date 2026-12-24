#pragma once

#include <cstdint>
#include <map>
#include <span>
#include <string>

#include "finding.hpp"
#include "frame.hpp"

namespace canwhy {

inline constexpr std::uint32_t kActiveTroubleCodesPgn = 0xFECA;  // DM1

// What a DM1 message says: the lamps that are on and the active trouble codes. Empty when there are none.
std::string describeTroubleCodes(std::span<const std::uint8_t> payload);

// Nodes repeat their active trouble codes every second. This one reports them only when they change.
class TroubleCodes {
  public:
    explicit TroubleCodes(FindingSink report) : report_(std::move(report)) {}

    // `last` is the frame that completed the message.
    void handle(std::uint8_t source, std::span<const std::uint8_t> payload, const Frame& last);

  private:
    FindingSink report_;
    std::map<std::uint8_t, std::string> active_;  // by the address of the node
};

}  // namespace canwhy
