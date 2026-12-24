#pragma once

#include <cstdint>
#include <map>

#include "finding.hpp"
#include "frame.hpp"
#include "j1939_id.hpp"

namespace canwhy {

inline constexpr std::uint32_t kAddressClaimedPgn = 0xEE00;

// Watches which node, known by its 64-bit NAME, claims which address, and reports two nodes on the same one.
class AddressClaims {
  public:
    explicit AddressClaims(FindingSink report) : report_(std::move(report)) {}

    void handle(const Frame& frame, const J1939Id& id);

  private:
    struct Claim {
        std::uint64_t name = 0;
        Frame frame;
    };

    FindingSink report_;
    std::map<std::uint8_t, Claim> holders_;  // by address
};

}  // namespace canwhy
