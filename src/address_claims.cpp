#include "address_claims.hpp"

#include <algorithm>
#include <format>

namespace canwhy {
namespace {

constexpr std::uint8_t kNullAddress = 0xFE;  // used by a node that could not get an address

std::uint64_t readName(const Frame& frame) {
    std::uint64_t name = 0;
    for (std::size_t i = kMaxFrameLength; i-- > 0;) {
        name = name << 8 | frame.data[i];
    }
    return name;
}

}  // namespace

void AddressClaims::handle(const Frame& frame, const J1939Id& id) {
    if (id.pgn != kAddressClaimedPgn || frame.length != kMaxFrameLength) {
        return;
    }
    const Claim claim{readName(frame), frame};
    // A node has one address, so claiming another one frees the old one.
    std::erase_if(holders_,
                  [&](const auto& holder) { return holder.first != id.source && holder.second.name == claim.name; });
    if (id.source == kNullAddress) {
        return;
    }
    const auto [holder, isFree] = holders_.try_emplace(id.source, claim);
    if (isFree || holder->second.name == claim.name) {
        return;
    }
    const Claim previous = holder->second;
    const bool newcomerWins = claim.name < previous.name;
    if (newcomerWins) {
        holder->second = claim;
    }
    report_({finding_kind::kAddressConflict,
             Severity::Problem,
             "address " + addressText(id.source),
             std::format("Two nodes claim this address. The one with NAME {:016X} keeps it because its number is "
                         "smaller. NAME {:016X} has to take another address or stay silent.",
                         std::min(claim.name, previous.name), std::max(claim.name, previous.name)),
             {previous.frame, frame}});
}

}  // namespace canwhy
