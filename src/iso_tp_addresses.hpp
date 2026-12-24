#pragma once

#include <optional>
#include <string_view>
#include <vector>

#include "frame.hpp"

namespace canwhy {

struct IsoTpPair {
    CanId tester;
    CanId ecu;
};

// Reads "6F1:612" or "18DA10F1:18DAF110": three digits for 11 bits, eight for 29. Nothing when it is not a pair.
std::optional<IsoTpPair> parseIsoTpPair(std::string_view text);

// Knows which identifiers carry ISO-TP and who answers whom.
//
// Without help it knows those of ISO 15765-4 for diagnostics: 7E0 to 7E7 with answers from 7E8 to 7EF,
// 18DAxxyy with answers from 18DAyyxx, and the functional requests 7DF and 18DBxxyy that go to every ECU.
class IsoTpAddresses {
  public:
    explicit IsoTpAddresses(std::vector<IsoTpPair> additional = {}) : additional_(std::move(additional)) {}

    // The other side of a conversation. A functional identifier has no other side and returns itself.
    std::optional<CanId> peerOf(CanId id) const;

  private:
    std::vector<IsoTpPair> additional_;
};

bool isFunctional(CanId id);

}  // namespace canwhy
