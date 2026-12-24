#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "frame.hpp"

namespace canwhy {

enum class Severity {
    Problem,  // something went wrong on the bus
    Note,     // worth knowing, but not a fault
};

struct Finding {
    std::string_view kind;  // one of finding_kind
    Severity severity = Severity::Problem;
    std::string conversation;   // who talks to whom, such as "7E0 -> 7E8"
    std::string explanation;    // for a person who does not know the protocol by heart
    std::vector<Frame> frames;  // never empty; the last one is where it went wrong
};

using FindingSink = std::function<void(const Finding&)>;

// The names are a part of the JSON output, so scripts may rely on them.
namespace finding_kind {
inline constexpr std::string_view kNoFlowControl = "isotp-no-flow-control";
inline constexpr std::string_view kWrongSequence = "isotp-wrong-sequence";
inline constexpr std::string_view kConsecutiveTimeout = "isotp-consecutive-timeout";
inline constexpr std::string_view kBlockSizeIgnored = "isotp-block-size-ignored";
inline constexpr std::string_view kSeparationTimeIgnored = "isotp-stmin-ignored";
inline constexpr std::string_view kInterrupted = "isotp-interrupted";
inline constexpr std::string_view kOverflow = "isotp-overflow";
inline constexpr std::string_view kNoAnswer = "uds-no-answer";
inline constexpr std::string_view kNoAnswerAfterPending = "uds-no-answer-after-pending";
inline constexpr std::string_view kNegativeResponse = "uds-negative-response";
inline constexpr std::string_view kMissingPacket = "j1939-missing-packet";
inline constexpr std::string_view kRepeatedPacket = "j1939-repeated-packet";
inline constexpr std::string_view kTransportTimeout = "j1939-timeout";
inline constexpr std::string_view kAborted = "j1939-aborted";
inline constexpr std::string_view kReplaced = "j1939-replaced";
inline constexpr std::string_view kAddressConflict = "j1939-address-conflict";
inline constexpr std::string_view kTroubleCodes = "j1939-trouble-codes";
inline constexpr std::string_view kRecordingEnds = "recording-ends";
}  // namespace finding_kind

}  // namespace canwhy
