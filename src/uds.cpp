#include "uds.hpp"

#include <format>

#include "iso_tp_addresses.hpp"
#include "text.hpp"
#include "uds_names.hpp"

namespace canwhy {
namespace {

using std::chrono::milliseconds;

constexpr std::uint8_t kResponseBit = 0x40;  // a positive response repeats the service with this bit set
constexpr std::uint8_t kNegativeResponse = 0x7F;
constexpr std::size_t kNegativeResponseLength = 3;
constexpr std::uint8_t kResponsePending = 0x78;
constexpr std::uint8_t kSuppressResponseBit = 0x80;

// An ECU should answer within P2, 50 ms by default. Testers and gateways add to that, so only a much longer silence
// counts as no answer.
constexpr milliseconds kAnswerTimeout{1000};
// P2*, the time an ECU gets after "response pending", 5 seconds by default.
constexpr milliseconds kPendingTimeout{5000};

bool asksForSilence(const std::vector<std::uint8_t>& request) {
    return request.size() > 1 && hasSubFunction(request[0]) && (request[1] & kSuppressResponseBit) != 0;
}

// The first frame says that an answer has come. If the rest is lost, that is a finding of ISO-TP.
bool isStart(const IsoTpMessage& message) { return message.first.line == message.last.line; }

std::vector<Frame> known(std::initializer_list<std::optional<Frame>> frames) {
    std::vector<Frame> result;
    for (const std::optional<Frame>& frame : frames) {
        if (frame) {
            result.push_back(*frame);
        }
    }
    return result;
}

std::string conversation(CanId tester, CanId ecu) {
    return toText(tester) + " -> " + (isFunctional(tester) ? "every ECU" : toText(ecu));
}

}  // namespace

void UdsConversations::handle(const IsoTpMessage& message) {
    const bool isResponse = (message.payload.front() & kResponseBit) != 0;
    if (!isResponse && message.complete) {
        handleRequest(message);
    } else if (isResponse && isStart(message)) {
        handleResponse(message);
    }
}

void UdsConversations::handleRequest(const IsoTpMessage& message) {
    if (asksForSilence(message.payload)) {
        return;
    }
    const auto previous = open_.find(message.sender);
    if (previous != open_.end()) {
        reportUnanswered(previous->second, "before the next request");
    }
    open_.insert_or_assign(message.sender, Expectation{message.payload.front(), message.sender, message.receiver,
                                                       message.last, std::nullopt, message.last.time + kAnswerTimeout});
}

void UdsConversations::handleResponse(const IsoTpMessage& message) {
    if (message.payload.front() == kNegativeResponse) {
        handleRefusal(message);
        return;
    }
    const auto request = findRequest(message, message.payload.front() & ~kResponseBit);
    if (request != open_.end()) {
        open_.erase(request);
    }
}

void UdsConversations::handleRefusal(const IsoTpMessage& message) {
    if (message.payload.size() < kNegativeResponseLength) {
        return;
    }
    const std::uint8_t service = message.payload[1];
    const std::uint8_t code = message.payload[2];
    const CanId tester = message.receiver;
    const CanId ecu = message.sender;
    const auto found = findRequest(message, service);
    const std::optional<Frame> request = found == open_.end() ? std::nullopt : found->second.request;
    if (found != open_.end()) {
        open_.erase(found);
    }
    if (code == kResponsePending) {
        open_.insert_or_assign(
            tester, Expectation{service, tester, ecu, request, message.last, message.last.time + kPendingTimeout});
        return;
    }
    report_({finding_kind::kNegativeResponse, Severity::Problem, conversation(tester, ecu),
             std::format("The ECU refused {} with code 0x{:02X}: {}.", serviceText(service), code, refusalText(code)),
             known({request, message.last})});
}

// An open request for this service: one to this ECU, or a functional one.
UdsConversations::Expectations::iterator UdsConversations::findRequest(const IsoTpMessage& response,
                                                                       std::uint8_t service) {
    const auto physical = open_.find(response.receiver);
    if (physical != open_.end() && physical->second.service == service) {
        return physical;
    }
    return std::ranges::find_if(
        open_, [service](const auto& entry) { return isFunctional(entry.first) && entry.second.service == service; });
}

void UdsConversations::expire(Timestamp now) {
    std::erase_if(open_, [this, now](const auto& entry) {
        const Expectation& expectation = entry.second;
        const bool late = now > expectation.deadline;
        if (late) {
            reportUnanswered(expectation, "within " + toText(expectation.pending ? kPendingTimeout : kAnswerTimeout));
        }
        return late;
    });
}

void UdsConversations::finish() {
    for (const auto& [id, expectation] : open_) {
        report_({finding_kind::kRecordingEnds, Severity::Note, conversation(expectation.tester, expectation.ecu),
                 std::format("The recording ends soon after {}, too early to tell whether it was answered.",
                             serviceText(expectation.service)),
                 known({expectation.request, expectation.pending})});
    }
    open_.clear();
}

void UdsConversations::reportUnanswered(const Expectation& expectation, const std::string& when) const {
    const std::string service = serviceText(expectation.service);
    const std::string who = conversation(expectation.tester, expectation.ecu);
    const std::vector<Frame> frames = known({expectation.request, expectation.pending});
    if (expectation.pending) {
        report_(
            {finding_kind::kNoAnswerAfterPending, Severity::Problem, who,
             std::format("The ECU answered {} with \"response pending\" (code 0x78), but the real answer did not come "
                         "{}. The ECU is stuck, has restarted, or needs longer than the default limit.",
                         service, when),
             frames});
    } else if (isFunctional(expectation.tester)) {
        report_({finding_kind::kNoAnswer, Severity::Note, who,
                 std::format("No ECU answered {} {}. ECUs may keep quiet when they don't support a request that went "
                             "to all of them.",
                             service, when),
                 frames});
    } else {
        report_({finding_kind::kNoAnswer, Severity::Problem, who, std::format("{} got no answer {}.", service, when),
                 frames});
    }
}

}  // namespace canwhy
