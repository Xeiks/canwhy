#pragma once

#include <map>
#include <optional>

#include "finding.hpp"
#include "iso_tp.hpp"

namespace canwhy {

// Matches UDS (ISO 14229) requests with their responses.
class UdsConversations {
  public:
    explicit UdsConversations(FindingSink report) : report_(std::move(report)) {}

    void handle(const IsoTpMessage& message);

    // Gives up on answers that should have started before `now`.
    void expire(Timestamp now);

    // The log is over: says which requests were still open.
    void finish();

  private:
    struct Expectation {
        std::uint8_t service = 0;
        CanId tester;
        CanId ecu;
        std::optional<Frame> request;  // missing when the recording starts after it
        std::optional<Frame> pending;  // the last "response pending"
        Timestamp deadline{};
    };
    using Expectations = std::map<CanId, Expectation>;  // by the identifier of the request

    void handleRequest(const IsoTpMessage& message);
    void handleResponse(const IsoTpMessage& message);
    void handleRefusal(const IsoTpMessage& message);

    Expectations::iterator findRequest(const IsoTpMessage& response, std::uint8_t service);
    void reportUnanswered(const Expectation& expectation, const std::string& when) const;

    FindingSink report_;
    Expectations open_;
};

}  // namespace canwhy
