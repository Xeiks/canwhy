#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

#include "finding.hpp"
#include "frame.hpp"
#include "j1939_id.hpp"

namespace canwhy {

struct J1939Message {
    std::uint32_t pgn = 0;
    std::uint8_t source = 0;
    std::uint8_t destination = kGlobalAddress;
    std::vector<std::uint8_t> payload;
    Frame last;
};

// Rebuilds J1939 messages of 9 to 1785 bytes: broadcasts (BAM) and those between two nodes (RTS and CTS).
class J1939Transport {
  public:
    explicit J1939Transport(FindingSink report) : report_(std::move(report)) {}

    // Returns the message that this frame completes. Frames of other parameter groups are ignored.
    std::optional<J1939Message> handle(const Frame& frame, const J1939Id& id);

    // Gives up on transfers that should have continued before `now`.
    void expire(Timestamp now);

    // The log is over: says which transfers it cuts off.
    void finish();

  private:
    enum class Waiting { Clearance, Data, Acknowledgement };

    struct Route {
        std::uint8_t sender;
        std::uint8_t receiver;

        auto operator<=>(const Route&) const = default;
    };

    struct Transfer {
        Frame announcement;
        Frame last;  // of either side
        std::uint32_t pgn = 0;
        std::size_t length = 0;
        unsigned packets = 0;
        unsigned next = 1;
        unsigned windowEnd = 0;  // the last packet that may be sent now
        std::vector<std::uint8_t> payload;
        Waiting waiting = Waiting::Data;
        std::chrono::milliseconds patience{};
        bool repeatReported = false;
        bool gapReported = false;  // in the current window
    };
    using Transfers = std::map<Route, Transfer>;

    std::optional<J1939Message> handleControl(const Frame& frame, const J1939Id& id);
    void handleAnnouncement(const Frame& frame, Route route);
    void handleClearance(const Frame& frame, Route route);
    std::optional<J1939Message> handleAcknowledgement(const Frame& frame, Route route);
    void handleAbort(const Frame& frame, Route fromTo);
    std::optional<J1939Message> handleData(const Frame& frame, Route route);

    Transfers::iterator find(Route route, std::uint32_t pgn);
    static void append(Transfer& transfer, const Frame& frame);
    void reportOutOfOrder(Route route, Transfer& transfer, const Frame& frame) const;
    void reportTimeout(Route route, const Transfer& transfer) const;
    void report(std::string_view kind, Route route, const Transfer& transfer, std::string explanation,
                std::vector<Frame> frames) const;

    FindingSink report_;
    Transfers transfers_;
};

}  // namespace canwhy
