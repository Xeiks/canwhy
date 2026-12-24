#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

#include "finding.hpp"
#include "frame.hpp"

namespace canwhy {

struct IsoTpMessage {
    CanId sender;
    CanId receiver;
    std::vector<std::uint8_t> payload;
    Frame first;
    Frame last;
    bool complete = false;  // false when only the first frame of several has been seen
};

// Rebuilds ISO-TP (ISO 15765-2) messages from classic CAN frames with normal addressing.
class IsoTpTransport {
  public:
    // Bytes of one message that are kept. Classic CAN allows 4 GiB, which must not end up in memory.
    static constexpr std::size_t kMaxKeptPayload = std::size_t{1} << 16;

    explicit IsoTpTransport(FindingSink report) : report_(std::move(report)) {}

    // `peer` is the identifier that answers `frame.id` with flow control.
    // Returns a message when this frame starts or completes one.
    std::optional<IsoTpMessage> handle(const Frame& frame, CanId peer);

    // Gives up on transfers that should have continued before `now`.
    void expire(Timestamp now);

    // The log is over: says which transfers it cuts off.
    void finish();

  private:
    enum class Waiting { FlowControl, Consecutive };

    struct Transfer {
        CanId receiver;
        Frame first;
        Frame last;  // of either side
        std::size_t length = 0;
        std::size_t received = 0;
        std::vector<std::uint8_t> payload;
        std::uint8_t nextSequence = 1;

        Waiting waiting = Waiting::FlowControl;
        Timestamp deadline{};
        bool askedToWait = false;
        unsigned blockSize = 0;  // 0 means no limit
        unsigned leftInBlock = 0;
        std::chrono::microseconds separationTime{};
        std::optional<Frame> previousInBlock;
        bool separationReported = false;
    };
    using Transfers = std::map<CanId, Transfer>;  // by sender

    std::optional<IsoTpMessage> handleSingle(const Frame& frame, CanId peer);
    std::optional<IsoTpMessage> handleFirst(const Frame& frame, CanId peer);
    std::optional<IsoTpMessage> handleConsecutive(const Frame& frame);
    void handleFlowControl(const Frame& frame, CanId sender);

    static void append(Transfer& transfer, const Frame& frame, std::size_t count);
    void interrupt(const Frame& frame);
    void checkPermission(Transfer& transfer, const Frame& frame);
    void checkSeparation(Transfer& transfer, const Frame& frame);
    void report(std::string_view kind, const Transfer& transfer, std::string explanation,
                std::vector<Frame> frames) const;
    void reportWrongSequence(const Transfer& transfer, const Frame& frame) const;
    void reportTimeout(const Transfer& transfer) const;

    FindingSink report_;
    Transfers transfers_;
};

}  // namespace canwhy
