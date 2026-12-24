#include "iso_tp.hpp"

#include <algorithm>
#include <format>
#include <utility>

#include "text.hpp"

namespace canwhy {
namespace {

using std::chrono::microseconds;
using std::chrono::milliseconds;

// Frame types, the upper half of the first byte.
constexpr unsigned kSingleFrame = 0;
constexpr unsigned kFirstFrame = 1;
constexpr unsigned kConsecutiveFrame = 2;
constexpr unsigned kFlowControlFrame = 3;

// Flow status, the lower half of the first byte of a flow control frame.
constexpr unsigned kClearToSend = 0;
constexpr unsigned kWait = 1;
constexpr unsigned kOverflowed = 2;

constexpr std::size_t kMaxSingleLength = 7;
constexpr std::size_t kConsecutiveCapacity = 7;
constexpr std::size_t kShortLengthHeader = 2;  // 12 bits of length
constexpr std::size_t kLongLengthHeader = 6;   // 12 zero bits, then 32 bits of length
constexpr std::size_t kFlowControlLength = 3;
constexpr unsigned kSequenceNumbers = 16;

// N_Bs and N_Cr, one second in ISO 15765-2 and ISOTP_FC_TIMEOUT in net/can/isotp.c of Linux.
constexpr milliseconds kFlowControlTimeout{1000};
constexpr milliseconds kConsecutiveTimeout{1000};

// Timestamps are taken when a frame is read from the adapter, so they jitter. A tenth of the separation time is let go.
constexpr int kSeparationTolerance = 10;

microseconds decodeSeparationTime(std::uint8_t byte) {
    constexpr std::uint8_t kLongest = 0x7F;
    if (byte >= 0xF1 && byte <= 0xF9) {
        return microseconds(100) * (byte - 0xF0);
    }
    return milliseconds(std::min(byte, kLongest));  // a receiver that sends a reserved value gets the longest time
}

std::string progress(std::size_t received, std::size_t length) {
    return std::format("{} of {} bytes", received, length);
}

}  // namespace

std::optional<IsoTpMessage> IsoTpTransport::handle(const Frame& frame, CanId peer) {
    if (frame.length == 0) {
        return std::nullopt;
    }
    switch (frame.data[0] >> 4) {
        case kSingleFrame:
            return handleSingle(frame, peer);
        case kFirstFrame:
            return handleFirst(frame, peer);
        case kConsecutiveFrame:
            return handleConsecutive(frame);
        case kFlowControlFrame:
            handleFlowControl(frame, peer);
            return std::nullopt;
        default:
            return std::nullopt;
    }
}

std::optional<IsoTpMessage> IsoTpTransport::handleSingle(const Frame& frame, CanId peer) {
    const std::size_t length = frame.data[0] & 0x0F;
    if (length == 0 || length > kMaxSingleLength || length >= frame.length) {
        return std::nullopt;
    }
    interrupt(frame);
    const auto payload = frame.bytes().subspan(1, length);
    return IsoTpMessage{frame.id, peer, {payload.begin(), payload.end()}, frame, frame, true};
}

std::optional<IsoTpMessage> IsoTpTransport::handleFirst(const Frame& frame, CanId peer) {
    if (frame.length != kMaxFrameLength) {
        return std::nullopt;
    }
    const auto& data = frame.data;
    std::size_t header = kShortLengthHeader;
    std::size_t length = (std::size_t{data[0]} & 0x0F) << 8 | data[1];
    if (length == 0) {
        header = kLongLengthHeader;
        length = std::size_t{data[2]} << 24 | std::size_t{data[3]} << 16 | std::size_t{data[4]} << 8 | data[5];
    }
    if (length <= kMaxSingleLength) {
        return std::nullopt;
    }
    interrupt(frame);

    Transfer transfer;
    transfer.receiver = peer;
    transfer.first = transfer.last = frame;
    transfer.length = length;
    transfer.payload.assign(data.begin() + static_cast<std::ptrdiff_t>(header), data.end());
    transfer.received = transfer.payload.size();
    transfer.deadline = frame.time + kFlowControlTimeout;
    IsoTpMessage started{frame.id, peer, transfer.payload, frame, frame, false};
    transfers_.insert_or_assign(frame.id, std::move(transfer));
    return started;
}

std::optional<IsoTpMessage> IsoTpTransport::handleConsecutive(const Frame& frame) {
    const auto found = transfers_.find(frame.id);
    if (found == transfers_.end()) {
        return std::nullopt;
    }
    Transfer& transfer = found->second;
    const std::size_t expectedBytes = std::min(transfer.length - transfer.received, kConsecutiveCapacity);
    if (frame.length <= expectedBytes) {
        return std::nullopt;
    }
    if ((frame.data[0] & 0x0F) != transfer.nextSequence) {
        reportWrongSequence(transfer, frame);
        transfers_.erase(found);
        return std::nullopt;
    }
    checkPermission(transfer, frame);
    checkSeparation(transfer, frame);
    append(transfer, frame, expectedBytes);
    if (transfer.received == transfer.length) {
        IsoTpMessage message{frame.id, transfer.receiver, std::move(transfer.payload), transfer.first, frame, true};
        transfers_.erase(found);
        return message;
    }
    const bool blockIsOver = transfer.blockSize != 0 && --transfer.leftInBlock == 0;
    transfer.waiting = blockIsOver ? Waiting::FlowControl : Waiting::Consecutive;
    transfer.deadline = frame.time + (blockIsOver ? kFlowControlTimeout : kConsecutiveTimeout);
    return std::nullopt;
}

void IsoTpTransport::append(Transfer& transfer, const Frame& frame, std::size_t count) {
    const auto bytes = frame.bytes().subspan(1, count);
    const auto kept = bytes.first(std::min(count, kMaxKeptPayload - transfer.payload.size()));
    transfer.payload.insert(transfer.payload.end(), kept.begin(), kept.end());
    transfer.received += count;
    transfer.nextSequence = static_cast<std::uint8_t>((transfer.nextSequence + 1) % kSequenceNumbers);
    transfer.last = frame;
}

void IsoTpTransport::handleFlowControl(const Frame& frame, CanId sender) {
    const auto found = transfers_.find(sender);
    if (found == transfers_.end() || found->second.waiting != Waiting::FlowControl ||
        frame.length < kFlowControlLength) {
        return;
    }
    Transfer& transfer = found->second;
    switch (frame.data[0] & 0x0F) {
        case kClearToSend:
            transfer.waiting = Waiting::Consecutive;
            transfer.askedToWait = false;
            transfer.blockSize = transfer.leftInBlock = frame.data[1];
            transfer.separationTime = decodeSeparationTime(frame.data[2]);
            transfer.previousInBlock.reset();
            transfer.deadline = frame.time + kConsecutiveTimeout;
            transfer.last = frame;
            break;
        case kWait:
            transfer.askedToWait = true;
            transfer.deadline = frame.time + kFlowControlTimeout;
            transfer.last = frame;
            break;
        case kOverflowed:
            report(finding_kind::kOverflow, transfer,
                   std::format("The receiver has no room for a message of {} bytes and refused it.", transfer.length),
                   {transfer.first, frame});
            transfers_.erase(found);
            break;
        default:
            break;
    }
}

void IsoTpTransport::expire(Timestamp now) {
    std::erase_if(transfers_, [this, now](const auto& entry) {
        const bool late = now > entry.second.deadline;
        if (late) {
            reportTimeout(entry.second);
        }
        return late;
    });
}

void IsoTpTransport::finish() {
    for (const auto& [sender, transfer] : transfers_) {
        report(finding_kind::kRecordingEnds, transfer,
               std::format("The recording ends after {}, too early to tell what became of the message.",
                           progress(transfer.received, transfer.length)),
               {transfer.first, transfer.last});
    }
    transfers_.clear();
}

void IsoTpTransport::interrupt(const Frame& frame) {
    const auto found = transfers_.find(frame.id);
    if (found == transfers_.end()) {
        return;
    }
    const Transfer& transfer = found->second;
    report(finding_kind::kInterrupted, transfer,
           std::format("The sender started a new message after {} of this one. The first message is lost.",
                       progress(transfer.received, transfer.length)),
           {transfer.first, transfer.last, frame});
    transfers_.erase(found);
}

// A sender that goes on without permission is reported once. After that the rest of the message counts as one block.
void IsoTpTransport::checkPermission(Transfer& transfer, const Frame& frame) {
    if (transfer.waiting != Waiting::FlowControl) {
        return;
    }
    if (transfer.blockSize == 0) {
        report(finding_kind::kNoFlowControl, transfer,
               std::format("The sender went on without waiting for {} to allow it with a flow control frame.",
                           toText(transfer.receiver)),
               {transfer.first, transfer.last, frame});
    } else {
        report(finding_kind::kBlockSizeIgnored, transfer,
               std::format("The receiver allowed blocks of {}, the sender went on after that without waiting for the "
                           "next flow control frame. The receiver may lose the frames it had no room for.",
                           transfer.blockSize),
               {transfer.first, transfer.last, frame});
    }
    transfer.blockSize = 0;
    transfer.separationTime = {};
}

void IsoTpTransport::checkSeparation(Transfer& transfer, const Frame& frame) {
    const std::optional<Frame> previous = std::exchange(transfer.previousInBlock, frame);
    if (!previous || transfer.separationReported) {
        return;
    }
    // Two frames can't end at the same moment. Equal timestamps mean that the log doesn't know the real ones.
    const microseconds gap = frame.time - previous->time;
    const microseconds shortest = transfer.separationTime - transfer.separationTime / kSeparationTolerance;
    if (gap <= microseconds{0} || gap >= shortest) {
        return;
    }
    transfer.separationReported = true;
    report(finding_kind::kSeparationTimeIgnored, transfer,
           std::format("The receiver asked for at least {} between consecutive frames (STmin), these two are {} apart. "
                       "A slow receiver loses frames this way.",
                       toText(transfer.separationTime), toText(gap)),
           {transfer.first, *previous, frame});
}

void IsoTpTransport::report(std::string_view kind, const Transfer& transfer, std::string explanation,
                            std::vector<Frame> frames) const {
    const Severity severity = kind == finding_kind::kRecordingEnds ? Severity::Note : Severity::Problem;
    report_({kind, severity, toText(transfer.first.id) + " -> " + toText(transfer.receiver), std::move(explanation),
             withoutRepeats(std::move(frames))});
}

void IsoTpTransport::reportWrongSequence(const Transfer& transfer, const Frame& frame) const {
    const unsigned came = frame.data[0] & 0x0F;
    const unsigned skipped = (came - transfer.nextSequence) % kSequenceNumbers;
    const bool repeated = skipped == kSequenceNumbers - 1;
    report(finding_kind::kWrongSequence, transfer,
           std::format("Consecutive frame {} was expected, {} came: {}. The receiver drops the whole message.",
                       transfer.nextSequence, came,
                       repeated ? "a frame was sent twice" : std::format("at least {} missing", skipped)),
           {transfer.first, transfer.last, frame});
}

void IsoTpTransport::reportTimeout(const Transfer& transfer) const {
    const std::string done = progress(transfer.received, transfer.length);
    const std::string receiver = toText(transfer.receiver);
    if (transfer.waiting == Waiting::Consecutive) {
        report(finding_kind::kConsecutiveTimeout, transfer,
               std::format("The next consecutive frame did not come within {} after {}. The sender stopped, or its "
                           "frames did not reach the bus.",
                           toText(kConsecutiveTimeout), done),
               {transfer.first, transfer.last});
    } else if (transfer.askedToWait) {
        report(finding_kind::kNoFlowControl, transfer,
               std::format("{} asked the sender to wait and then did not let it go on within {}, after {}.", receiver,
                           toText(kFlowControlTimeout), done),
               {transfer.first, transfer.last});
    } else {
        report(finding_kind::kNoFlowControl, transfer,
               std::format("{} did not answer with flow control within {}, after {}. The receiver is absent, busy or "
                           "listens to another identifier.",
                           receiver, toText(kFlowControlTimeout), done),
               {transfer.first, transfer.last});
    }
}

}  // namespace canwhy
