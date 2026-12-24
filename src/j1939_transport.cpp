#include "j1939_transport.hpp"

#include <algorithm>
#include <format>
#include <string>
#include <utility>

#include "text.hpp"

namespace canwhy {
namespace {

using std::chrono::milliseconds;

// Parameter groups and control bytes of the transport protocol, as in net/can/j1939/transport.c of Linux.
constexpr std::uint32_t kControlPgn = 0xEC00;
constexpr std::uint32_t kDataPgn = 0xEB00;
constexpr std::uint8_t kRequestToSend = 0x10;
constexpr std::uint8_t kClearToSend = 0x11;
constexpr std::uint8_t kEndOfMessage = 0x13;
constexpr std::uint8_t kBroadcastAnnounce = 0x20;
constexpr std::uint8_t kAbort = 0xFF;

constexpr std::size_t kPacketCapacity = 7;
constexpr std::size_t kMaxLength = 255 * kPacketCapacity;

// Timeouts of J1939-21 by their names there. Linux has the same T1, T2 and T3.
constexpr milliseconds kT1{750};   // between two data packets
constexpr milliseconds kT2{1250};  // from a clearance to the first data packet
constexpr milliseconds kT3{1250};  // from the last data packet, or the request, to an answer
constexpr milliseconds kT4{1050};  // from a clearance for no packets to a real one

std::uint32_t readPgn(const Frame& frame) {
    return frame.data[5] | std::uint32_t{frame.data[6]} << 8 | std::uint32_t{frame.data[7]} << 16;
}

std::string_view abortText(std::uint8_t reason) {
    switch (reason) {
        case 1:
            return "it is busy with another transfer";
        case 2:
            return "it needed the resources for something else";
        case 3:
            return "it waited too long for the other side";
        case 4:
            return "it was cleared to send while it was still sending";
        case 5:
            return "it was asked to repeat packets too many times";
        case 6:
            return "a data packet came that it did not expect";
        case 7:
            return "a packet number was wrong";
        case 8:
            return "a packet number came twice";
        case 9:
            return "the message is too long";
        default:
            return "a reason that J1939 does not define";
    }
}

}  // namespace

std::optional<J1939Message> J1939Transport::handle(const Frame& frame, const J1939Id& id) {
    if (frame.length != kMaxFrameLength) {
        return std::nullopt;
    }
    if (id.pgn == kControlPgn) {
        return handleControl(frame, id);
    }
    if (id.pgn == kDataPgn) {
        return handleData(frame, {id.source, id.destination});
    }
    return std::nullopt;
}

std::optional<J1939Message> J1939Transport::handleControl(const Frame& frame, const J1939Id& id) {
    const Route fromSender{id.source, id.destination};
    const Route fromReceiver{id.destination, id.source};
    switch (frame.data[0]) {
        case kRequestToSend:
        case kBroadcastAnnounce:
            handleAnnouncement(frame, fromSender);
            break;
        case kClearToSend:
            handleClearance(frame, fromReceiver);
            break;
        case kEndOfMessage:
            return handleAcknowledgement(frame, fromReceiver);
        case kAbort:
            handleAbort(frame, fromSender);
            break;
        default:
            break;
    }
    return std::nullopt;
}

void J1939Transport::handleAnnouncement(const Frame& frame, Route route) {
    const bool broadcast = frame.data[0] == kBroadcastAnnounce;
    const std::size_t length = frame.data[1] | std::size_t{frame.data[2]} << 8;
    const unsigned packets = frame.data[3];
    const bool lengthFits =
        length > 0 && length <= kMaxLength && packets == (length + kPacketCapacity - 1) / kPacketCapacity;
    if (!lengthFits || broadcast != (route.receiver == kGlobalAddress)) {
        return;
    }
    if (const auto previous = transfers_.find(route); previous != transfers_.end()) {
        const Transfer& transfer = previous->second;
        report(
            finding_kind::kReplaced, route, transfer,
            std::format("The sender announced a new message after {} of {} packets of this one. The first message is "
                        "lost.",
                        transfer.next - 1, transfer.packets),
            {transfer.announcement, transfer.last, frame});
    }
    Transfer transfer;
    transfer.announcement = transfer.last = frame;
    transfer.pgn = readPgn(frame);
    transfer.length = length;
    transfer.packets = packets;
    transfer.windowEnd = broadcast ? packets : 0;
    transfer.waiting = broadcast ? Waiting::Data : Waiting::Clearance;
    transfer.patience = broadcast ? kT1 : kT3;
    transfers_.insert_or_assign(route, std::move(transfer));
}

void J1939Transport::handleClearance(const Frame& frame, Route route) {
    const auto found = find(route, readPgn(frame));
    if (found == transfers_.end()) {
        return;
    }
    Transfer& transfer = found->second;
    transfer.last = frame;
    transfer.gapReported = false;
    const unsigned count = frame.data[1];
    const unsigned next = frame.data[2];
    if (count == 0) {
        transfer.waiting = Waiting::Clearance;
        transfer.patience = kT4;
        return;
    }
    if (next > 0 && next < transfer.next) {  // the receiver wants these packets again
        transfer.next = next;
        transfer.payload.resize((next - 1) * kPacketCapacity);
    }
    transfer.windowEnd = std::min(next + count - 1, transfer.packets);
    transfer.waiting = Waiting::Data;
    transfer.patience = kT2;
}

std::optional<J1939Message> J1939Transport::handleAcknowledgement(const Frame& frame, Route route) {
    const auto found = find(route, readPgn(frame));
    if (found == transfers_.end()) {
        return std::nullopt;
    }
    const Transfer transfer = std::move(found->second);
    transfers_.erase(found);
    if (transfer.payload.size() != transfer.length) {
        return std::nullopt;
    }
    return J1939Message{transfer.pgn, route.sender, route.receiver, transfer.payload, frame};
}

void J1939Transport::handleAbort(const Frame& frame, Route fromTo) {
    const std::uint32_t pgn = readPgn(frame);
    Route route = fromTo;
    auto found = find(route, pgn);
    if (found == transfers_.end()) {
        route = {fromTo.receiver, fromTo.sender};
        found = find(route, pgn);
    }
    Transfer transfer;
    transfer.pgn = pgn;
    transfer.announcement = frame;
    if (found != transfers_.end()) {
        transfer = std::move(found->second);
        transfers_.erase(found);
    } else {
        route = fromTo;
    }
    const std::uint8_t reason = frame.data[1];
    report(
        finding_kind::kAborted, route, transfer,
        std::format("{} ended the transfer with reason {}: {}.", addressText(fromTo.sender), reason, abortText(reason)),
        {transfer.announcement, frame});
}

void J1939Transport::append(Transfer& transfer, const Frame& frame) {
    const std::size_t count = std::min(kPacketCapacity, transfer.length - transfer.payload.size());
    const auto bytes = frame.bytes().subspan(1, count);
    transfer.payload.insert(transfer.payload.end(), bytes.begin(), bytes.end());
    ++transfer.next;
}

std::optional<J1939Message> J1939Transport::handleData(const Frame& frame, Route route) {
    const auto found = transfers_.find(route);
    const unsigned packet = frame.data[0];
    if (found == transfers_.end() || packet == 0 || packet > found->second.packets) {
        return std::nullopt;
    }
    Transfer& transfer = found->second;
    const bool broadcast = route.receiver == kGlobalAddress;
    if (packet != transfer.next) {
        reportOutOfOrder(route, transfer, frame);
        if (broadcast && packet > transfer.next) {  // nobody can ask for the missing one
            transfers_.erase(found);
            return std::nullopt;
        }
    } else {
        append(transfer, frame);
    }
    transfer.last = frame;
    const bool allHere = transfer.next > transfer.packets;
    if (broadcast && allHere) {
        J1939Message message{transfer.pgn, route.sender, route.receiver, std::move(transfer.payload), frame};
        transfers_.erase(found);
        return message;
    }
    const bool windowIsOver = packet >= transfer.windowEnd;
    transfer.patience = windowIsOver ? kT3 : kT1;
    if (windowIsOver) {
        transfer.waiting = allHere ? Waiting::Acknowledgement : Waiting::Clearance;
    }
    return std::nullopt;
}

void J1939Transport::expire(Timestamp now) {
    std::erase_if(transfers_, [this, now](const auto& entry) {
        const auto& [route, transfer] = entry;
        const bool late = now > transfer.last.time + transfer.patience;
        if (late) {
            reportTimeout(route, transfer);
        }
        return late;
    });
}

void J1939Transport::finish() {
    for (const auto& [route, transfer] : transfers_) {
        report(finding_kind::kRecordingEnds, route, transfer,
               std::format("The recording ends after {} of {} packets, too early to tell what became of the message.",
                           transfer.next - 1, transfer.packets),
               {transfer.announcement, transfer.last});
    }
    transfers_.clear();
}

J1939Transport::Transfers::iterator J1939Transport::find(Route route, std::uint32_t pgn) {
    const auto found = transfers_.find(route);
    return found != transfers_.end() && found->second.pgn == pgn ? found : transfers_.end();
}

void J1939Transport::reportOutOfOrder(Route route, Transfer& transfer, const Frame& frame) const {
    const unsigned packet = frame.data[0];
    const bool repeated = packet < transfer.next;
    if (std::exchange(repeated ? transfer.repeatReported : transfer.gapReported, true)) {
        return;
    }
    const std::string explanation =
        repeated ? std::format("Packet {} of {} was sent again although nobody asked for it.", packet, transfer.packets)
                 : std::format("Packet {} of {} is missing, packet {} came instead. {}", transfer.next,
                               transfer.packets, packet,
                               route.receiver == kGlobalAddress ? "A broadcast is not repeated, so the message is lost."
                                                                : "The receiver has to ask for it again.");
    report(repeated ? finding_kind::kRepeatedPacket : finding_kind::kMissingPacket, route, transfer, explanation,
           {transfer.announcement, transfer.last, frame});
}

void J1939Transport::reportTimeout(Route route, const Transfer& transfer) const {
    const std::string limit = toText(transfer.patience);
    const std::string receiver = addressText(route.receiver);
    std::string explanation;
    switch (transfer.waiting) {
        case Waiting::Data:
            explanation = std::format("{} did not send packet {} of {} within {}. The message is lost.",
                                      addressText(route.sender), transfer.next, transfer.packets, limit);
            break;
        case Waiting::Clearance:
            explanation = std::format("{} did not allow the sender to go on (CTS) within {}, after {} of {} packets.",
                                      receiver, limit, transfer.next - 1, transfer.packets);
            break;
        case Waiting::Acknowledgement:
            explanation =
                std::format("{} did not confirm the message within {} after its last packet.", receiver, limit);
            break;
    }
    report(finding_kind::kTransportTimeout, route, transfer, explanation, {transfer.announcement, transfer.last});
}

void J1939Transport::report(std::string_view kind, Route route, const Transfer& transfer, std::string explanation,
                            std::vector<Frame> frames) const {
    const Severity severity = kind == finding_kind::kRecordingEnds ? Severity::Note : Severity::Problem;
    std::string conversation = std::format("{} -> {}, PGN {} (0x{:04X})", addressText(route.sender),
                                           addressText(route.receiver), transfer.pgn, transfer.pgn);
    report_({kind, severity, std::move(conversation), std::move(explanation), withoutRepeats(std::move(frames))});
}

}  // namespace canwhy
