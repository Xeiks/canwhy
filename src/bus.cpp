#include "bus.hpp"

#include <algorithm>

namespace canwhy {

Bus::Bus(const IsoTpAddresses& addresses, const FindingSink& report)
    : addresses_(addresses), isoTp_(report), uds_(report), j1939_(report), claims_(report), troubleCodes_(report) {}

void Bus::handle(const Frame& frame) {
    advance(frame.time);
    if (const auto peer = addresses_.peerOf(frame.id)) {
        if (const auto message = isoTp_.handle(frame, *peer)) {
            uds_.handle(*message);
        }
    } else if (frame.id.extended) {
        handleJ1939(frame);
    }
}

void Bus::finish(Timestamp end) {
    advance(end);
    isoTp_.finish();
    uds_.finish();
    j1939_.finish();
}

void Bus::advance(Timestamp time) {
    now_ = std::max(now_, time);
    isoTp_.expire(now_);
    uds_.expire(now_);
    j1939_.expire(now_);
}

void Bus::handleJ1939(const Frame& frame) {
    const J1939Id id = parseJ1939Id(frame.id);
    claims_.handle(frame, id);
    if (id.pgn == kActiveTroubleCodesPgn) {
        troubleCodes_.handle(id.source, frame.bytes(), frame);
    }
    const auto message = j1939_.handle(frame, id);
    if (message && message->pgn == kActiveTroubleCodesPgn) {
        troubleCodes_.handle(message->source, message->payload, message->last);
    }
}

}  // namespace canwhy
