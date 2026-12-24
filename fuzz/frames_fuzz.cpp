// Every input is a list of valid frames with identifiers that belong together, so that the fuzzer spends its time in
// the protocols and not on the format of a log.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "bus.hpp"

namespace {

using namespace canwhy;

constexpr std::array kIds = {
    CanId{0x7E0, false},     CanId{0x7E8, false},     CanId{0x7DF, false},      // ISO-TP and UDS, 11 bits
    CanId{0x18DA10F1, true}, CanId{0x18DAF110, true},                           // the same with 29 bits
    CanId{0x1CECFF21, true}, CanId{0x1CEBFF21, true},                           // a J1939 broadcast
    CanId{0x1CEC1021, true}, CanId{0x1CEB1021, true}, CanId{0x1CEC2110, true},  // J1939 between two nodes
    CanId{0x18EEFF21, true}, CanId{0x18FECA21, true},                           // an address claim and DM1
};

// One byte for the identifier, one for the time since the frame before, one for the length and eight of data.
constexpr std::size_t kRecordSize = 3 + kMaxFrameLength;
constexpr std::chrono::milliseconds kTimeStep{10};  // up to 2.5 seconds, more than most timeouts

Frame readFrame(std::span<const std::uint8_t> record, const Frame& previous) {
    Frame frame;
    frame.line = previous.line + 1;
    frame.time = previous.time + kTimeStep * record[1];
    frame.timed = true;
    frame.id = kIds[record[0] % kIds.size()];
    frame.length = static_cast<std::uint8_t>(kMaxFrameLength - std::min<std::size_t>(record[2] / 32, kMaxFrameLength));
    std::ranges::copy(record.subspan(3, kMaxFrameLength), frame.data.begin());
    return frame;
}

void require(bool condition) {
    if (!condition) {
        std::abort();
    }
}

void checkFinding(const Finding& finding) {
    require(!finding.kind.empty() && !finding.conversation.empty() && !finding.explanation.empty());
    require(!finding.frames.empty());
    const auto outOfOrder = [](const Frame& left, const Frame& right) { return left.line >= right.line; };
    require(std::ranges::adjacent_find(finding.frames, outOfOrder) == finding.frames.end());
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const IsoTpAddresses addresses;
    Bus bus(addresses, checkFinding);
    Frame frame;
    for (std::span input(data, size); input.size() >= kRecordSize; input = input.subspan(kRecordSize)) {
        frame = readFrame(input, frame);
        bus.handle(frame);
    }
    bus.finish(frame.time);
    return 0;
}
