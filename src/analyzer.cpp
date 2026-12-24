#include "analyzer.hpp"

#include <utility>

#include "log_line.hpp"

namespace canwhy {
namespace {

// Interfaces are read one after another, so their frames may be slightly out of order. A longer step back means that
// two recordings were joined or the clock was set.
constexpr std::chrono::seconds kToleratedStepBack{1};

}  // namespace

Analyzer::Analyzer(IsoTpAddresses addresses, Report report)
    : addresses_(std::move(addresses)), report_(std::move(report)) {}

void Analyzer::handleLine(std::string_view text) {
    ++lines_;
    LogLine line = parseLogLine(text);
    switch (line.kind) {
        case LineKind::DataFrame:
            line.frame.line = lines_;
            handleFrame(line.interface, line.frame);
            break;
        case LineKind::OtherFrame:
            ++summary_.otherFrames;
            break;
        case LineKind::Blank:
            break;
        case LineKind::Malformed:
            if (summary_.malformedLines++ == 0) {
                summary_.firstMalformedLine = lines_;
            }
            break;
    }
}

void Analyzer::handleFrame(std::string_view interface, Frame frame) {
    ++summary_.dataFrames;
    if (!frame.timed) {
        ++summary_.untimedFrames;
        frame.time = lastTime_;
    }
    lastTime_ = frame.time;
    Bus* bus = findBus(interface);
    if (bus == nullptr) {
        ++summary_.framesOnExtraInterfaces;
        return;
    }
    if (frame.time + kToleratedStepBack < bus->now()) {
        bus->finish(bus->now());
        buses_.erase(buses_.find(interface));
        bus = findBus(interface);
    }
    bus->handle(frame);
}

Summary Analyzer::finish() {
    for (auto& [interface, bus] : buses_) {
        bus.finish(lastTime_);
    }
    return summary_;
}

// Makes a bus for a new interface. Returns nullptr when there are too many.
Bus* Analyzer::findBus(std::string_view interface) {
    const auto known = buses_.find(interface);
    if (known != buses_.end()) {
        return &known->second;
    }
    if (buses_.size() == kMaxInterfaces) {
        return nullptr;
    }
    std::string name(interface);
    const FindingSink report = [this, name](const Finding& finding) {
        ++(finding.severity == Severity::Problem ? summary_.problems : summary_.notes);
        report_(name, finding);
    };
    return &buses_.try_emplace(std::move(name), addresses_, report).first->second;
}

}  // namespace canwhy
