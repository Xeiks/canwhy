#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>

#include "bus.hpp"
#include "finding.hpp"
#include "iso_tp_addresses.hpp"

namespace canwhy {

struct Summary {
    std::uint64_t dataFrames = 0;
    std::uint64_t untimedFrames = 0;  // a part of dataFrames
    std::uint64_t otherFrames = 0;    // CAN FD, remote and error frames
    std::uint64_t malformedLines = 0;
    std::uint64_t firstMalformedLine = 0;
    std::uint64_t framesOnExtraInterfaces = 0;  // beyond Analyzer::kMaxInterfaces
    std::uint64_t problems = 0;
    std::uint64_t notes = 0;
};

// Takes a log line by line and reports findings as soon as they are certain.
// The memory it needs depends on how many conversations are open, not on the length of the log.
class Analyzer {
  public:
    using Report = std::function<void(std::string_view interface, const Finding& finding)>;

    // A damaged log must not make up names without end.
    static constexpr std::size_t kMaxInterfaces = 64;

    Analyzer(IsoTpAddresses addresses, Report report);
    Analyzer(const Analyzer&) = delete;
    Analyzer& operator=(const Analyzer&) = delete;

    void handleLine(std::string_view text);

    // Call it once, after the last line.
    Summary finish();

  private:
    void handleFrame(std::string_view interface, Frame frame);
    Bus* findBus(std::string_view interface);

    const IsoTpAddresses addresses_;
    Report report_;
    std::map<std::string, Bus, std::less<>> buses_;
    std::uint64_t lines_ = 0;
    Timestamp lastTime_{};
    Summary summary_;
};

}  // namespace canwhy
