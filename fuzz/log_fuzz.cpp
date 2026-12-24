// Any bytes as a log: the reader, the parser, everything behind them and both reports.

#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>

#include "analyzer.hpp"
#include "line_reader.hpp"
#include "report.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace canwhy;
    constexpr std::size_t kSmallBuffer = 100;  // so that lines are cut and refills happen
    std::istringstream input(std::string(reinterpret_cast<const char*>(data), size));
    LineReader lines(input, kSmallBuffer);
    std::size_t written = 0;
    Analyzer analyzer(IsoTpAddresses(), [&written](std::string_view interface, const Finding& finding) {
        written += toText(interface, finding).size() + toLine(toJson(interface, finding)).size();
    });
    while (const auto line = lines.next()) {
        analyzer.handleLine(*line);
    }
    written += toText(analyzer.finish()).size();
    return written > 0 ? 0 : -1;
}
