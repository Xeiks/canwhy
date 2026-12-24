#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

#include "analyzer.hpp"
#include "cli_options.hpp"
#include "line_reader.hpp"
#include "report.hpp"

namespace {

using namespace canwhy;

constexpr int kProblemsStatus = 1;
constexpr int kFailureStatus = 2;

Summary analyze(std::istream& input, const CliOptions& options) {
    Analyzer analyzer(IsoTpAddresses(options.isoTpPairs), [&options](std::string_view interface, const Finding& found) {
        if (options.json) {
            std::cout << toLine(toJson(interface, found)) << '\n';
        } else {
            std::cout << toText(interface, found) << '\n';
        }
    });
    LineReader lines(input);
    while (const auto line = lines.next()) {
        analyzer.handleLine(*line);
    }
    if (input.bad()) {
        throw std::runtime_error("cannot read " + options.log);
    }
    return analyzer.finish();
}

Summary analyzeLog(const CliOptions& options) {
    if (options.log == "-") {
        return analyze(std::cin, options);
    }
    std::ifstream file(options.log, std::ios::binary);
    if (!file) {
        throw std::runtime_error("cannot open " + options.log);
    }
    return analyze(file, options);
}

int execute(const CliOptions& options) {
    if (options.help) {
        std::cout << usage();
        return 0;
    }
    const Summary summary = analyzeLog(options);
    if (summary.dataFrames + summary.otherFrames == 0) {
        throw std::runtime_error("no line of " + options.log + " looks like candump output");
    }
    if (options.json) {
        std::cout << toLine(toJson(summary)) << '\n';
    } else {
        std::cout << toText(summary);
    }
    return summary.problems > 0 ? kProblemsStatus : 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::ios::sync_with_stdio(false);
    try {
        return execute(parseCli({argv + 1, argv + argc}));
    } catch (const UsageError& error) {
        std::cerr << "canwhy: " << error.what() << "\n\n" << usage();
    } catch (const std::exception& error) {
        std::cerr << "canwhy: " << error.what() << '\n';
    }
    return kFailureStatus;
}
