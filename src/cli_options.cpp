#include "cli_options.hpp"

#include <algorithm>

namespace canwhy {
namespace {

constexpr const char* kHelpFlag = "--help";
constexpr const char* kJsonFlag = "--json";
constexpr const char* kIsoTpOption = "--isotp";
constexpr const char* kStandardInput = "-";

IsoTpPair readPair(const std::string& text) {
    const auto pair = parseIsoTpPair(text);
    if (!pair) {
        throw UsageError("not a pair of identifiers such as 6F1:612: " + text);
    }
    return *pair;
}

}  // namespace

CliOptions parseCli(const std::vector<std::string>& arguments) {
    CliOptions options;
    if (std::find(arguments.begin(), arguments.end(), kHelpFlag) != arguments.end()) {
        options.help = true;
        return options;
    }
    for (auto argument = arguments.begin(); argument != arguments.end(); ++argument) {
        if (*argument == kJsonFlag) {
            options.json = true;
        } else if (*argument == kIsoTpOption) {
            if (++argument == arguments.end()) {
                throw UsageError(std::string(kIsoTpOption) + " needs a value");
            }
            options.isoTpPairs.push_back(readPair(*argument));
        } else if (argument->starts_with('-') && *argument != kStandardInput) {
            throw UsageError("unknown option: " + *argument);
        } else if (!options.log.empty()) {
            throw UsageError("only one log at a time");
        } else {
            options.log = *argument;
        }
    }
    if (options.log.empty()) {
        throw UsageError("no log given");
    }
    return options;
}

std::string usage() {
    return "Usage: canwhy [--json] [--isotp TESTER:ECU]... LOG\n\n"
           "Reads a CAN log written by candump and explains what went wrong in it. LOG is a file, or - for the\n"
           "standard input.\n\n"
           "Options:\n"
           "  --isotp TESTER:ECU   also follow ISO-TP and UDS between these identifiers, for example 6F1:612 or\n"
           "                       18DA10F1:18DAF110; 7E0 to 7EF, 7DF, 18DAxxxx and 18DBxxxx are known already\n"
           "  --json               print one JSON object per line: the findings, then a summary\n"
           "  --help               print this text\n\n"
           "Exit status: 0 if nothing is wrong, 1 if there are problems, 2 if the log could not be read.\n";
}

}  // namespace canwhy
