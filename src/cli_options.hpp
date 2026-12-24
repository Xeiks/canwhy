#pragma once

#include <stdexcept>
#include <string>
#include <vector>

#include "iso_tp_addresses.hpp"

namespace canwhy {

struct CliOptions {
    bool help = false;
    bool json = false;
    std::vector<IsoTpPair> isoTpPairs;
    std::string log;  // a path, or "-" for the standard input
};

class UsageError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

// `arguments` without the name of the binary. Throws UsageError when they make no sense.
CliOptions parseCli(const std::vector<std::string>& arguments);

std::string usage();

}  // namespace canwhy
