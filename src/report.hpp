#pragma once

#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

#include "analyzer.hpp"
#include "finding.hpp"

namespace canwhy {

// Several lines for a person: what happened, why it matters and the frames as they are in the log.
std::string toText(std::string_view interface, const Finding& finding);
std::string toText(const Summary& summary);

// One object per finding and one for the summary, so that the output can be read as a stream.
nlohmann::json toJson(std::string_view interface, const Finding& finding);
nlohmann::json toJson(const Summary& summary);

// Text without line breaks. Bytes that are not UTF-8 are replaced, an interface name can hold anything.
std::string toLine(const nlohmann::json& value);

}  // namespace canwhy
