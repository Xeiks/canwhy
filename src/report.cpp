#include "report.hpp"

#include <format>

#include "text.hpp"

namespace canwhy {
namespace {

std::string severityText(Severity severity) { return severity == Severity::Problem ? "problem" : "note"; }

std::string timeText(Timestamp time) {
    const auto seconds = std::chrono::floor<std::chrono::seconds>(time);
    return std::format("{}.{:06}", seconds.count(), (time - seconds).count());
}

std::string hexBytes(const Frame& frame, std::string_view separator) {
    std::string text;
    for (const std::uint8_t byte : frame.bytes()) {
        text += text.empty() ? "" : separator;
        text += std::format("{:02X}", byte);
    }
    return text;
}

std::string frameText(const Frame& frame) {
    std::string text = std::format("line {}  ", frame.line);
    text += frame.timed ? timeText(frame.time) + "  " : "";
    text += toText(frame.id);
    text += frame.length > 0 ? "  " + hexBytes(frame, " ") : "";
    return text;
}

std::string counted(std::uint64_t count, std::string_view noun) {
    return std::format("{} {}{}", count, noun, count == 1 ? "" : "s");
}

nlohmann::json toJson(const Frame& frame) {
    nlohmann::json time;
    if (frame.timed) {
        time = std::chrono::duration<double>(frame.time).count();
    }
    return {{"line", frame.line}, {"time", time}, {"id", toText(frame.id)}, {"data", hexBytes(frame, "")}};
}

}  // namespace

std::string toText(std::string_view interface, const Finding& finding) {
    const Frame& last = finding.frames.back();
    const std::string when = last.timed ? timeText(last.time) : std::format("line {}", last.line);
    std::string text = std::format("{}  {}  {}  {}{}\n    {}\n", when, interface, finding.conversation, finding.kind,
                                   finding.severity == Severity::Note ? " (note)" : "", finding.explanation);
    for (const Frame& frame : finding.frames) {
        text += "    " + frameText(frame) + "\n";
    }
    return text;
}

std::string toText(const Summary& summary) {
    std::string text = std::format("{}, {}, {}\n", counted(summary.dataFrames, "frame"),
                                   counted(summary.problems, "problem"), counted(summary.notes, "note"));
    if (summary.malformedLines > 0) {
        text += std::format("{} could not be read, the first one is line {}\n", counted(summary.malformedLines, "line"),
                            summary.firstMalformedLine);
    }
    if (summary.otherFrames > 0) {
        text += std::format("{} skipped\n", counted(summary.otherFrames, "CAN FD, remote or error frame"));
    }
    if (summary.framesOnExtraInterfaces > 0) {
        text += std::format("{} skipped because the log has more than {} interfaces\n",
                            counted(summary.framesOnExtraInterfaces, "frame"), Analyzer::kMaxInterfaces);
    }
    if (summary.untimedFrames > 0) {
        text += std::format("{} without a timestamp: timeouts were not checked for {}\n",
                            counted(summary.untimedFrames, "frame"), summary.untimedFrames == 1 ? "it" : "them");
    }
    return text;
}

nlohmann::json toJson(std::string_view interface, const Finding& finding) {
    nlohmann::json frames = nlohmann::json::array();
    for (const Frame& frame : finding.frames) {
        frames.push_back(toJson(frame));
    }
    return {{"type", "finding"},
            {"severity", severityText(finding.severity)},
            {"kind", finding.kind},
            {"interface", interface},
            {"conversation", finding.conversation},
            {"explanation", finding.explanation},
            {"frames", std::move(frames)}};
}

nlohmann::json toJson(const Summary& summary) {
    return {{"type", "summary"},
            {"dataFrames", summary.dataFrames},
            {"untimedFrames", summary.untimedFrames},
            {"otherFrames", summary.otherFrames},
            {"malformedLines", summary.malformedLines},
            {"firstMalformedLine", summary.firstMalformedLine},
            {"framesOnExtraInterfaces", summary.framesOnExtraInterfaces},
            {"problems", summary.problems},
            {"notes", summary.notes}};
}

std::string toLine(const nlohmann::json& value) {
    constexpr int kNoIndent = -1;
    return value.dump(kNoIndent, ' ', false, nlohmann::json::error_handler_t::replace);
}

}  // namespace canwhy
