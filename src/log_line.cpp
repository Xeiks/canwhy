#include "log_line.hpp"

#include <charconv>
#include <cstddef>
#include <optional>

namespace canwhy {
namespace {

constexpr std::size_t kMaxInterfaceLength = 15;  // IFNAMSIZ in linux/if.h without the final zero
constexpr std::size_t kStandardIdDigits = 3;
constexpr std::size_t kExtendedIdDigits = 8;
constexpr std::uint32_t kMaxStandardId = 0x7FF;
constexpr std::uint32_t kMaxExtendedId = 0x1FFFFFFF;
constexpr std::uint32_t kErrorFrameFlag = 0x20000000;  // CAN_ERR_FLAG in linux/can.h

constexpr std::size_t kMaxSecondsDigits = 12;  // keeps microseconds far from the limit of 64 bits
constexpr std::size_t kMicrosecondDigits = 6;
constexpr std::size_t kNanosecondDigits = 9;

constexpr std::string_view kSpaces = " \t\r";

std::string_view trimStart(std::string_view text) {
    const std::size_t start = text.find_first_not_of(kSpaces);
    return start == std::string_view::npos ? std::string_view{} : text.substr(start);
}

std::string_view takeWord(std::string_view& text) {
    text = trimStart(text);
    const std::string_view word = text.substr(0, text.find_first_of(kSpaces));
    text.remove_prefix(word.size());
    return word;
}

template <typename Number>
std::optional<Number> parseNumber(std::string_view digits, int base) {
    Number number{};
    const char* end = digits.data() + digits.size();
    const auto [stopped, error] = std::from_chars(digits.data(), end, number, base);
    return error == std::errc{} && stopped == end ? std::optional(number) : std::nullopt;
}

std::optional<Timestamp> parseTimestamp(std::string_view text) {
    const std::size_t dot = text.find('.');
    if (dot == std::string_view::npos || dot > kMaxSecondsDigits) {
        return std::nullopt;
    }
    std::string_view fraction = text.substr(dot + 1);
    if (fraction.size() > kNanosecondDigits) {
        return std::nullopt;
    }
    fraction = fraction.substr(0, kMicrosecondDigits);
    const auto seconds = parseNumber<std::uint64_t>(text.substr(0, dot), 10);
    auto microseconds = parseNumber<std::uint32_t>(fraction, 10);
    if (!seconds || !microseconds) {
        return std::nullopt;
    }
    for (std::size_t digits = fraction.size(); digits < kMicrosecondDigits; ++digits) {
        *microseconds *= 10;
    }
    return std::chrono::seconds(*seconds) + Timestamp(*microseconds);
}

// Takes "(seconds.fraction)" off the text. Returns false when a timestamp is there but broken.
bool takeTimestamp(std::string_view& text, Frame& frame) {
    text = trimStart(text);
    if (!text.starts_with('(')) {
        return true;
    }
    const std::size_t end = text.find(')');
    if (end == std::string_view::npos) {
        return false;
    }
    const auto time = parseTimestamp(text.substr(1, end - 1));
    text.remove_prefix(end + 1);
    frame.time = time.value_or(Timestamp{});
    frame.timed = time.has_value();
    return frame.timed;
}

// DataFrame or OtherFrame when the identifier is valid.
LineKind parseId(std::string_view digits, CanId& id) {
    const auto value = parseNumber<std::uint32_t>(digits, 16);
    if (!value) {
        return LineKind::Malformed;
    }
    if (digits.size() == kStandardIdDigits && *value <= kMaxStandardId) {
        id = {*value, false};
        return LineKind::DataFrame;
    }
    if (digits.size() == kExtendedIdDigits && *value <= kMaxExtendedId) {
        id = {*value, true};
        return LineKind::DataFrame;
    }
    if (digits.size() == kExtendedIdDigits && *value <= (kErrorFrameFlag | kMaxExtendedId)) {
        return LineKind::OtherFrame;
    }
    return LineKind::Malformed;
}

bool appendByte(std::string_view digits, Frame& frame) {
    const auto byte = parseNumber<std::uint8_t>(digits, 16);
    if (digits.size() != 2 || !byte || frame.length == kMaxFrameLength) {
        return false;
    }
    frame.data[frame.length++] = *byte;
    return true;
}

// candump -8 adds "_9" to "_F" to eight bytes when the length code on the wire was above 8.
void dropRawLengthCode(std::string_view& data) {
    constexpr std::size_t kFullData = 2 * kMaxFrameLength;
    if (data.size() == kFullData + 2 && data[kFullData] == '_') {
        data = data.substr(0, kFullData);
    }
}

// "7E0#023E00", the word that `candump -l` writes for a frame.
LineKind parseCompactFrame(std::string_view word, Frame& frame) {
    const std::size_t hash = word.find('#');
    const LineKind kind = parseId(word.substr(0, hash), frame.id);
    std::string_view data = word.substr(hash + 1);
    if (kind != LineKind::DataFrame) {
        return kind;
    }
    if (data.starts_with('#') || data.starts_with('R')) {
        return LineKind::OtherFrame;
    }
    dropRawLengthCode(data);
    for (; !data.empty(); data.remove_prefix(2)) {
        if (data.size() == 1 || !appendByte(data.substr(0, 2), frame)) {
            return LineKind::Malformed;
        }
    }
    return LineKind::DataFrame;
}

bool isClassicLength(std::string_view word) {
    return word.size() == 3 && word[0] == '[' && word[1] >= '0' && word[1] <= '8' && word[2] == ']';
}

bool isCanFdLength(std::string_view word) { return word.size() == 4 && word.front() == '[' && word.back() == ']'; }

// "7E0   [3]  02 3E 00", the way candump prints a frame to the console.
LineKind parseConsoleFrame(std::string_view idWord, std::string_view rest, Frame& frame) {
    const LineKind kind = parseId(idWord, frame.id);
    if (kind != LineKind::DataFrame) {
        return kind;
    }
    const std::string_view length = takeWord(rest);
    rest = trimStart(rest);
    if (isCanFdLength(length) || rest.starts_with("remote request")) {
        return LineKind::OtherFrame;
    }
    if (!isClassicLength(length)) {
        return LineKind::Malformed;
    }
    for (int bytes = length[1] - '0'; bytes > 0; --bytes) {
        if (!appendByte(takeWord(rest), frame)) {
            return LineKind::Malformed;
        }
    }
    rest = trimStart(rest);
    const bool endsOrShowsText = rest.empty() || rest.starts_with('\'');  // candump -a repeats the data as text
    return endsOrShowsText ? LineKind::DataFrame : LineKind::Malformed;
}

bool isDirection(std::string_view word) { return word.empty() || word == "R" || word == "T"; }  // candump -x

}  // namespace

LogLine parseLogLine(std::string_view text) {
    LogLine line;
    if (trimStart(text).empty()) {
        line.kind = LineKind::Blank;
        return line;
    }
    if (!takeTimestamp(text, line.frame)) {
        return line;
    }
    line.interface = takeWord(text);
    const std::string_view word = takeWord(text);
    if (line.interface.size() > kMaxInterfaceLength || word.empty()) {
        return line;
    }
    if (word.find('#') == std::string_view::npos) {
        line.kind = parseConsoleFrame(word, text, line.frame);
    } else if (isDirection(takeWord(text))) {
        line.kind = parseCompactFrame(word, line.frame);
    }
    return line;
}

}  // namespace canwhy
