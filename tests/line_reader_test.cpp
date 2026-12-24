#include "line_reader.hpp"

#include <gtest/gtest.h>

#include <sstream>
#include <string>

namespace canwhy {
namespace {

std::vector<std::string> linesOf(const std::string& text, std::size_t bufferSize = LineReader::kDefaultBufferSize) {
    std::istringstream input(text);
    LineReader reader(input, bufferSize);
    std::vector<std::string> lines;
    while (const auto line = reader.next()) {
        lines.emplace_back(*line);
    }
    return lines;
}

TEST(LineReader, SplitsAStreamIntoLines) {
    EXPECT_EQ(linesOf("one\n\nthree\n"), (std::vector<std::string>{"one", "", "three"}));
}

TEST(LineReader, TheLastLineNeedsNoNewline) {
    EXPECT_EQ(linesOf("one\ntwo"), (std::vector<std::string>{"one", "two"}));
}

TEST(LineReader, AnEmptyStreamHasNoLines) { EXPECT_TRUE(linesOf("").empty()); }

TEST(LineReader, KeepsLinesWholeAcrossRefills) {
    EXPECT_EQ(linesOf("abcde\nfghij\nkl\n", 7), (std::vector<std::string>{"abcde", "fghij", "kl"}));
}

TEST(LineReader, CutsALineThatDoesNotFit) {
    EXPECT_EQ(linesOf("0123456789abcdef\nok\n", 4), (std::vector<std::string>{"0123", "ok"}));
    EXPECT_EQ(linesOf("0123456789", 4), (std::vector<std::string>{"0123"}));
}

}  // namespace
}  // namespace canwhy
