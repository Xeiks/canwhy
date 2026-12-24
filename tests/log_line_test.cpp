#include "log_line.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <vector>

namespace canwhy {
namespace {

using namespace std::chrono_literals;

std::vector<std::uint8_t> dataOf(const LogLine& line) {
    const auto bytes = line.frame.bytes();
    return {bytes.begin(), bytes.end()};
}

TEST(LogLine, ReadsTheLogFileFormat) {
    const LogLine line = parseLogLine("(1436509052.249713) vcan0 044#2A366D");
    EXPECT_EQ(line.kind, LineKind::DataFrame);
    EXPECT_EQ(line.interface, "vcan0");
    EXPECT_TRUE(line.frame.timed);
    EXPECT_EQ(line.frame.time, 1436509052249713us);
    EXPECT_EQ(line.frame.id, (CanId{0x044, false}));
    EXPECT_EQ(dataOf(line), (std::vector<std::uint8_t>{0x2A, 0x36, 0x6D}));
}

TEST(LogLine, ReadsTheConsoleFormat) {
    const LogLine line = parseLogLine("  can1  18DAF110   [3]  02 7E 00");
    EXPECT_EQ(line.kind, LineKind::DataFrame);
    EXPECT_EQ(line.interface, "can1");
    EXPECT_FALSE(line.frame.timed);
    EXPECT_EQ(line.frame.id, (CanId{0x18DAF110, true}));
    EXPECT_EQ(dataOf(line), (std::vector<std::uint8_t>{0x02, 0x7E, 0x00}));
}

TEST(LogLine, ReadsTheConsoleFormatWithATimestampAndText) {
    const LogLine line = parseLogLine(" (0000000012.000340)  can0  7E8   [4]  41 20 62 0D   'A b.'");
    EXPECT_EQ(line.kind, LineKind::DataFrame);
    EXPECT_EQ(line.frame.time, 12000340us);
    EXPECT_EQ(dataOf(line), (std::vector<std::uint8_t>{0x41, 0x20, 0x62, 0x0D}));
}

TEST(LogLine, ReadsWhatNewerCandumpAdds) {
    EXPECT_EQ(parseLogLine("(1.000000001) can0 123#00").frame.time, 1s);            // -N, nanoseconds
    EXPECT_EQ(parseLogLine("(1.000000) can0 123#00 R").kind, LineKind::DataFrame);  // -x, direction
    EXPECT_EQ(parseLogLine("(1.0) can0 123#1122334455667788_F").frame.length, 8);   // -8, raw length code
}

TEST(LogLine, FractionsOfASecondMayBeShort) { EXPECT_EQ(parseLogLine("(3.5) can0 123#").frame.time, 3500ms); }

TEST(LogLine, AcceptsFramesWithoutData) {
    EXPECT_EQ(parseLogLine("(1.0) can0 123#").kind, LineKind::DataFrame);
    EXPECT_EQ(parseLogLine("can0 123 [0]").kind, LineKind::DataFrame);
}

TEST(LogLine, IgnoresACarriageReturn) {
    EXPECT_EQ(parseLogLine("(1.0) can0 123#1122\r").frame.length, 2);
    EXPECT_EQ(parseLogLine("\r").kind, LineKind::Blank);
    EXPECT_EQ(parseLogLine("").kind, LineKind::Blank);
}

TEST(LogLine, SetsOtherFramesApart) {
    for (const char* text : {
             "(1.0) can0 123##1112233",
             "(1.0) can0 123#R",
             "(1.0) can0 123#R8",
             "(1.0) can0 20000088#0000000000000000",
             "can0  123  [12]  00 11 22 33 44 55 66 77 88 99 AA BB",
             "can0  123  [08]  00 11 22 33 44 55 66 77",
             "can0  123   [4]  remote request",
             "can0  20000088   [8]  00 00 00 00 00 00 00 00   ERRORFRAME",
         }) {
        EXPECT_EQ(parseLogLine(text).kind, LineKind::OtherFrame) << text;
    }
}

TEST(LogLine, RejectsWhatItCannotUnderstand) {
    for (const char* text : {
             "hello",
             "(1.0)",
             "(1.0) can0",
             "(1.0 can0 123#00",
             "(1) can0 123#00",
             "(.5) can0 123#00",
             "(1.x) can0 123#00",
             "(1.0000000001) can0 123#00",
             "(99999999999999999999.0) can0 123#00",
             "(1.0) can0 #00",
             "(1.0) can0 12#00",
             "(1.0) can0 1234#00",
             "(1.0) can0 800#00",
             "(1.0) can0 80000000#00",
             "(1.0) can0 12G#00",
             "(1.0) can0 123#0",
             "(1.0) can0 123#0G",
             "(1.0) can0 123#112233445566778899",
             "(1.0) can0 123#11_9",
             "(1.0) can0 123#00 trailing",
             "(1.0) an-interface-with-a-long-name 123#00",
             "can0 123 [2] 00",
             "can0 123 [1] 00 11",
             "can0 123 [1] 000",
             "can0 123 [9] 00 11 22 33 44 55 66 77 88",
             "can0 123 [x] 00",
             "can0 123 8 00",
         }) {
        EXPECT_EQ(parseLogLine(text).kind, LineKind::Malformed) << text;
    }
}

}  // namespace
}  // namespace canwhy
