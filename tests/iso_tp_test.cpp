#include "iso_tp.hpp"

#include <gtest/gtest.h>

#include <format>
#include <numeric>

#include "log_text.hpp"

namespace canwhy {
namespace {

using namespace std::chrono_literals;

constexpr CanId kTester{0x7E0, false};
constexpr CanId kEcu{0x7E8, false};

struct Outcome {
    std::vector<IsoTpMessage> messages;
    std::vector<Finding> findings;
};

// Follows a conversation between 7E0 and 7E8, then lets `silence` pass and ends the log.
Outcome follow(const std::string& log, std::chrono::microseconds silence = 0us) {
    Outcome outcome;
    IsoTpTransport transport([&outcome](const Finding& finding) { outcome.findings.push_back(finding); });
    Timestamp now{};
    for (const Frame& frame : framesOf(log)) {
        now = frame.time;
        transport.expire(now);
        if (auto message = transport.handle(frame, frame.id == kTester ? kEcu : kTester)) {
            outcome.messages.push_back(std::move(*message));
        }
    }
    transport.expire(now + silence);
    transport.finish();
    return outcome;
}

// 20 bytes in three frames, 01 to 14 in hexadecimal.
const std::string kFirst = "(1.000) can0 7E0#1014010203040506\n";
const std::string kClearToSend = "(1.010) can0 7E8#300000\n";
const std::string kSecond = "(1.020) can0 7E0#210708090A0B0C0D\n";
const std::string kThird = "(1.030) can0 7E0#220E0F1011121314\n";

Bytes countedBytes(std::size_t count) {
    Bytes bytes(count);
    std::iota(bytes.begin(), bytes.end(), std::uint8_t{1});
    return bytes;
}

TEST(IsoTp, ReadsASingleFrame) {
    const Outcome outcome = follow("(1.0) can0 7E0#021001CCCCCCCCCC");
    ASSERT_EQ(outcome.messages.size(), 1U);
    EXPECT_TRUE(outcome.messages[0].complete);
    EXPECT_EQ(outcome.messages[0].payload, (Bytes{0x10, 0x01}));
    EXPECT_EQ(outcome.messages[0].sender, kTester);
    EXPECT_EQ(outcome.messages[0].receiver, kEcu);
    EXPECT_TRUE(outcome.findings.empty());
}

TEST(IsoTp, RebuildsAMessageFromSeveralFrames) {
    const Outcome outcome = follow(kFirst + kClearToSend + kSecond + kThird, 10s);
    ASSERT_EQ(outcome.messages.size(), 2U);
    EXPECT_FALSE(outcome.messages[0].complete);
    EXPECT_EQ(outcome.messages[0].payload, countedBytes(6));
    EXPECT_TRUE(outcome.messages[1].complete);
    EXPECT_EQ(outcome.messages[1].payload, countedBytes(20));
    EXPECT_EQ(outcome.messages[1].first.line, 1U);
    EXPECT_EQ(outcome.messages[1].last.line, 4U);
    EXPECT_TRUE(outcome.findings.empty());
}

TEST(IsoTp, LeavesThePaddingOfTheLastFrameOut) {
    const Outcome outcome = follow(
        "(1.0) can0 7E0#1008010203040506\n"
        "(1.1) can0 7E8#30\n(1.1) can0 7E8#300000CCCCCCCCCC\n"
        "(1.2) can0 7E0#210708CCCCCCCCCC\n");
    ASSERT_EQ(outcome.messages.size(), 2U);
    EXPECT_EQ(outcome.messages[1].payload, countedBytes(8));
}

// A message of `frames` consecutive frames, with the numbers going round after 15.
std::string longTransfer(int frames) {
    std::string log = std::format("(1.000) can0 7E0#1{:03X}010203040506\n", 6 + 7 * frames) + kClearToSend;
    for (int i = 1; i <= frames; ++i) {
        log += std::format("(1.{:03}) can0 7E0#2{:X}00000000000000\n", 100 + i, i % 16);
    }
    return log;
}

TEST(IsoTp, SequenceNumbersGoRoundAfterFifteen) {
    const Outcome outcome = follow(longTransfer(40));
    ASSERT_EQ(outcome.messages.size(), 2U);
    EXPECT_EQ(outcome.messages[1].payload.size(), 6U + 7 * 40);
    EXPECT_TRUE(outcome.findings.empty());
}

TEST(IsoTp, ReadsLengthsAbove4095) {
    const Outcome outcome =
        follow("(1.0) can0 7E0#1000000010000102\n" + kClearToSend + "(1.1) can0 7E0#2103040506070809\n");
    ASSERT_EQ(outcome.messages.size(), 1U);
    EXPECT_EQ(outcome.messages[0].payload, countedBytes(2));
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kRecordingEnds});
    EXPECT_NE(outcome.findings[0].explanation.find("9 of 4096 bytes"), std::string::npos)
        << outcome.findings[0].explanation;
}

TEST(IsoTp, KeepsOnlyTheStartOfAHugeMessage) {
    IsoTpTransport transport([](const Finding& finding) { ADD_FAILURE() << finding.explanation; });
    const std::size_t length = IsoTpTransport::kMaxKeptPayload + 100;
    Frame frame = framesOf(std::format("(1.0) can0 7E0#1000{:08X}0102", length)).front();
    transport.handle(frame, kEcu);
    transport.handle(framesOf(kClearToSend).front(), kTester);
    std::optional<IsoTpMessage> message;
    for (std::size_t sent = 2, sequence = 1; sent < length; sent += 7, ++sequence) {
        frame.data = {static_cast<std::uint8_t>(0x20 | (sequence % 16))};
        message = transport.handle(frame, kEcu);
    }
    ASSERT_TRUE(message && message->complete);
    EXPECT_EQ(message->payload.size(), IsoTpTransport::kMaxKeptPayload);
}

TEST(IsoTp, FollowsBothDirectionsAtOnce) {
    const Outcome outcome = follow(kFirst + "(1.001) can0 7E8#1008010203040506\n" + kClearToSend +
                                   "(1.011) can0 7E0#300000\n" + "(1.012) can0 7E8#210708\n" + kSecond + kThird);
    ASSERT_EQ(outcome.messages.size(), 4U);
    EXPECT_EQ(outcome.messages[2].sender, kEcu);
    EXPECT_EQ(outcome.messages[2].payload, countedBytes(8));
    EXPECT_EQ(outcome.messages[3].sender, kTester);
    EXPECT_EQ(outcome.messages[3].payload, countedBytes(20));
    EXPECT_TRUE(outcome.findings.empty());
}

TEST(IsoTp, IgnoresFramesThatAreNoIsoTp) {
    for (const char* text : {
             "7E0#",
             "7E0#00",
             "7E0#0801020304050607",
             "7E0#0401",
             "7E0#10",
             "7E0#10140102",
             "7E0#1007010203040506",
             "7E0#1000000000070102",
             "7E0#2101020304050607",
             "7E0#300000",
             "7E0#4001",
         }) {
        const Outcome outcome = follow(std::string("(1.0) can0 ") + text, 10s);
        EXPECT_TRUE(outcome.messages.empty()) << text;
        EXPECT_TRUE(outcome.findings.empty()) << text;
    }
}

TEST(IsoTp, ReportsAFirstFrameNobodyAnswers) {
    const Outcome outcome = follow(kFirst, 1001ms);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kNoFlowControl});
    EXPECT_EQ(outcome.findings[0].severity, Severity::Problem);
    EXPECT_EQ(outcome.findings[0].conversation, "7E0 -> 7E8");
    EXPECT_EQ(linesOf(outcome.findings[0]), Lines{1});
    EXPECT_NE(outcome.findings[0].explanation.find("1000 ms"), std::string::npos);
}

TEST(IsoTp, FlowControlMayTakeASecond) {
    EXPECT_TRUE(follow(kFirst + "(2.000) can0 7E8#300000\n(2.1) can0 7E0#210708090A0B0C0D\n"
                                "(2.2) can0 7E0#220E0F1011121314\n")
                    .findings.empty());
}

TEST(IsoTp, ReportsASenderThatDoesNotWaitForFlowControl) {
    const Outcome outcome = follow(kFirst + kSecond + kThird);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kNoFlowControl});
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 2}));
    EXPECT_EQ(outcome.messages.back().payload, countedBytes(20));
}

TEST(IsoTp, WaitFramesExtendTheTime) {
    const std::string waits = "(1.9) can0 7E8#310000\n(2.8) can0 7E8#310000\n";
    EXPECT_TRUE(follow(kFirst + waits +
                       "(3.7) can0 7E8#300000\n(3.8) can0 7E0#210708090A0B0C0D\n(3.9) can0 7E0#220E0F1011121314\n")
                    .findings.empty());

    const Outcome outcome = follow(kFirst + waits, 1001ms);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kNoFlowControl});
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 3}));
    EXPECT_NE(outcome.findings[0].explanation.find("wait"), std::string::npos);
}

TEST(IsoTp, ReportsMissingConsecutiveFrames) {
    const Outcome outcome = follow(kFirst + kClearToSend + kThird, 10s);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kWrongSequence});
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 2, 3}));
    EXPECT_NE(outcome.findings[0].explanation.find("frame 1 was expected, 2 came"), std::string::npos);
    EXPECT_NE(outcome.findings[0].explanation.find("missing"), std::string::npos);
    EXPECT_EQ(outcome.messages.size(), 1U);
}

TEST(IsoTp, ReportsARepeatedConsecutiveFrame) {
    const Outcome outcome = follow(kFirst + kClearToSend + kSecond + kSecond + kThird, 10s);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kWrongSequence});
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 3, 4}));
    EXPECT_NE(outcome.findings[0].explanation.find("twice"), std::string::npos);
}

TEST(IsoTp, ReportsASenderThatStops) {
    const Outcome outcome = follow(kFirst + kClearToSend + kSecond, 1001ms);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kConsecutiveTimeout});
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 3}));
    EXPECT_NE(outcome.findings[0].explanation.find("13 of 20 bytes"), std::string::npos);
}

TEST(IsoTp, ReportsASenderThatNeverStarts) {
    EXPECT_EQ(kindsOf(follow(kFirst + kClearToSend, 1001ms).findings), Kinds{finding_kind::kConsecutiveTimeout});
}

TEST(IsoTp, ConsecutiveFramesMayTakeASecond) {
    EXPECT_TRUE(follow(kFirst + kClearToSend + kSecond + "(2.020) can0 7E0#220E0F1011121314\n").findings.empty());
    EXPECT_EQ(kindsOf(follow(kFirst + kClearToSend + kSecond + "(2.021) can0 7E0#220E0F1011121314\n").findings),
              Kinds{finding_kind::kConsecutiveTimeout});
}

TEST(IsoTp, WaitsForFlowControlAfterEachBlock) {
    const std::string oneByOne = "(1.010) can0 7E8#300100\n";
    EXPECT_TRUE(follow(kFirst + oneByOne + kSecond + "(1.025) can0 7E8#300100\n" + kThird, 10s).findings.empty());

    const Outcome outcome = follow(kFirst + oneByOne + kSecond, 1001ms);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kNoFlowControl});
    EXPECT_NE(outcome.findings[0].explanation.find("13 of 20 bytes"), std::string::npos);
}

TEST(IsoTp, ReportsASenderThatIgnoresTheBlockSize) {
    const Outcome outcome = follow(kFirst + "(1.010) can0 7E8#300100\n" + kSecond + kThird);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kBlockSizeIgnored});
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 3, 4}));
    EXPECT_EQ(outcome.messages.back().payload, countedBytes(20));
}

TEST(IsoTp, ReportsASenderThatIgnoresTheSeparationTimeOnce) {
    // 20 ms were asked for, 10 ms were left, for each of the frames.
    const Outcome outcome = follow("(1.000) can0 7E0#1019010203040506\n(1.010) can0 7E8#300014\n" + kSecond + kThird +
                                   "(1.040) can0 7E0#2315161718190000\n");
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kSeparationTimeIgnored});
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 3, 4}));
    EXPECT_NE(outcome.findings[0].explanation.find("10 ms"), std::string::npos);
    EXPECT_NE(outcome.findings[0].explanation.find("20 ms"), std::string::npos);
    EXPECT_TRUE(outcome.messages.back().complete);
}

// The gap between two consecutive frames is 10 ms.
bool separationIsKept(const std::string& separationByte) {
    return follow(kFirst + "(1.010) can0 7E8#3000" + separationByte + "\n" + kSecond + kThird).findings.empty();
}

TEST(IsoTp, UnderstandsEverySeparationTime) {
    EXPECT_TRUE(separationIsKept("0A"));
    EXPECT_TRUE(separationIsKept("0B"));  // within the tolerance for timestamps
    EXPECT_FALSE(separationIsKept("0C"));
    EXPECT_FALSE(separationIsKept("7F"));
    EXPECT_TRUE(separationIsKept("F9"));   // 0.9 ms
    EXPECT_FALSE(separationIsKept("80"));  // reserved, counts as 127 ms
    EXPECT_FALSE(separationIsKept("F0"));
    EXPECT_FALSE(separationIsKept("FA"));
}

TEST(IsoTp, ReadsSeparationTimesBelowAMillisecond) {
    const auto findings = [](const char* third) {
        return follow(kFirst + "(1.010) can0 7E8#3000F5\n" + kSecond + third + " can0 7E0#220E0F1011121314\n").findings;
    };
    EXPECT_TRUE(findings("(1.020500)").empty());
    ASSERT_EQ(findings("(1.020300)").size(), 1U);
    EXPECT_NE(findings("(1.020300)")[0].explanation.find("0.3 ms"), std::string::npos);
}

TEST(IsoTp, EqualTimestampsSayNothingAboutTheSeparationTime) {
    EXPECT_TRUE(follow("can0 7E0 [8] 10 14 01 02 03 04 05 06\ncan0 7E8 [3] 30 00 14\n"
                       "can0 7E0 [8] 21 07 08 09 0A 0B 0C 0D\ncan0 7E0 [8] 22 0E 0F 10 11 12 13 14\n")
                    .findings.empty());
}

TEST(IsoTp, TheSeparationTimeIsNotCountedAcrossBlocks) {
    EXPECT_TRUE(
        follow(kFirst + "(1.010) can0 7E8#300114\n" + kSecond + "(1.021) can0 7E8#300114\n" + kThird).findings.empty());
}

TEST(IsoTp, ReportsATransferCutOffByANewOne) {
    for (const char* next : {"(1.025) can0 7E0#023E00\n", "(1.025) can0 7E0#1008010203040506\n"}) {
        const Outcome outcome = follow(kFirst + kClearToSend + kSecond + next);
        ASSERT_FALSE(outcome.findings.empty());
        EXPECT_EQ(outcome.findings[0].kind, finding_kind::kInterrupted);
        EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 3, 4}));
        EXPECT_NE(outcome.findings[0].explanation.find("13 of 20 bytes"), std::string::npos);
        EXPECT_EQ(outcome.messages.back().first.line, 4U);
    }
}

TEST(IsoTp, ReportsAReceiverThatRunsOutOfSpace) {
    const Outcome outcome = follow(kFirst + "(1.010) can0 7E8#320000\n", 10s);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kOverflow});
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 2}));
    EXPECT_NE(outcome.findings[0].explanation.find("20 bytes"), std::string::npos);
}

TEST(IsoTp, DoesNotJudgeWhatTheRecordingCutsOff) {
    const Outcome outcome = follow(kFirst + kClearToSend + kSecond, 1000ms);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kRecordingEnds});
    EXPECT_EQ(outcome.findings[0].severity, Severity::Note);
}

}  // namespace
}  // namespace canwhy
