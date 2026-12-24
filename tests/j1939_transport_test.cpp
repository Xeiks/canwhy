#include "j1939_transport.hpp"

#include <gtest/gtest.h>

#include <format>
#include <numeric>

#include "log_text.hpp"

namespace canwhy {
namespace {

using namespace std::chrono_literals;

struct Outcome {
    std::vector<J1939Message> messages;
    std::vector<Finding> findings;
};

Outcome follow(const std::string& log, std::chrono::microseconds silence = 0us) {
    Outcome outcome;
    J1939Transport transport([&outcome](const Finding& finding) { outcome.findings.push_back(finding); });
    Timestamp now{};
    for (const Frame& frame : framesOf(log)) {
        now = frame.time;
        transport.expire(now);
        if (auto message = transport.handle(frame, parseJ1939Id(frame.id))) {
            outcome.messages.push_back(std::move(*message));
        }
    }
    transport.expire(now + silence);
    transport.finish();
    return outcome;
}

Bytes countedBytes(std::size_t count) {
    Bytes bytes(count);
    std::iota(bytes.begin(), bytes.end(), std::uint8_t{1});
    return bytes;
}

// 20 bytes of PGN 0xFECA from address 0x21 to everybody.
const std::string kBam = "(1.000) can0 1CECFF21#20140003FFCAFE00\n";
const std::string kPacket1 = "(1.050) can0 1CEBFF21#0101020304050607\n";
const std::string kPacket2 = "(1.100) can0 1CEBFF21#0208090A0B0C0D0E\n";
const std::string kPacket3 = "(1.150) can0 1CEBFF21#030F1011121314FF\n";

// The same 20 bytes of PGN 0xEF00 from address 0x21 to address 0x10.
const std::string kRequest = "(1.000) can0 1CEC1021#10140003FF00EF00\n";
const std::string kClearance = "(1.010) can0 1CEC2110#110301FFFF00EF00\n";
const std::string kData1 = "(1.020) can0 1CEB1021#0101020304050607\n";
const std::string kData2 = "(1.030) can0 1CEB1021#0208090A0B0C0D0E\n";
const std::string kData3 = "(1.040) can0 1CEB1021#030F1011121314FF\n";
const std::string kAcknowledgement = "(1.050) can0 1CEC2110#13140003FF00EF00\n";

TEST(J1939Id, SplitsTheIdentifier) {
    const J1939Id broadcast = parseJ1939Id({0x18FECA21, true});
    EXPECT_EQ(broadcast.pgn, 0xFECAU);
    EXPECT_EQ(broadcast.source, 0x21);
    EXPECT_EQ(broadcast.destination, kGlobalAddress);

    const J1939Id directed = parseJ1939Id({0x1DEF1021, true});  // with the data page bit
    EXPECT_EQ(directed.pgn, 0x1EF00U);
    EXPECT_EQ(directed.source, 0x21);
    EXPECT_EQ(directed.destination, 0x10);

    EXPECT_EQ(parseJ1939Id({0x18F00021, true}).pgn, 0xF000U);  // the first one that has no destination
}

TEST(J1939Transport, RebuildsABroadcast) {
    const Outcome outcome = follow(kBam + kPacket1 + kPacket2 + kPacket3, 10s);
    ASSERT_EQ(outcome.messages.size(), 1U);
    EXPECT_EQ(outcome.messages[0].pgn, 0xFECAU);
    EXPECT_EQ(outcome.messages[0].source, 0x21);
    EXPECT_EQ(outcome.messages[0].destination, kGlobalAddress);
    EXPECT_EQ(outcome.messages[0].payload, countedBytes(20));
    EXPECT_EQ(outcome.messages[0].last.line, 4U);
    EXPECT_TRUE(outcome.findings.empty());
}

TEST(J1939Transport, RebuildsAMessageBetweenTwoNodes) {
    const Outcome outcome = follow(kRequest + kClearance + kData1 + kData2 + kData3 + kAcknowledgement, 10s);
    ASSERT_EQ(outcome.messages.size(), 1U);
    EXPECT_EQ(outcome.messages[0].pgn, 0xEF00U);
    EXPECT_EQ(outcome.messages[0].destination, 0x10);
    EXPECT_EQ(outcome.messages[0].payload, countedBytes(20));
    EXPECT_TRUE(outcome.findings.empty());
}

TEST(J1939Transport, FollowsClearanceInSmallSteps) {
    const Outcome outcome =
        follow(kRequest + "(1.010) can0 1CEC2110#110201FFFF00EF00\n" + kData1 + kData2 +
                   "(2.200) can0 1CEC2110#110103FFFF00EF00\n(2.300) can0 1CEB1021#030F1011121314FF\n"
                   "(2.400) can0 1CEC2110#13140003FF00EF00\n",
               10s);
    ASSERT_EQ(outcome.messages.size(), 1U);
    EXPECT_EQ(outcome.messages[0].payload, countedBytes(20));
    EXPECT_TRUE(outcome.findings.empty());
}

TEST(J1939Transport, AcceptsAPacketThatTheReceiverAskedForAgain) {
    const Outcome outcome =
        follow(kRequest + kClearance + kData1 + kData2 + kData3 +
                   "(1.050) can0 1CEC2110#110202FFFF00EF00\n"
                   "(1.060) can0 1CEB1021#0208090A0B0C0D0E\n(1.070) can0 1CEB1021#030F1011121314FF\n"
                   "(1.080) can0 1CEC2110#13140003FF00EF00\n",
               10s);
    EXPECT_TRUE(outcome.findings.empty());
    ASSERT_EQ(outcome.messages.size(), 1U);
    EXPECT_EQ(outcome.messages[0].payload, countedBytes(20));
}

TEST(J1939Transport, FollowsSeveralSendersAtOnce) {
    const Outcome outcome = follow(kBam + "(1.001) can0 1CECFF22#20090002FF00FF00\n" + kPacket1 +
                                   "(1.051) can0 1CEBFF22#0101020304050607\n(1.099) can0 1CEBFF22#020809FFFFFFFFFF\n" +
                                   kPacket2 + kPacket3);
    ASSERT_EQ(outcome.messages.size(), 2U);
    EXPECT_EQ(outcome.messages[0].source, 0x22);
    EXPECT_EQ(outcome.messages[0].payload, countedBytes(9));
    EXPECT_EQ(outcome.messages[1].source, 0x21);
    EXPECT_TRUE(outcome.findings.empty());
}

TEST(J1939Transport, IgnoresWhatDoesNotFit) {
    for (const char* text : {
             "1CEBFF21#0101020304050607",  // data that nobody announced
             "1CECFF21#20140003FFCA",      // too short
             "1CECFF21#20140004FFCAFE00",  // 20 bytes don't take 4 packets
             "1CECFF21#20000000FFCAFE00",
             "1CECFF21#20FA06FFFFCAFE00",  // 1786 bytes
             "1CEC1021#110301FFFF00EF00",  // clearance for nothing
             "1CEC1021#13140003FF00EF00",
             "1CECFF21#10140003FFCAFE00",  // a request to everybody
             "1CEC1021#20140003FFCAFE00",  // a broadcast to one node
             "1CECFF21#99140003FFCAFE00",
         }) {
        const Outcome outcome = follow(std::string("(1.0) can0 ") + text, 10s);
        EXPECT_TRUE(outcome.messages.empty()) << text;
        EXPECT_TRUE(outcome.findings.empty()) << text;
    }
}

TEST(J1939Transport, AcceptsTheLongestMessage) {
    std::string log = "(1.0) can0 1CECFF21#20F906FFFFCAFE00\n";
    for (int packet = 1; packet <= 255; ++packet) {
        log += std::format("(1.0) can0 1CEBFF21#{:02X}00000000000000\n", packet);
    }
    const Outcome outcome = follow(log);
    ASSERT_EQ(outcome.messages.size(), 1U);
    EXPECT_EQ(outcome.messages[0].payload.size(), 1785U);
}

TEST(J1939Transport, ReportsAMissingPacketOfABroadcast) {
    const Outcome outcome = follow(kBam + kPacket1 + kPacket3, 10s);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kMissingPacket});
    EXPECT_EQ(outcome.findings[0].conversation, "0x21 -> everybody, PGN 65226 (0xFECA)");
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 2, 3}));
    EXPECT_NE(outcome.findings[0].explanation.find("Packet 2 of 3"), std::string::npos);
    EXPECT_TRUE(outcome.messages.empty());
}

TEST(J1939Transport, AMissingPacketBetweenTwoNodesCanBeSentAgain) {
    const Outcome outcome =
        follow(kRequest + kClearance + kData1 + kData3 +
                   "(1.050) can0 1CEC2110#110202FFFF00EF00\n"
                   "(1.060) can0 1CEB1021#0208090A0B0C0D0E\n(1.070) can0 1CEB1021#030F1011121314FF\n"
                   "(1.080) can0 1CEC2110#13140003FF00EF00\n",
               10s);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kMissingPacket});
    ASSERT_EQ(outcome.messages.size(), 1U);
    EXPECT_EQ(outcome.messages[0].payload, countedBytes(20));
}

TEST(J1939Transport, ReportsARepeatedPacketOnceAndGoesOn) {
    const Outcome outcome = follow(kBam + kPacket1 + kPacket1 + kPacket1 + kPacket2 + kPacket3, 10s);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kRepeatedPacket});
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 2, 3}));
    ASSERT_EQ(outcome.messages.size(), 1U);
    EXPECT_EQ(outcome.messages[0].payload, countedBytes(20));
}

TEST(J1939Transport, ReportsABroadcastThatStops) {
    EXPECT_EQ(kindsOf(follow(kBam + kPacket1, 750ms).findings), Kinds{finding_kind::kRecordingEnds});
    const Outcome outcome = follow(kBam + kPacket1, 751ms);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kTransportTimeout});
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 2}));
    EXPECT_NE(outcome.findings[0].explanation.find("750 ms"), std::string::npos);
    EXPECT_NE(outcome.findings[0].explanation.find("packet 2 of 3"), std::string::npos);
}

// Whether a conversation that goes silent after `log` is given up after exactly this time.
void expectPatience(const std::string& log, std::chrono::milliseconds patience, const std::string& waitingFor) {
    EXPECT_EQ(kindsOf(follow(log, patience).findings), Kinds{finding_kind::kRecordingEnds}) << log;
    const Outcome outcome = follow(log, patience + 1ms);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kTransportTimeout}) << log;
    EXPECT_NE(outcome.findings[0].explanation.find(waitingFor), std::string::npos) << outcome.findings[0].explanation;
}

TEST(J1939Transport, ReportsANodeThatStopsAnswering) {
    expectPatience(kRequest, 1250ms, "did not allow");
    expectPatience(kRequest + "(1.010) can0 1CEC2110#1100FFFFFF00EF00\n", 1050ms, "did not allow");
    expectPatience(kRequest + kClearance, 1250ms, "packet 1 of 3");
    expectPatience(kRequest + kClearance + kData1, 750ms, "packet 2 of 3");
    expectPatience(kRequest + "(1.010) can0 1CEC2110#110101FFFF00EF00\n" + kData1, 1250ms, "did not allow");
    expectPatience(kRequest + kClearance + kData1 + kData2 + kData3, 1250ms, "did not confirm");
}

TEST(J1939Transport, ExplainsAnAbortByEitherSide) {
    for (const char* id : {"1CEC2110", "1CEC1021"}) {
        const Outcome outcome =
            follow(kRequest + kClearance + std::format("(1.020) can0 {}#FF02FFFFFF00EF00\n", id), 10s);
        ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kAborted}) << id;
        EXPECT_EQ(outcome.findings[0].conversation, "0x21 -> 0x10, PGN 61184 (0xEF00)");
        EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 3}));
        EXPECT_NE(outcome.findings[0].explanation.find("reason 2"), std::string::npos);
    }
}

TEST(J1939Transport, SaysWhoAborted) {
    EXPECT_NE(follow(kRequest + "(1.020) can0 1CEC2110#FF01FFFFFF00EF00\n")
                  .findings.at(0)
                  .explanation.find("0x10 ended the transfer"),
              std::string::npos);
}

TEST(J1939Transport, ReportsAnAbortOfAnUnknownTransfer) {
    const Outcome outcome = follow("(1.020) can0 1CEC2110#FF03FFFFFF00EF00\n", 10s);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kAborted});
    EXPECT_EQ(outcome.findings[0].conversation, "0x10 -> 0x21, PGN 61184 (0xEF00)");
    EXPECT_EQ(linesOf(outcome.findings[0]), Lines{1});
}

TEST(J1939Transport, AnAbortForAnotherParameterGroupLeavesTheTransferAlone) {
    const Outcome outcome = follow(kRequest + kClearance + "(1.015) can0 1CEC2110#FF02FFFFFF00EE00\n" + kData1 +
                                   kData2 + kData3 + kAcknowledgement);
    EXPECT_EQ(outcome.messages.size(), 1U);
}

TEST(J1939Transport, ReportsABroadcastReplacedByAnother) {
    const Outcome outcome =
        follow(kBam + kPacket1 +
                   "(1.060) can0 1CECFF21#20090002FF00FF00\n(1.110) can0 1CEBFF21#0101020304050607\n"
                   "(1.160) can0 1CEBFF21#020809FFFFFFFFFF\n",
               10s);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kReplaced});
    EXPECT_EQ(linesOf(outcome.findings[0]), (Lines{1, 2, 3}));
    EXPECT_EQ(outcome.findings[0].conversation, "0x21 -> everybody, PGN 65226 (0xFECA)");
    ASSERT_EQ(outcome.messages.size(), 1U);
    EXPECT_EQ(outcome.messages[0].payload, countedBytes(9));
}

TEST(J1939Transport, ReportsAGapOnceEvenWhenMoreFramesFollow) {
    const Outcome outcome = follow("(1.000) can0 1CEC1021#10220005FF00EF00\n(1.010) can0 1CEC2110#110501FFFF00EF00\n" +
                                   kData1 + kData3 + "(1.050) can0 1CEB1021#0400000000000000\n");
    EXPECT_EQ(kindsOf(outcome.findings), (Kinds{finding_kind::kMissingPacket, finding_kind::kRecordingEnds}));
}

TEST(J1939Transport, AnAcknowledgementEndsATransferEvenWithAGap) {
    const Outcome outcome = follow(kRequest + kClearance + kData1 + kData3 + kAcknowledgement, 10s);
    EXPECT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kMissingPacket});
    EXPECT_TRUE(outcome.messages.empty());
}

}  // namespace
}  // namespace canwhy
