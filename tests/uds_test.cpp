#include "uds.hpp"

#include <gtest/gtest.h>

#include "iso_tp_addresses.hpp"
#include "log_text.hpp"
#include "uds_names.hpp"

namespace canwhy {
namespace {

using namespace std::chrono_literals;

// Follows the requests and responses in a log, then lets `silence` pass and ends the log.
std::vector<Finding> follow(const std::string& log, std::chrono::microseconds silence = 0us) {
    std::vector<Finding> findings;
    const IsoTpAddresses addresses;
    IsoTpTransport transport([](const Finding&) {});
    UdsConversations uds([&findings](const Finding& finding) { findings.push_back(finding); });
    Timestamp now{};
    for (const Frame& frame : framesOf(log)) {
        now = frame.time;
        uds.expire(now);
        if (const auto message = transport.handle(frame, addresses.peerOf(frame.id).value())) {
            uds.handle(*message);
        }
    }
    uds.expire(now + silence);
    uds.finish();
    return findings;
}

const std::string kRequest = "(1.000) can0 7E0#0322F190\n";

TEST(Uds, AnAnsweredRequestIsFine) { EXPECT_TRUE(follow(kRequest + "(1.050) can0 7E8#0462F19041\n", 10s).empty()); }

TEST(Uds, AnAnswerCountsFromItsFirstFrame) {
    EXPECT_TRUE(follow(kRequest + "(1.050) can0 7E8#100A62F190414243\n", 10s).empty());
}

TEST(Uds, ReportsARequestWithoutAnswer) {
    const auto findings = follow(kRequest, 1001ms);
    ASSERT_EQ(kindsOf(findings), Kinds{finding_kind::kNoAnswer});
    EXPECT_EQ(findings[0].severity, Severity::Problem);
    EXPECT_EQ(findings[0].conversation, "7E0 -> 7E8");
    EXPECT_EQ(linesOf(findings[0]), Lines{1});
    EXPECT_NE(findings[0].explanation.find("ReadDataByIdentifier (0x22)"), std::string::npos);
    EXPECT_NE(findings[0].explanation.find("1000 ms"), std::string::npos);
}

TEST(Uds, TheTimeForAnAnswerStartsWhenTheRequestIsComplete) {
    EXPECT_TRUE(follow("(1.0) can0 7E0#10092EF190414243\n(1.1) can0 7E8#300000\n(1.9) can0 7E0#21444546\n"
                       "(2.8) can0 7E8#036EF190\n")
                    .empty());
}

TEST(Uds, AnotherServiceIsNoAnswer) {
    EXPECT_EQ(kindsOf(follow(kRequest + "(1.050) can0 7E8#025001\n", 1s)), Kinds{finding_kind::kNoAnswer});
}

TEST(Uds, AnswersOfAnotherEcuDoNotCount) {
    EXPECT_EQ(kindsOf(follow(kRequest + "(1.050) can0 7E9#0462F19041\n", 1s)), Kinds{finding_kind::kNoAnswer});
}

TEST(Uds, ReportsARequestThatIsFollowedByAnother) {
    const auto findings = follow(kRequest + "(1.500) can0 7E0#021001\n(1.510) can0 7E8#025001\n", 10s);
    ASSERT_EQ(kindsOf(findings), Kinds{finding_kind::kNoAnswer});
    EXPECT_NE(findings[0].explanation.find("before the next request"), std::string::npos);
}

TEST(Uds, ExplainsANegativeResponse) {
    const auto findings = follow(kRequest + "(1.050) can0 7E8#037F2231\n", 10s);
    ASSERT_EQ(kindsOf(findings), Kinds{finding_kind::kNegativeResponse});
    EXPECT_EQ(findings[0].conversation, "7E0 -> 7E8");
    EXPECT_EQ(linesOf(findings[0]), (Lines{1, 2}));
    EXPECT_NE(findings[0].explanation.find("ReadDataByIdentifier (0x22)"), std::string::npos);
    EXPECT_NE(findings[0].explanation.find("0x31"), std::string::npos);
    EXPECT_NE(findings[0].explanation.find(refusalText(0x31)), std::string::npos);
}

TEST(Uds, ExplainsANegativeResponseWithoutItsRequest) {
    const auto findings = follow("(1.050) can0 7E8#037F2231\n", 10s);
    ASSERT_EQ(kindsOf(findings), Kinds{finding_kind::kNegativeResponse});
    EXPECT_EQ(linesOf(findings[0]), Lines{1});
}

TEST(Uds, IgnoresANegativeResponseThatIsTooShort) { EXPECT_TRUE(follow("(1.0) can0 7E8#027F22\n", 10s).empty()); }

TEST(Uds, ResponsePendingGivesMoreTime) {
    EXPECT_TRUE(
        follow(kRequest + "(1.050) can0 7E8#037F2278\n(6.050) can0 7E8#037F2278\n(11.0) can0 7E8#0462F19041\n", 10s)
            .empty());
}

TEST(Uds, ReportsAPendingResponseThatNeverComes) {
    const auto findings = follow(kRequest + "(1.050) can0 7E8#037F2278\n(6.050) can0 7E8#037F2278\n", 5001ms);
    ASSERT_EQ(kindsOf(findings), Kinds{finding_kind::kNoAnswerAfterPending});
    EXPECT_EQ(linesOf(findings[0]), (Lines{1, 3}));
    EXPECT_NE(findings[0].explanation.find("5000 ms"), std::string::npos);
}

TEST(Uds, ReportsAPendingResponseWhoseRequestWasNotRecorded) {
    const auto findings = follow("(1.050) can0 7E8#037F2278\n", 5001ms);
    ASSERT_EQ(kindsOf(findings), Kinds{finding_kind::kNoAnswerAfterPending});
    EXPECT_EQ(findings[0].conversation, "7E0 -> 7E8");
}

TEST(Uds, SilenceIsRightWhenTheRequestAsksForIt) {
    EXPECT_TRUE(follow("(1.0) can0 7E0#023E80\n", 10s).empty());
    EXPECT_EQ(kindsOf(follow("(1.0) can0 7E0#023E00\n", 10s)), Kinds{finding_kind::kNoAnswer});
    // 0x80 is a part of the identifier here, not a request for silence.
    EXPECT_EQ(kindsOf(follow("(1.0) can0 7E0#03228001\n", 10s)), Kinds{finding_kind::kNoAnswer});
}

TEST(Uds, ASilentRequestDoesNotEndTheOneBefore) {
    EXPECT_TRUE(follow(kRequest + "(1.010) can0 7E0#023E80\n(1.050) can0 7E8#0462F19041\n", 10s).empty());
}

TEST(Uds, AnyEcuMayAnswerAFunctionalRequest) {
    EXPECT_TRUE(
        follow("(1.0) can0 7DF#020100\n(1.1) can0 7EA#06410000000000\n(1.1) can0 7EB#06410000000000\n", 10s).empty());
    EXPECT_TRUE(follow("(1.0) can0 18DB33F1#020100\n(1.1) can0 18DAF110#0641000000000000\n", 10s).empty());
}

TEST(Uds, SilenceAfterAFunctionalRequestIsOnlyANote) {
    const auto findings = follow("(1.0) can0 7DF#020100\n", 10s);
    ASSERT_EQ(kindsOf(findings), Kinds{finding_kind::kNoAnswer});
    EXPECT_EQ(findings[0].severity, Severity::Note);
    EXPECT_EQ(findings[0].conversation, "7DF -> every ECU");
}

TEST(Uds, AnEcuThatAnswersPendingToAFunctionalRequestOwesTheAnswer) {
    const auto findings = follow("(1.0) can0 7DF#0322F190\n(1.1) can0 7E9#037F2278\n", 10s);
    ASSERT_EQ(kindsOf(findings), Kinds{finding_kind::kNoAnswerAfterPending});
    EXPECT_EQ(findings[0].conversation, "7E1 -> 7E9");
    EXPECT_EQ(findings[0].severity, Severity::Problem);
    EXPECT_EQ(linesOf(findings[0]), (Lines{1, 2}));
}

TEST(Uds, DoesNotJudgeWhatTheRecordingCutsOff) {
    const auto findings = follow(kRequest, 1000ms);
    ASSERT_EQ(kindsOf(findings), Kinds{finding_kind::kRecordingEnds});
    EXPECT_EQ(findings[0].severity, Severity::Note);
}

TEST(UdsNames, NameWhatIsKnownAndNumberTheRest) {
    EXPECT_EQ(serviceText(0x27), "SecurityAccess (0x27)");
    EXPECT_EQ(serviceText(0x99), "service 0x99");
    EXPECT_NE(refusalText(0x33), refusalText(0x35));
    EXPECT_EQ(refusalText(0xF5), "a reason that only the manufacturer knows");
    EXPECT_EQ(refusalText(0x05), "a reason with no public meaning");
}

}  // namespace
}  // namespace canwhy
