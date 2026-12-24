#include "analyzer.hpp"

#include <gtest/gtest.h>

#include <format>
#include <sstream>

#include "log_text.hpp"

namespace canwhy {
namespace {

struct Outcome {
    std::vector<std::string> interfaces;
    std::vector<Finding> findings;
    Summary summary;
};

Outcome analyze(const std::string& log, std::vector<IsoTpPair> pairs = {}) {
    Outcome outcome;
    Analyzer analyzer(IsoTpAddresses(std::move(pairs)), [&](std::string_view interface, const Finding& finding) {
        outcome.interfaces.emplace_back(interface);
        outcome.findings.push_back(finding);
    });
    std::istringstream input(log);
    for (std::string line; std::getline(input, line);) {
        analyzer.handleLine(line);
    }
    outcome.summary = analyzer.finish();
    return outcome;
}

const std::string kFirstFrame = "(1.000) can0 7E0#1014010203040506\n";
const std::string kAnyFrameLater = "(9.000) can0 123#00\n";

TEST(Analyzer, CountsWhatItReads) {
    const Outcome outcome = analyze(
        "(1.0) can0 123#00\n\ngarbage\n(1.0) can0 123##000\nmore garbage\n"
        "can0 123 [1] 00\n(1.0) can0 123#R\n");
    EXPECT_EQ(outcome.summary.dataFrames, 2U);
    EXPECT_EQ(outcome.summary.untimedFrames, 1U);
    EXPECT_EQ(outcome.summary.otherFrames, 2U);
    EXPECT_EQ(outcome.summary.malformedLines, 2U);
    EXPECT_EQ(outcome.summary.firstMalformedLine, 3U);
    EXPECT_EQ(outcome.summary.problems, 0U);
}

TEST(Analyzer, AnyFrameTellsThatTimeHasPassed) {
    const Outcome outcome = analyze(kFirstFrame + kAnyFrameLater);
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kNoFlowControl});
    EXPECT_EQ(outcome.summary.problems, 1U);
    EXPECT_EQ(outcome.interfaces, std::vector<std::string>{"can0"});
    EXPECT_EQ(linesOf(outcome.findings[0]), Lines{1});
}

TEST(Analyzer, FramesOfAnotherInterfaceTellTheTimeAtTheEnd) {
    EXPECT_EQ(kindsOf(analyze(kFirstFrame + "(9.000) can1 123#00\n").findings), Kinds{finding_kind::kNoFlowControl});
}

TEST(Analyzer, NotesDoNotCountAsProblems) {
    const Outcome outcome = analyze(kFirstFrame);
    EXPECT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kRecordingEnds});
    EXPECT_EQ(outcome.summary.problems, 0U);
    EXPECT_EQ(outcome.summary.notes, 1U);
}

TEST(Analyzer, KeepsInterfacesApart) {
    const Outcome outcome = analyze(kFirstFrame + "(1.010) can1 7E8#300000\n(1.020) can0 7E0#210708090A0B0C0D\n");
    ASSERT_FALSE(outcome.findings.empty());
    EXPECT_EQ(outcome.findings[0].kind, finding_kind::kNoFlowControl);
}

TEST(Analyzer, UnderstandsUdsOverIsoTp) {
    EXPECT_EQ(kindsOf(analyze("(1.0) can0 7E0#0322F190\n(1.1) can0 7E8#037F2231\n").findings),
              Kinds{finding_kind::kNegativeResponse});
}

TEST(Analyzer, AnyFrameTellsThatAnAnswerIsLate) {
    EXPECT_EQ(kindsOf(analyze("(1.0) can0 7E0#0322F190\n" + kAnyFrameLater).findings), Kinds{finding_kind::kNoAnswer});
}

TEST(Analyzer, TakesAdditionalIsoTpPairs) {
    const std::string log = "(1.0) can0 6F1#0322F190\n(1.1) can0 612#037F2231\n";
    EXPECT_TRUE(analyze(log).findings.empty());
    EXPECT_EQ(kindsOf(analyze(log, {{{0x6F1, false}, {0x612, false}}}).findings),
              Kinds{finding_kind::kNegativeResponse});
}

TEST(Analyzer, UnderstandsTroubleCodesInOneFrameAndInSeveral) {
    const Outcome outcome = analyze(
        "(1.00) can0 18FECA21#04FF6E000003FFFF\n"
        "(1.10) can0 1CECFF22#200A0002FFCAFE00\n(1.15) can0 1CEBFF22#0104FF6E00030164\n"
        "(1.20) can0 1CEBFF22#02000102FFFFFFFF\n");
    ASSERT_EQ(kindsOf(outcome.findings), (Kinds{finding_kind::kTroubleCodes, finding_kind::kTroubleCodes}));
    EXPECT_NE(outcome.findings[0].explanation.find("SPN 110 FMI 0"), std::string::npos);
    EXPECT_NE(outcome.findings[1].explanation.find("SPN 110 FMI 3"), std::string::npos);
    EXPECT_NE(outcome.findings[1].explanation.find("SPN 100 FMI 1"), std::string::npos);
    EXPECT_EQ(outcome.findings[1].conversation, "address 0x22");
}

TEST(Analyzer, ReportsJ1939Problems) {
    EXPECT_EQ(kindsOf(analyze("(1.0) can0 18EEFF21#0100000000000020\n(1.1) can0 18EEFF21#0200000000000020\n").findings),
              Kinds{finding_kind::kAddressConflict});
    EXPECT_EQ(kindsOf(analyze("(1.0) can0 1CECFF22#200A0002FFCAFE00\n" + kAnyFrameLater).findings),
              Kinds{finding_kind::kTransportTimeout});
    // The same numbers in an 11-bit identifier have nothing to do with J1939.
    EXPECT_TRUE(analyze("(1.0) can0 0FF#200A0002FFCAFE00\n" + kAnyFrameLater).findings.empty());
}

TEST(Analyzer, WithoutTimestampsOnlyTheOrderCounts) {
    const Outcome outcome = analyze("can0 7E0 [4] 03 22 F1 90\ncan0 7E0 [3] 02 10 01\ncan0 7E8 [3] 02 50 01\n");
    ASSERT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kNoAnswer});
    EXPECT_NE(outcome.findings[0].explanation.find("before the next request"), std::string::npos);
}

TEST(Analyzer, AFrameWithoutATimestampTakesTheTimeBefore) {
    EXPECT_EQ(kindsOf(analyze(kFirstFrame + "can0 123 [0]\n" + kAnyFrameLater).findings),
              Kinds{finding_kind::kNoFlowControl});
}

TEST(Analyzer, SmallStepsBackInTimeAreTolerated) {
    EXPECT_TRUE(analyze("(1.000) can0 7E8#100862F190414243\n(0.999) can0 7E0#300000\n(1.001) can0 7E8#214445\n")
                    .findings.empty());
}

TEST(Analyzer, AStepBackByMoreThanASecondStartsANewRecording) {
    const Outcome outcome =
        analyze("(5.0) can0 7E0#1014010203040506\n(3.999) can0 7E0#023E00\n(4.0) can0 7E8#027E00\n");
    EXPECT_EQ(kindsOf(outcome.findings), Kinds{finding_kind::kRecordingEnds});
}

TEST(Analyzer, LimitsTheNumberOfInterfaces) {
    std::string log;
    for (std::size_t i = 0; i < Analyzer::kMaxInterfaces + 3; ++i) {
        log += std::format("(1.0) can{} 123#00\n", i);
    }
    const Outcome outcome = analyze(log + "(1.0) can0 123#00\n");
    EXPECT_EQ(outcome.summary.framesOnExtraInterfaces, 3U);
    EXPECT_EQ(outcome.summary.dataFrames, Analyzer::kMaxInterfaces + 4);
}

}  // namespace
}  // namespace canwhy
