#include "report.hpp"

#include <gtest/gtest.h>

#include "log_text.hpp"

namespace canwhy {
namespace {

Finding exampleOf(const std::string& log) {
    return {finding_kind::kNoAnswer, Severity::Problem, "7E0 -> 7E8", "Nobody answered.", framesOf(log)};
}

TEST(Report, ShowsAFindingToAPerson) {
    EXPECT_EQ(toText("can0", exampleOf("(1436509052.249713) can0 7E0#0322F190\n(1436509053.000001) can0 7E0#\n")),
              "1436509053.000001  can0  7E0 -> 7E8  uds-no-answer\n"
              "    Nobody answered.\n"
              "    line 1  1436509052.249713  7E0  03 22 F1 90\n"
              "    line 2  1436509053.000001  7E0\n");
}

TEST(Report, ShowsLineNumbersWhenThereIsNoTime) {
    EXPECT_EQ(toText("can0", exampleOf("can0 18DA10F1 [1] 00\n")),
              "line 1  can0  7E0 -> 7E8  uds-no-answer\n"
              "    Nobody answered.\n"
              "    line 1  18DA10F1  00\n");
}

TEST(Report, MarksNotes) {
    Finding note = exampleOf("(1.0) can0 7E0#00\n");
    note.severity = Severity::Note;
    EXPECT_NE(toText("can0", note).find("uds-no-answer (note)\n"), std::string::npos);
}

TEST(Report, SummarizesOnlyWhatHappened) {
    Summary summary;
    summary.dataFrames = 1;
    summary.problems = 2;
    EXPECT_EQ(toText(summary), "1 frame, 2 problems, 0 notes\n");

    summary.untimedFrames = 1;
    summary.otherFrames = 3;
    summary.malformedLines = 1;
    summary.firstMalformedLine = 17;
    summary.framesOnExtraInterfaces = 5;
    EXPECT_EQ(toText(summary),
              "1 frame, 2 problems, 0 notes\n"
              "1 line could not be read, the first one is line 17\n"
              "3 CAN FD, remote or error frames skipped\n"
              "5 frames skipped because the log has more than 64 interfaces\n"
              "1 frame without a timestamp: timeouts were not checked for it\n");
}

TEST(Report, WritesAFindingAsJson) {
    EXPECT_EQ(toJson("can0", exampleOf("(1.5) can0 7E0#0322F190\ncan0 18DA10F1 [0]\n")), nlohmann::json::parse(R"({
        "type": "finding",
        "severity": "problem",
        "kind": "uds-no-answer",
        "interface": "can0",
        "conversation": "7E0 -> 7E8",
        "explanation": "Nobody answered.",
        "frames": [
            {"line": 1, "time": 1.5, "id": "7E0", "data": "0322F190"},
            {"line": 2, "time": null, "id": "18DA10F1", "data": ""}
        ]
    })"));
}

TEST(Report, JsonKeepsMicroseconds) {
    const auto finding = toJson("can0", exampleOf("(1436509052.249713) can0 7E0#00\n"));
    EXPECT_NE(finding.dump().find("1436509052.249713"), std::string::npos) << finding.dump();
}

TEST(Report, WritesTheSummaryAsJson) {
    Summary summary;
    summary.dataFrames = 10;
    summary.untimedFrames = 1;
    summary.otherFrames = 2;
    summary.malformedLines = 3;
    summary.firstMalformedLine = 4;
    summary.framesOnExtraInterfaces = 5;
    summary.problems = 6;
    summary.notes = 7;
    EXPECT_EQ(toJson(summary), nlohmann::json::parse(R"({
        "type": "summary",
        "dataFrames": 10,
        "untimedFrames": 1,
        "otherFrames": 2,
        "malformedLines": 3,
        "firstMalformedLine": 4,
        "framesOnExtraInterfaces": 5,
        "problems": 6,
        "notes": 7
    })"));
}

}  // namespace
}  // namespace canwhy
