#include "trouble_codes.hpp"

#include <gtest/gtest.h>

#include "log_text.hpp"

namespace canwhy {
namespace {

// SPN 110 with FMI 0, seen 3 times, and the amber lamp.
const Bytes kOneCode = {0x04, 0xFF, 0x6E, 0x00, 0x00, 0x03, 0xFF, 0xFF};
const Bytes kNoCodes = {0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF};

TEST(TroubleCodes, DescribesACode) {
    EXPECT_EQ(describeTroubleCodes(kOneCode), "SPN 110 FMI 0, seen 3 times; lamps on: amber warning");
}

TEST(TroubleCodes, ReadsAllBitsOfACode) {
    // SPN 0x7ABCD, FMI 21, the conversion bit set and an unknown count.
    EXPECT_EQ(describeTroubleCodes(Bytes{0x00, 0xFF, 0xCD, 0xAB, 0xF5, 0xFF, 0xFF, 0xFF}),
              "SPN 502733 FMI 21; lamps on: none");
}

TEST(TroubleCodes, DescribesSeveralCodesAndLamps) {
    EXPECT_EQ(describeTroubleCodes(Bytes{0x55, 0xFF, 0x6E, 0x00, 0x03, 0x01, 0x64, 0x00, 0x01, 0x02}),
              "SPN 110 FMI 3, seen 1 time; SPN 100 FMI 1, seen 2 times; "
              "lamps on: malfunction, red stop, amber warning, protect");
}

TEST(TroubleCodes, NothingToSayWithoutCodes) {
    EXPECT_EQ(describeTroubleCodes(kNoCodes), "");
    EXPECT_EQ(describeTroubleCodes(Bytes{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}), "");
    EXPECT_EQ(describeTroubleCodes(Bytes{0x04}), "");
    EXPECT_EQ(describeTroubleCodes(Bytes{}), "");
}

TEST(TroubleCodes, ReportsOnlyChanges) {
    std::vector<Finding> findings;
    TroubleCodes codes([&findings](const Finding& finding) { findings.push_back(finding); });
    Frame frame;
    frame.line = 7;
    codes.handle(0x21, kNoCodes, frame);
    EXPECT_TRUE(findings.empty());
    codes.handle(0x21, kOneCode, frame);
    codes.handle(0x21, kOneCode, frame);
    ASSERT_EQ(findings.size(), 1U);
    EXPECT_EQ(findings[0].kind, finding_kind::kTroubleCodes);
    EXPECT_EQ(findings[0].severity, Severity::Note);
    EXPECT_EQ(findings[0].conversation, "address 0x21");
    EXPECT_EQ(linesOf(findings[0]), Lines{7});
    EXPECT_NE(findings[0].explanation.find("SPN 110 FMI 0"), std::string::npos);
    codes.handle(0x22, kOneCode, frame);
    EXPECT_EQ(findings.size(), 2U);
    codes.handle(0x21, kNoCodes, frame);
    ASSERT_EQ(findings.size(), 3U);
    EXPECT_NE(findings[2].explanation.find("no active trouble codes any more"), std::string::npos);
}

}  // namespace
}  // namespace canwhy
