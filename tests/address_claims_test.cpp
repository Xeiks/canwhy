#include "address_claims.hpp"

#include <gtest/gtest.h>

#include "log_text.hpp"

namespace canwhy {
namespace {

std::vector<Finding> follow(const std::string& log) {
    std::vector<Finding> findings;
    AddressClaims claims([&findings](const Finding& finding) { findings.push_back(finding); });
    for (const Frame& frame : framesOf(log)) {
        claims.handle(frame, parseJ1939Id(frame.id));
    }
    return findings;
}

// The NAME is sent with its lowest byte first, so node A has the smaller number and the higher priority.
const std::string kNodeA = "(1.0) can0 18EEFF21#FF00000000000010\n";
const std::string kNodeB = "(1.1) can0 18EEFF21#0100000000000020\n";

TEST(AddressClaims, ANodeMayRepeatItsClaim) { EXPECT_TRUE(follow(kNodeA + kNodeA).empty()); }

TEST(AddressClaims, DifferentAddressesAreFine) {
    EXPECT_TRUE(follow(kNodeA + "(1.1) can0 18EEFF22#0100000000000020\n").empty());
}

TEST(AddressClaims, ReportsTwoNodesWithOneAddress) {
    for (const std::string& log : {kNodeA + kNodeB, kNodeB + kNodeA}) {
        const auto findings = follow(log);
        ASSERT_EQ(kindsOf(findings), Kinds{finding_kind::kAddressConflict});
        EXPECT_EQ(findings[0].severity, Severity::Problem);
        EXPECT_EQ(findings[0].conversation, "address 0x21");
        EXPECT_EQ(linesOf(findings[0]), (Lines{1, 2}));
        EXPECT_NE(findings[0].explanation.find("NAME 10000000000000FF keeps it"), std::string::npos)
            << findings[0].explanation;
    }
}

TEST(AddressClaims, TheWinnerMayDefendItsAddress) {
    EXPECT_EQ(follow(kNodeA + kNodeB + kNodeA).size(), 1U);
    EXPECT_EQ(follow(kNodeA + kNodeB + kNodeB).size(), 2U);
}

TEST(AddressClaims, ANodeThatMovedAwayLeavesItsAddressFree) {
    EXPECT_TRUE(follow(kNodeA + "(1.05) can0 18EEFF30#FF00000000000010\n" + kNodeB).empty());
}

TEST(AddressClaims, ANodeThatCannotClaimGivesItsAddressUp) {
    const std::string cannotClaim = "(1.05) can0 18EEFFFE#FF00000000000010\n";
    EXPECT_TRUE(follow(kNodeA + cannotClaim + kNodeB).empty());
    EXPECT_TRUE(follow(cannotClaim + "(1.1) can0 18EEFFFE#0100000000000020\n").empty());
}

TEST(AddressClaims, IgnoresOtherFrames) {
    EXPECT_TRUE(follow(kNodeA + "(1.1) can0 18EEFF21#01\n(1.1) can0 18EFFF21#0100000000000020\n").empty());
}

}  // namespace
}  // namespace canwhy
