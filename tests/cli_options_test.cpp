#include "cli_options.hpp"

#include <gtest/gtest.h>

namespace canwhy {
namespace {

TEST(CliOptions, TakesALog) {
    const CliOptions options = parseCli({"trace.log"});
    EXPECT_EQ(options.log, "trace.log");
    EXPECT_FALSE(options.json);
    EXPECT_FALSE(options.help);
}

TEST(CliOptions, ReadsTheStandardInput) { EXPECT_EQ(parseCli({"-"}).log, "-"); }

TEST(CliOptions, TakesOptionsInAnyOrder) {
    const CliOptions options = parseCli({"--isotp", "6F1:612", "trace.log", "--json", "--isotp", "700:708"});
    EXPECT_TRUE(options.json);
    EXPECT_EQ(options.log, "trace.log");
    ASSERT_EQ(options.isoTpPairs.size(), 2U);
    EXPECT_EQ(options.isoTpPairs[1].ecu, (CanId{0x708, false}));
}

TEST(CliOptions, AsksForHelp) { EXPECT_TRUE(parseCli({"--unknown", "--help"}).help); }

TEST(CliOptions, RejectsNonsense) {
    const std::vector<std::vector<std::string>> nonsense = {
        {}, {"--json"}, {"a.log", "b.log"}, {"--unknown", "a.log"}, {"a.log", "--isotp"}, {"--isotp", "6F1", "a.log"},
    };
    for (const std::vector<std::string>& arguments : nonsense) {
        EXPECT_THROW(parseCli(arguments), UsageError) << testing::PrintToString(arguments);
    }
}

}  // namespace
}  // namespace canwhy
