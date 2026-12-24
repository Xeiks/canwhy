#include "iso_tp_addresses.hpp"

#include <gtest/gtest.h>

namespace canwhy {
namespace {

constexpr CanId standard(std::uint32_t value) { return {value, false}; }
constexpr CanId extended(std::uint32_t value) { return {value, true}; }

TEST(IsoTpAddresses, KnowsTheDiagnosticIdentifiers) {
    const IsoTpAddresses addresses;
    EXPECT_EQ(addresses.peerOf(standard(0x7E0)), standard(0x7E8));
    EXPECT_EQ(addresses.peerOf(standard(0x7E7)), standard(0x7EF));
    EXPECT_EQ(addresses.peerOf(standard(0x7E8)), standard(0x7E0));
    EXPECT_EQ(addresses.peerOf(standard(0x7EF)), standard(0x7E7));
    EXPECT_EQ(addresses.peerOf(extended(0x18DA10F1)), extended(0x18DAF110));
    EXPECT_EQ(addresses.peerOf(extended(0x18DAF110)), extended(0x18DA10F1));
}

TEST(IsoTpAddresses, LeavesOtherTrafficAlone) {
    const IsoTpAddresses addresses;
    for (const CanId id : {standard(0x123), standard(0x7DE), standard(0x7F0), extended(0x7E0), extended(0x18DC10F1),
                           extended(0x0CDA10F1)}) {
        EXPECT_EQ(addresses.peerOf(id), std::nullopt) << id.value;
        EXPECT_FALSE(isFunctional(id)) << id.value;
    }
}

TEST(IsoTpAddresses, FunctionalRequestsHaveNoSinglePeer) {
    for (const CanId id : {standard(0x7DF), extended(0x18DB33F1)}) {
        EXPECT_TRUE(isFunctional(id));
        EXPECT_EQ(IsoTpAddresses().peerOf(id), id);
    }
}

TEST(IsoTpAddresses, TakesAdditionalPairs) {
    const IsoTpAddresses addresses({{standard(0x6F1), standard(0x612)}});
    EXPECT_EQ(addresses.peerOf(standard(0x6F1)), standard(0x612));
    EXPECT_EQ(addresses.peerOf(standard(0x612)), standard(0x6F1));
    EXPECT_EQ(addresses.peerOf(standard(0x7E0)), standard(0x7E8));
}

TEST(IsoTpAddresses, ReadsAPair) {
    const auto pair = parseIsoTpPair("6F1:18DAF110");
    ASSERT_TRUE(pair);
    EXPECT_EQ(pair->tester, standard(0x6F1));
    EXPECT_EQ(pair->ecu, extended(0x18DAF110));
}

TEST(IsoTpAddresses, RejectsWhatIsNoPair) {
    for (const char* text :
         {"", "6F1", "6F1:", ":612", "6F1:6F1", "6F1:612:613", "6F1:0612", "6F1:812", "6F1:20000000"}) {
        EXPECT_FALSE(parseIsoTpPair(text)) << text;
    }
}

}  // namespace
}  // namespace canwhy
