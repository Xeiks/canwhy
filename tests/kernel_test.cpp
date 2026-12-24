// Compares canwhy with an implementation that shares nothing with it: the ISO-TP and J1939 stacks of the Linux kernel.
// The kernel sends random messages over virtual interfaces, candump records the frames, and canwhy has to rebuild the
// same bytes or explain the same fault. Without the interfaces or the stacks the tests are skipped.

#include <gtest/gtest.h>
#include <linux/can/isotp.h>
#include <linux/can/j1939.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <format>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <random>
#include <thread>
#include <tuple>

#include "iso_tp.hpp"
#include "j1939_transport.hpp"
#include "log_text.hpp"
#include "vcan.hpp"

namespace canwhy {
namespace {

using namespace std::chrono_literals;

// A new seed for every run. Set CANWHY_SEED to repeat one.
class Random {
  public:
    Random() {
        const char* wanted = std::getenv("CANWHY_SEED");
        const unsigned seed = wanted ? static_cast<unsigned>(std::stoul(wanted)) : std::random_device{}();
        std::cout << "CANWHY_SEED=" << seed << std::endl;
        engine_.seed(seed);
    }

    template <typename Number>
    Number between(Number low, Number high) {
        return static_cast<Number>(
            std::uniform_int_distribution<int>(static_cast<int>(low), static_cast<int>(high))(engine_));
    }

    Bytes bytes(std::size_t count) {
        Bytes result(count);
        std::ranges::generate(result, [this] { return between<std::uint8_t>(0, 255); });
        return result;
    }

  private:
    std::mt19937 engine_;
};

// Lets every timeout of the protocols run out before the end of a recording.
void letTimeoutsPass() { std::this_thread::sleep_for(1500ms); }

// ---------------------------------------------------------------- ISO-TP

struct FlowControl {
    std::uint8_t blockSize = 0;
    std::uint8_t separationTime = 0;
};

class IsoTpSocket {
  public:
    IsoTpSocket(const char* interface, canid_t sends, canid_t receives, FlowControl flowControl = {},
                bool padding = false) {
        can_isotp_options options{};
        options.frame_txtime = CAN_ISOTP_DEFAULT_FRAME_TXTIME;
        options.flags = CAN_ISOTP_WAIT_TX_DONE | (padding ? CAN_ISOTP_TX_PADDING : 0U);
        options.txpad_content = 0xCC;
        socket_.setOption(SOL_CAN_ISOTP, CAN_ISOTP_OPTS, options);
        const can_isotp_fc_options wanted{
            .bs = flowControl.blockSize, .stmin = flowControl.separationTime, .wftmax = 0};
        socket_.setOption(SOL_CAN_ISOTP, CAN_ISOTP_RECV_FC, wanted);
        socket_.setReceiveTimeout(20s);
        sockaddr_can address{};
        address.can_addr.tp.tx_id = sends;
        address.can_addr.tp.rx_id = receives;
        socket_.bind(address, interface);
    }

    // Returns 0 when the receiver has allowed all frames, otherwise the error of the kernel.
    int send(const Bytes& payload) const {
        return ::write(socket_.fd(), payload.data(), payload.size()) == std::ssize(payload) ? 0 : errno;
    }

    // Returns 0 when a message came, otherwise the error of the kernel.
    int receive(Bytes& payload) const {
        payload.resize(1 << 16);
        const ssize_t size = ::read(socket_.fd(), payload.data(), payload.size());
        payload.resize(size > 0 ? static_cast<std::size_t>(size) : 0);
        return size > 0 ? 0 : errno;
    }

  private:
    vcan::Socket socket_{SOCK_DGRAM, CAN_ISOTP};
};

// Every transfer has its own pair: an even identifier for the sender, the next odd one for the receiver.
CanId pairedWith(CanId id) { return {id.value ^ 1, id.extended}; }

struct IsoTpOutcome {
    std::vector<IsoTpMessage> messages;
    std::map<std::string, Kinds> findings;  // by conversation
};

IsoTpOutcome followIsoTp(const std::string& log) {
    IsoTpOutcome outcome;
    IsoTpTransport transport(
        [&outcome](const Finding& finding) { outcome.findings[finding.conversation].push_back(finding.kind); });
    for (const Frame& frame : framesOf(log)) {
        transport.expire(frame.time);
        auto message = transport.handle(frame, pairedWith(frame.id));
        if (message && message->complete) {
            outcome.messages.push_back(std::move(*message));
        }
    }
    transport.finish();
    return outcome;
}

class KernelIsoTp : public testing::Test {
  protected:
    void SetUp() override {
        if (!vcan::isAvailable(SOCK_DGRAM, CAN_ISOTP)) {
            GTEST_SKIP() << "needs vcan0, vcan1 and CAN_ISOTP sockets, see tests/kernel.sh";
        }
    }

    Random random_;
};

TEST_F(KernelIsoTp, RebuildsTheSameBytes) {
    constexpr int kTransfers = 500;
    constexpr canid_t kSender = 0x600;
    constexpr canid_t kReceiver = 0x601;
    constexpr std::array<std::uint8_t, 4> kSeparationTimes = {0, 2, 0xF1, 0xF9};  // none, 2 ms, 0.1 ms, 0.9 ms
    std::vector<Bytes> sent;
    vcan::Recording recording(vcan::kSenderSide);
    for (int i = 0; i < kTransfers; ++i) {
        // Most messages are short, some are longer than the 4095 bytes that fit into a 12-bit length.
        const std::size_t length = random_.between<std::size_t>(1, 8000 >> random_.between(0, 10));
        const bool isLong = length > 400;
        const FlowControl flowControl{random_.between<std::uint8_t>(0, 20),
                                      isLong ? std::uint8_t{0} : kSeparationTimes[random_.between<std::size_t>(0, 3)]};
        const IsoTpSocket receiver(vcan::kSenderSide, kReceiver, kSender, flowControl);
        const IsoTpSocket sender(vcan::kSenderSide, kSender, kReceiver, {}, random_.between(0, 1) == 1);
        sent.push_back(random_.bytes(length));
        ASSERT_EQ(sender.send(sent.back()), 0);
        Bytes received;
        ASSERT_EQ(receiver.receive(received), 0);
        ASSERT_EQ(received, sent.back());
        recording.catchUp();
    }
    const IsoTpOutcome outcome = followIsoTp(recording.stop());
    ASSERT_EQ(outcome.messages.size(), sent.size());
    for (std::size_t i = 0; i < sent.size(); ++i) {
        ASSERT_EQ(outcome.messages[i].payload, sent[i]) << "transfer " << i;
    }
    EXPECT_EQ(outcome.findings.size(), 0U);
    std::cout << "ISO-TP transfers compared: " << sent.size() << '\n';
}

// Damages one consecutive frame of a transfer.
class Fault {
  public:
    enum class Kind { Drop, Duplicate, ShortDelay, LongDelay };

    Fault(Kind kind, int position) : kind_(kind), framesLeft_(position) {}

    void apply(const can_frame& frame, const std::function<void()>& forward) {
        const bool isConsecutive = frame.data[0] >> 4 == 2;
        if (!isConsecutive || framesLeft_-- != 0) {
            forward();
            return;
        }
        if (kind_ == Kind::ShortDelay || kind_ == Kind::LongDelay) {
            std::this_thread::sleep_for(kind_ == Kind::ShortDelay ? 300ms : 1300ms);
        }
        if (kind_ != Kind::Drop) {
            forward();
        }
        if (kind_ == Kind::Duplicate) {
            forward();
        }
    }

  private:
    Kind kind_;
    int framesLeft_;
};

// What canwhy should say when the kernel's receiver fails with this error.
Kinds expectedFor(int error) {
    switch (error) {
        case 0:
            return {};
        case EILSEQ:
            return {finding_kind::kWrongSequence};
        case ETIMEDOUT:
            return {finding_kind::kConsecutiveTimeout};
        default:
            return {"an error that the test does not expect"};
    }
}

TEST_F(KernelIsoTp, FindsTheFaultThatTheKernelFinds) {
    constexpr int kTransfers = 60;
    constexpr canid_t kFirstPair = 0x400;
    std::map<std::string, Kinds> expected;
    std::map<std::string_view, int> count;
    std::vector<Bytes> received;
    vcan::Recording recording(vcan::kReceiverSide);
    for (int i = 0; i < kTransfers; ++i) {
        const canid_t senderId = kFirstPair + 2 * static_cast<canid_t>(i);
        const int consecutiveFrames = random_.between(1, 40);
        Fault fault(static_cast<Fault::Kind>(i % 4), random_.between(0, consecutiveFrames - 1));
        const vcan::Gateway gateway(
            [&fault](const can_frame& frame, const std::function<void()>& forward) { fault.apply(frame, forward); });
        const IsoTpSocket receiver(vcan::kReceiverSide, senderId + 1, senderId,
                                   {random_.between<std::uint8_t>(0, 5), 0});
        const IsoTpSocket sender(vcan::kSenderSide, senderId, senderId + 1);
        const Bytes payload = random_.bytes(6 + 7 * static_cast<std::size_t>(consecutiveFrames));
        auto sending = std::async(std::launch::async, [&] { return sender.send(payload); });
        Bytes message;
        const int error = receiver.receive(message);
        sending.wait();
        if (error == 0) {
            EXPECT_EQ(message, payload);
            received.push_back(message);
        } else {
            expected[std::format("{:03X} -> {:03X}", senderId, senderId + 1)] = expectedFor(error);
        }
        ++count[error == 0 ? "none" : expectedFor(error).front()];
    }
    letTimeoutsPass();
    const IsoTpOutcome outcome = followIsoTp(recording.stop());
    EXPECT_EQ(outcome.findings, expected);
    ASSERT_EQ(outcome.messages.size(), received.size());
    for (std::size_t i = 0; i < received.size(); ++i) {
        EXPECT_EQ(outcome.messages[i].payload, received[i]);
    }
    for (const auto& [kind, times] : count) {
        std::cout << "Faults that the kernel reported as " << kind << ": " << times << '\n';
    }
}

TEST_F(KernelIsoTp, NoticesThatNobodyListens) {
    vcan::Recording recording(vcan::kSenderSide);
    EXPECT_EQ(IsoTpSocket(vcan::kSenderSide, 0x600, 0x601).send(random_.bytes(100)), ECOMM);
    letTimeoutsPass();
    EXPECT_EQ(followIsoTp(recording.stop()).findings,
              (std::map<std::string, Kinds>{{"600 -> 601", {finding_kind::kNoFlowControl}}}));
}

TEST_F(KernelIsoTp, UnderstandsTheOverflowOfTheKernel) {
    vcan::Recording recording(vcan::kSenderSide);
    const IsoTpSocket receiver(vcan::kSenderSide, 0x601, 0x600);
    // 65536 bytes, more than the kernel takes by default.
    const can_frame first{
        .can_id = 0x600, .len = 8, .__pad = 0, .__res0 = 0, .len8_dlc = 0, .data = {0x10, 0, 0, 1, 0, 0, 1, 2}};
    vcan::RawSocket(vcan::kSenderSide).send(first);
    EXPECT_EQ(followIsoTp(recording.stop()).findings,
              (std::map<std::string, Kinds>{{"600 -> 601", {finding_kind::kOverflow}}}));
}

// ---------------------------------------------------------------- J1939

using J1939Data = std::tuple<std::uint8_t, std::uint8_t, std::uint32_t, Bytes>;  // source, destination, PGN, payload

class J1939Socket {
  public:
    explicit J1939Socket(std::size_t address) {
        socket_.setOption(SOL_SOCKET, SO_BROADCAST, 1);
        socket_.setReceiveTimeout(20s);
        socket_.bind(addressOf(static_cast<std::uint8_t>(address), J1939_NO_PGN), vcan::kSenderSide);
    }

    void send(std::uint8_t destination, std::uint32_t pgn, const Bytes& payload) const {
        sockaddr_can address = addressOf(destination, pgn);
        address.can_family = AF_CAN;
        ASSERT_EQ(::sendto(socket_.fd(), payload.data(), payload.size(), 0, reinterpret_cast<const sockaddr*>(&address),
                           sizeof address),
                  std::ssize(payload));
    }

    J1939Data receive(std::uint8_t destination) const {
        Bytes payload(1 << 12);
        sockaddr_can from{};
        socklen_t fromSize = sizeof from;
        const ssize_t size =
            ::recvfrom(socket_.fd(), payload.data(), payload.size(), 0, reinterpret_cast<sockaddr*>(&from), &fromSize);
        payload.resize(size > 0 ? static_cast<std::size_t>(size) : 0);
        return {from.can_addr.j1939.addr, destination, from.can_addr.j1939.pgn, payload};
    }

  private:
    static sockaddr_can addressOf(std::uint8_t address, std::uint32_t pgn) {
        sockaddr_can result{};
        result.can_addr.j1939.name = J1939_NO_NAME;
        result.can_addr.j1939.addr = address;
        result.can_addr.j1939.pgn = pgn;
        return result;
    }

    vcan::Socket socket_{SOCK_DGRAM, CAN_J1939};
};

struct J1939Outcome {
    std::vector<J1939Data> messages;
    Kinds findings;
};

J1939Outcome followJ1939(const std::string& log) {
    J1939Outcome outcome;
    J1939Transport transport([&outcome](const Finding& finding) { outcome.findings.push_back(finding.kind); });
    for (const Frame& frame : framesOf(log)) {
        transport.expire(frame.time);
        if (auto message = transport.handle(frame, parseJ1939Id(frame.id))) {
            outcome.messages.emplace_back(message->source, message->destination, message->pgn,
                                          std::move(message->payload));
        }
    }
    transport.finish();
    return outcome;
}

class KernelJ1939 : public testing::Test {
  protected:
    static constexpr std::uint8_t kReceiver = 0x10;
    static constexpr std::size_t kFirstSender = 0x20;
    static constexpr std::size_t kSenders = 16;
    static constexpr std::size_t kMaxLength = 1785;

    void SetUp() override {
        if (!vcan::isAvailable(SOCK_DGRAM, CAN_J1939)) {
            GTEST_SKIP() << "needs vcan0, vcan1 and CAN_J1939 sockets, see tests/kernel.sh";
        }
    }

    // In every round all senders send one message at the same time. The kernel receives the messages, canwhy rebuilds
    // them from the recording.
    void compare(std::uint8_t destination, int rounds, std::size_t maxLength) {
        vcan::Recording recording(vcan::kSenderSide);
        const J1939Socket receiver(kReceiver);
        std::array<std::unique_ptr<J1939Socket>, kSenders> senders;
        for (std::size_t i = 0; i < kSenders; ++i) {
            senders[i] = std::make_unique<J1939Socket>(kFirstSender + i);
        }
        std::vector<J1939Data> sent;
        std::vector<J1939Data> received;
        for (int round = 0; round < rounds; ++round) {
            for (std::size_t i = 0; i < kSenders; ++i) {
                const std::uint32_t pgn = destination == J1939_NO_ADDR ? random_.between(0xF000U, 0xFEFFU) : 0xEF00U;
                const Bytes payload = random_.bytes(random_.between<std::size_t>(9, maxLength));
                senders[i]->send(destination, pgn, payload);
                sent.emplace_back(kFirstSender + i, destination, pgn, payload);
            }
            for (std::size_t i = 0; i < kSenders; ++i) {
                received.push_back(receiver.receive(destination));
            }
            // Both ends live in one kernel, which refuses a new transfer until the acknowledgement has gone through.
            std::this_thread::sleep_for(100ms);
            recording.catchUp();
        }
        J1939Outcome outcome = followJ1939(recording.stop());
        std::ranges::sort(sent);
        std::ranges::sort(received);
        std::ranges::sort(outcome.messages);
        EXPECT_TRUE(received == sent);
        EXPECT_TRUE(outcome.messages == sent);
        EXPECT_EQ(outcome.findings, Kinds{});
        std::cout << "J1939 transfers compared: " << outcome.messages.size() << '\n';
    }

    Random random_;
};

TEST_F(KernelJ1939, RebuildsTheSameBroadcasts) { compare(J1939_NO_ADDR, 10, 150); }

TEST_F(KernelJ1939, RebuildsTheSameMessagesBetweenTwoNodes) { compare(kReceiver, 20, kMaxLength); }

TEST_F(KernelJ1939, NoticesThatNobodyListens) {
    vcan::Recording recording(vcan::kSenderSide);
    const J1939Socket sender(kFirstSender);
    sender.send(kReceiver, 0xEF00, random_.bytes(100));
    letTimeoutsPass();
    // The kernel gives up as well and says so on the bus.
    EXPECT_EQ(followJ1939(recording.stop()).findings, (Kinds{finding_kind::kTransportTimeout, finding_kind::kAborted}));
}

}  // namespace
}  // namespace canwhy
