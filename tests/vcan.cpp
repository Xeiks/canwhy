#include "vcan.hpp"

#include <linux/can/raw.h>
#include <net/if.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <format>
#include <stdexcept>
#include <system_error>

namespace canwhy::vcan {
namespace {

// Frames that no protocol here uses. They mark the beginning and the end of a recording.
constexpr std::uint32_t kStartMarker = 0x001;
constexpr std::uint32_t kEndMarker = 0x002;

constexpr int kLargeBuffer = 8 << 20;

void check(bool succeeded, const char* what) {
    if (!succeeded) {
        throw std::system_error(errno, std::generic_category(), what);
    }
}

}  // namespace

bool isAvailable(int socketType, int protocol) {
    if (if_nametoindex(kSenderSide) == 0 || if_nametoindex(kReceiverSide) == 0) {
        return false;
    }
    const int fd = ::socket(PF_CAN, socketType, protocol);
    if (fd >= 0) {
        ::close(fd);
    }
    return fd >= 0;
}

Socket::Socket(int socketType, int protocol) : fd_(::socket(PF_CAN, socketType | SOCK_CLOEXEC, protocol)) {
    check(fd_ >= 0, "socket");
}

Socket::~Socket() { ::close(fd_); }

void Socket::setOption(int level, int name, const void* value, std::size_t size) {
    check(::setsockopt(fd_, level, name, value, static_cast<socklen_t>(size)) == 0, "setsockopt");
}

void Socket::bind(sockaddr_can address, const char* interface) {
    address.can_family = AF_CAN;
    address.can_ifindex = static_cast<int>(if_nametoindex(interface));
    check(::bind(fd_, reinterpret_cast<const sockaddr*>(&address), sizeof address) == 0, "bind");
}

void Socket::setReceiveTimeout(std::chrono::milliseconds timeout) {
    const auto seconds = std::chrono::floor<std::chrono::seconds>(timeout);
    setOption(SOL_SOCKET, SO_RCVTIMEO,
              timeval{.tv_sec = seconds.count(), .tv_usec = std::chrono::microseconds(timeout - seconds).count()});
}

RawSocket::RawSocket(const char* interface) : socket_(SOCK_RAW, CAN_RAW) {
    socket_.setOption(SOL_SOCKET, SO_RCVBUFFORCE, kLargeBuffer);
    socket_.setReceiveTimeout(std::chrono::milliseconds(100));
    socket_.bind({}, interface);
}

void RawSocket::send(const can_frame& frame) const {
    check(::write(socket_.fd(), &frame, sizeof frame) == sizeof frame, "write");
}

bool RawSocket::receive(can_frame& frame) const { return ::read(socket_.fd(), &frame, sizeof frame) == sizeof frame; }

Recording::Recording(const char* interface) : markers_(interface), log_(std::tmpfile()) {
    check(log_ != nullptr, "tmpfile");
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, ::fileno(log_), STDOUT_FILENO);
    // -d adds a line when candump was too slow and lost frames, which the tests then fail to read.
    std::string arguments[] = {"candump", "-L", "-d", "-r", std::to_string(kLargeBuffer), interface};
    std::array<char*, std::size(arguments) + 1> argv{};
    std::ranges::transform(arguments, argv.begin(), [](std::string& argument) { return argument.data(); });
    errno = ::posix_spawnp(&candump_, "candump", &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    check(errno == 0, "candump");
    waitForMarker(kStartMarker);
}

Recording::~Recording() {
    ::kill(candump_, SIGKILL);
    ::waitpid(candump_, nullptr, 0);
    std::fclose(log_);
}

void Recording::catchUp() { waitForMarker(kEndMarker); }

std::string Recording::stop() { return waitForMarker(kEndMarker); }

// candump doesn't say when it is ready or how far it is, so frames are sent until one of them is in the log.
std::string Recording::waitForMarker(std::uint32_t id) {
    constexpr int kAttempts = 1000;
    const std::string marker = std::format(" {:03X}#\n", id);
    for (int attempt = 0; attempt < kAttempts; ++attempt) {
        markers_.send({.can_id = id, .len = 0, .__pad = 0, .__res0 = 0, .len8_dlc = 0, .data = {}});
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        std::string text = readLog();
        if (text.ends_with(marker)) {
            return text;
        }
    }
    throw std::runtime_error("candump does not record");
}

// candump writes at the position that it shares with this process, so reading must not move it.
std::string Recording::readLog() const {
    std::string text(static_cast<std::size_t>(::lseek(::fileno(log_), 0, SEEK_CUR)), '\0');
    const ssize_t size = ::pread(::fileno(log_), text.data(), text.size(), 0);
    check(size >= 0, "pread");
    text.resize(static_cast<std::size_t>(size));
    return text;
}

Gateway::Gateway(Damage damage) {
    const auto carry = [this](const RawSocket& from, const RawSocket& to, const Damage& pass) {
        can_frame frame;
        while (!stopping_) {
            if (from.receive(frame)) {
                pass(frame, [&] { to.send(frame); });
            }
        }
    };
    toReceiver_ = std::thread([this, carry, damage = std::move(damage)] { carry(senderSide_, receiverSide_, damage); });
    toSender_ = std::thread([this, carry] {
        carry(receiverSide_, senderSide_, [](const can_frame&, const std::function<void()>& forward) { forward(); });
    });
}

Gateway::~Gateway() {
    stopping_ = true;
    toReceiver_.join();
    toSender_.join();
}

}  // namespace canwhy::vcan
