#pragma once

#include <linux/can.h>
#include <sys/types.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <string>
#include <thread>

// Virtual CAN interfaces, the kernel's own protocol stacks and candump, for the tests that compare with them.
namespace canwhy::vcan {

// Two interfaces that the tests expect to be there already, see tests/kernel.sh.
inline constexpr const char* kSenderSide = "vcan0";
inline constexpr const char* kReceiverSide = "vcan1";

// Whether both interfaces exist and the kernel can open sockets of this CAN protocol.
bool isAvailable(int socketType, int protocol);

class Socket {
  public:
    Socket(int socketType, int protocol);
    ~Socket();
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;

    int fd() const { return fd_; }

    template <typename Option>
    void setOption(int level, int name, const Option& value) {
        setOption(level, name, &value, sizeof value);
    }
    void bind(sockaddr_can address, const char* interface);
    void setReceiveTimeout(std::chrono::milliseconds timeout);

  private:
    void setOption(int level, int name, const void* value, std::size_t size);

    int fd_;
};

// Sees and sends single frames.
class RawSocket {
  public:
    explicit RawSocket(const char* interface);

    void send(const can_frame& frame) const;
    bool receive(can_frame& frame) const;  // false after 100 ms without a frame

  private:
    Socket socket_;
};

// Runs candump on an interface, so that the log is written by the same program as in real life.
class Recording {
  public:
    explicit Recording(const char* interface);
    ~Recording();
    Recording(const Recording&) = delete;
    Recording& operator=(const Recording&) = delete;

    // Waits until candump has written everything that was sent so far. It loses frames when it falls far behind.
    void catchUp();

    // Returns the log, once everything that was sent so far is in it.
    std::string stop();

  private:
    std::string waitForMarker(std::uint32_t id);
    std::string readLog() const;

    RawSocket markers_;
    pid_t candump_ = -1;
    std::FILE* log_;
};

// Carries frames between the two interfaces and may damage the traffic towards the receiver.
class Gateway {
  public:
    // Gets every frame on its way to the receiver and passes it on with `forward`: never, once or several times.
    using Damage = std::function<void(const can_frame& frame, const std::function<void()>& forward)>;

    explicit Gateway(Damage damage);
    ~Gateway();
    Gateway(const Gateway&) = delete;
    Gateway& operator=(const Gateway&) = delete;

  private:
    // The kernel does not give a socket its own frames back, so nothing goes round in circles.
    RawSocket senderSide_{kSenderSide};
    RawSocket receiverSide_{kReceiverSide};
    std::atomic<bool> stopping_ = false;
    std::thread toReceiver_;
    std::thread toSender_;
};

}  // namespace canwhy::vcan
