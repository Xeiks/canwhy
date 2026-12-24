#include "uds_names.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <string_view>

namespace canwhy {
namespace {

struct Service {
    std::uint8_t id;
    std::string_view name;
    bool hasSubFunction;
};

// Names as in public tools and on Wikipedia, "Unified Diagnostic Services".
constexpr std::array kServices = {
    Service{0x10, "DiagnosticSessionControl", true},
    Service{0x11, "ECUReset", true},
    Service{0x14, "ClearDiagnosticInformation", false},
    Service{0x19, "ReadDTCInformation", true},
    Service{0x22, "ReadDataByIdentifier", false},
    Service{0x23, "ReadMemoryByAddress", false},
    Service{0x24, "ReadScalingDataByIdentifier", false},
    Service{0x27, "SecurityAccess", true},
    Service{0x28, "CommunicationControl", true},
    Service{0x29, "Authentication", true},
    Service{0x2A, "ReadDataByPeriodicIdentifier", false},
    Service{0x2C, "DynamicallyDefineDataIdentifier", true},
    Service{0x2E, "WriteDataByIdentifier", false},
    Service{0x2F, "InputOutputControlByIdentifier", false},
    Service{0x31, "RoutineControl", true},
    Service{0x34, "RequestDownload", false},
    Service{0x35, "RequestUpload", false},
    Service{0x36, "TransferData", false},
    Service{0x37, "RequestTransferExit", false},
    Service{0x38, "RequestFileTransfer", false},
    Service{0x3D, "WriteMemoryByAddress", false},
    Service{0x3E, "TesterPresent", true},
    Service{0x84, "SecuredDataTransmission", false},
    Service{0x85, "ControlDTCSetting", true},
    Service{0x86, "ResponseOnEvent", true},
    Service{0x87, "LinkControl", true},
};

struct Refusal {
    std::uint8_t code;
    std::string_view meaning;
};

// The codes are public, for example in the Python package udsoncan. The wording is our own.
constexpr std::array kRefusals = {
    Refusal{0x10, "the ECU refuses without giving a reason"},
    Refusal{0x11, "the ECU does not have this service"},
    Refusal{0x12, "the ECU has the service, but not this sub-function"},
    Refusal{0x13, "the request has a wrong length or format"},
    Refusal{0x14, "the answer would not fit into one message"},
    Refusal{0x21, "the ECU is busy, the tester should ask again"},
    Refusal{0x22, "the conditions for it are not met right now"},
    Refusal{0x24, "another request has to come first"},
    Refusal{0x25, "a node behind this ECU did not answer"},
    Refusal{0x26, "a fault in the ECU prevents it"},
    Refusal{0x31, "an identifier, address or value in the request is out of range or not supported"},
    Refusal{0x33, "the ECU is locked, security access has to come first"},
    Refusal{0x34, "the tester has to authenticate first"},
    Refusal{0x35, "the security key is wrong"},
    Refusal{0x36, "too many wrong security keys"},
    Refusal{0x37, "the waiting time after wrong security keys is not over"},
    Refusal{0x70, "the ECU does not accept a download or upload here"},
    Refusal{0x71, "the data transfer was stopped by a fault"},
    Refusal{0x72, "erasing or writing the memory failed"},
    Refusal{0x73, "a block of the data transfer is missing or out of order"},
    Refusal{0x78, "the ECU needs more time, the answer will follow"},
    Refusal{0x7E, "the sub-function is not available in the current session"},
    Refusal{0x7F, "the service is not available in the current session"},
    Refusal{0x81, "the engine speed is too high"},
    Refusal{0x82, "the engine speed is too low"},
    Refusal{0x83, "the engine is running"},
    Refusal{0x84, "the engine is not running"},
    Refusal{0x85, "the engine has not run long enough"},
    Refusal{0x86, "the temperature is too high"},
    Refusal{0x87, "the temperature is too low"},
    Refusal{0x88, "the vehicle is too fast"},
    Refusal{0x89, "the vehicle is too slow"},
    Refusal{0x8A, "the accelerator is pressed too far"},
    Refusal{0x8B, "the accelerator is not pressed far enough"},
    Refusal{0x8C, "the transmission is not in neutral"},
    Refusal{0x8D, "no gear is engaged"},
    Refusal{0x8F, "the brake is not pressed"},
    Refusal{0x90, "the shift lever is not in park"},
    Refusal{0x91, "the torque converter clutch is locked"},
    Refusal{0x92, "the voltage is too high"},
    Refusal{0x93, "the voltage is too low"},
};

const Service* findService(std::uint8_t id) {
    const auto* found = std::ranges::find(kServices, id, &Service::id);
    return found == kServices.end() ? nullptr : found;
}

}  // namespace

std::string serviceText(std::uint8_t service) {
    const Service* known = findService(service);
    return known ? std::format("{} (0x{:02X})", known->name, service) : std::format("service 0x{:02X}", service);
}

std::string refusalText(std::uint8_t code) {
    constexpr std::uint8_t kFirstManufacturerCode = 0xF0;
    if (const auto* found = std::ranges::find(kRefusals, code, &Refusal::code); found != kRefusals.end()) {
        return std::string(found->meaning);
    }
    return code >= kFirstManufacturerCode ? "a reason that only the manufacturer knows"
                                          : "a reason with no public meaning";
}

bool hasSubFunction(std::uint8_t service) {
    const Service* known = findService(service);
    return known && known->hasSubFunction;
}

}  // namespace canwhy
