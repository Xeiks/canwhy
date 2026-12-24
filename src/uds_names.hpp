#pragma once

#include <cstdint>
#include <string>

namespace canwhy {

// "ReadDataByIdentifier (0x22)", or "service 0x99" for one that is not known.
std::string serviceText(std::uint8_t service);

// What a negative response code means, in plain words.
std::string refusalText(std::uint8_t code);

// Whether the second byte of a request is a sub-function, whose top bit asks the ECU to keep quiet when all is well.
bool hasSubFunction(std::uint8_t service);

}  // namespace canwhy
