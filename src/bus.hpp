#pragma once

#include "address_claims.hpp"
#include "finding.hpp"
#include "frame.hpp"
#include "iso_tp.hpp"
#include "iso_tp_addresses.hpp"
#include "j1939_transport.hpp"
#include "trouble_codes.hpp"
#include "uds.hpp"

namespace canwhy {

// Everything that is followed on one CAN interface.
class Bus {
  public:
    // `addresses` has to outlive the bus.
    Bus(const IsoTpAddresses& addresses, const FindingSink& report);

    void handle(const Frame& frame);

    // The log is over; its last frame, on any interface, came at `end`.
    void finish(Timestamp end);

    // The latest time seen so far.
    Timestamp now() const { return now_; }

  private:
    void advance(Timestamp time);
    void handleJ1939(const Frame& frame);

    const IsoTpAddresses& addresses_;
    IsoTpTransport isoTp_;
    UdsConversations uds_;
    J1939Transport j1939_;
    AddressClaims claims_;
    TroubleCodes troubleCodes_;
    Timestamp now_{};
};

}  // namespace canwhy
