#include "layer2/ethernet.hpp"

#include <cstring>

namespace tcb {

std::vector<uint8_t> EthernetFrame::toBytes() const {
    std::vector<uint8_t> bytes;
    bytes.reserve(14 + (vlanId_.has_value() ? 4 : 0) + payload_.size());

    // Destination MAC (6 bytes)
    bytes.insert(bytes.end(), dstMac_.begin(), dstMac_.end());
    if (dstMac_.size() < 6) bytes.resize(bytes.size() + (6 - dstMac_.size()), 0);

    // Source MAC (6 bytes)
    bytes.insert(bytes.end(), srcMac_.begin(), srcMac_.end());
    if (srcMac_.size() < 6) bytes.resize(bytes.size() + (6 - srcMac_.size()), 0);

    // VLAN Tag (optional)
    if (vlanId_.has_value()) {
        bytes.push_back(0x81);
        bytes.push_back(0x00);
        bytes.push_back(static_cast<uint8_t>((vlanId_.value() >> 8) & 0xFF));
        bytes.push_back(static_cast<uint8_t>(vlanId_.value() & 0xFF));
    }

    // EtherType (2 bytes, big-endian)
    bytes.push_back(static_cast<uint8_t>((etherType_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(etherType_ & 0xFF));

    // Payload
    bytes.insert(bytes.end(), payload_.begin(), payload_.end());

    return bytes;
}

} // namespace tcb
