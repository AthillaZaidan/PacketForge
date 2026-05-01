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

std::optional<EthernetFrame> EthernetFrame::fromBytes(const std::vector<uint8_t>& raw) {
    if (raw.size() < 14) return std::nullopt;

    EthernetFrame frame;
    size_t offset = 0;

    // Destination MAC
    frame.dstMac_.assign(raw.begin() + offset, raw.begin() + offset + 6);
    offset += 6;

    // Source MAC
    frame.srcMac_.assign(raw.begin() + offset, raw.begin() + offset + 6);
    offset += 6;

    // Check for VLAN tag (TPID = 0x8100)
    if (raw.size() >= offset + 2 && raw[offset] == 0x81 && raw[offset + 1] == 0x00) {
        offset += 2; // skip TPID
        uint16_t vlanId = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
        frame.vlanId_ = vlanId;
        offset += 2;
    }

    // EtherType
    if (raw.size() < offset + 2) return std::nullopt;
    frame.etherType_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;

    // Payload
    if (raw.size() > offset) {
        frame.payload_.assign(raw.begin() + offset, raw.end());
    }

    return frame;
}

} // namespace tcb
