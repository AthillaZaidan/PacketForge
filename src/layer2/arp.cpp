#include "layer2/arp.hpp"

#include "utils/network_utils.hpp"

namespace tcb {

std::vector<uint8_t> ARPMessage::toBytes() const {
    std::vector<uint8_t> bytes;

    // Hardware Type (Ethernet = 1)
    bytes.push_back(0x00);
    bytes.push_back(0x01);

    // Protocol Type (IPv4 = 0x0800)
    bytes.push_back(0x08);
    bytes.push_back(0x00);

    // Hardware Address Length (6)
    bytes.push_back(0x06);

    // Protocol Address Length (4)
    bytes.push_back(0x04);

    // Opcode (2 bytes, big-endian)
    bytes.push_back(static_cast<uint8_t>((opcode_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(opcode_ & 0xFF));

    // Sender MAC (6 bytes)
    bytes.insert(bytes.end(), senderMac_.begin(), senderMac_.end());
    if (senderMac_.size() < 6) bytes.resize(bytes.size() + (6 - senderMac_.size()), 0);

    // Sender IP (4 bytes)
    auto senderIpBytes = ipToBytes(senderIp_);
    if (senderIpBytes.size() < 4) senderIpBytes.resize(4, 0);
    bytes.insert(bytes.end(), senderIpBytes.begin(), senderIpBytes.end());

    // Target MAC (6 bytes)
    bytes.insert(bytes.end(), targetMac_.begin(), targetMac_.end());
    if (targetMac_.size() < 6) bytes.resize(bytes.size() + (6 - targetMac_.size()), 0);

    // Target IP (4 bytes)
    auto targetIpBytes = ipToBytes(targetIp_);
    if (targetIpBytes.size() < 4) targetIpBytes.resize(4, 0);
    bytes.insert(bytes.end(), targetIpBytes.begin(), targetIpBytes.end());

    return bytes;
}

} // namespace tcb
