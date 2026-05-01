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

std::optional<ARPMessage> ARPMessage::fromBytes(const std::vector<uint8_t>& raw) {
    if (raw.size() < 28) return std::nullopt;

    // Verify Ethernet/IPv4 ARP
    if (raw[0] != 0x00 || raw[1] != 0x01) return std::nullopt;
    if (raw[2] != 0x08 || raw[3] != 0x00) return std::nullopt;
    if (raw[4] != 0x06 || raw[5] != 0x04) return std::nullopt;

    ARPMessage msg;
    size_t offset = 6;

    // Opcode
    msg.opcode_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;

    // Sender MAC
    msg.senderMac_.assign(raw.begin() + offset, raw.begin() + offset + 6);
    offset += 6;

    // Sender IP
    msg.senderIp_ = bytesToIp(std::vector<uint8_t>(raw.begin() + offset, raw.begin() + offset + 4));
    offset += 4;

    // Target MAC
    msg.targetMac_.assign(raw.begin() + offset, raw.begin() + offset + 6);
    offset += 6;

    // Target IP
    msg.targetIp_ = bytesToIp(std::vector<uint8_t>(raw.begin() + offset, raw.begin() + offset + 4));
    offset += 4;

    return msg;
}

bool ArpCache::hasEntry(const std::string& ip) const {
    return entries_.find(ip) != entries_.end();
}

std::string ArpCache::getMac(const std::string& ip) const {
    auto it = entries_.find(ip);
    if (it != entries_.end()) return it->second;
    return "";
}

void ArpCache::setEntry(const std::string& ip, const std::string& mac) {
    entries_[ip] = mac;
}

void ArpCache::removeEntry(const std::string& ip) {
    entries_.erase(ip);
}

void ArpCache::enqueuePacket(const std::string& ip, std::vector<uint8_t> packet) {
    queue_[ip].push_back(std::move(packet));
}

std::vector<std::vector<uint8_t>> ArpCache::dequeuePackets(const std::string& ip) {
    auto it = queue_.find(ip);
    if (it == queue_.end()) return {};
    auto packets = std::move(it->second);
    queue_.erase(it);
    return packets;
}

} // namespace tcb
