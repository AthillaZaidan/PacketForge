#include "layer4/tcp.hpp"
#include "utils/network_utils.hpp"
#include <sstream>

namespace tcb {

std::string tcpFlagsToString(uint8_t flags) {
    std::vector<std::string> parts;
    if (flags & TCP_SYN) parts.push_back("SYN");
    if (flags & TCP_ACK) parts.push_back("ACK");
    if (flags & TCP_FIN) parts.push_back("FIN");
    if (flags & TCP_PSH) parts.push_back("PSH");
    if (flags & TCP_RST) parts.push_back("RST");
    if (parts.empty()) return "NONE";
    std::ostringstream oss;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) oss << "+";
        oss << parts[i];
    }
    return oss.str();
}

std::vector<uint8_t> TCPSegment::toBytes() const {
    std::vector<uint8_t> bytes;
    bytes.reserve(HEADER_LEN + payload_.size());

    bytes.push_back(static_cast<uint8_t>((sourcePort_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(sourcePort_ & 0xFF));
    bytes.push_back(static_cast<uint8_t>((destPort_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(destPort_ & 0xFF));

    bytes.push_back(static_cast<uint8_t>((seqNum_ >> 24) & 0xFF));
    bytes.push_back(static_cast<uint8_t>((seqNum_ >> 16) & 0xFF));
    bytes.push_back(static_cast<uint8_t>((seqNum_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(seqNum_ & 0xFF));

    bytes.push_back(static_cast<uint8_t>((ackNum_ >> 24) & 0xFF));
    bytes.push_back(static_cast<uint8_t>((ackNum_ >> 16) & 0xFF));
    bytes.push_back(static_cast<uint8_t>((ackNum_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(ackNum_ & 0xFF));

    uint8_t offsetReserved = static_cast<uint8_t>((dataOffset_ << 4) & 0xF0);
    bytes.push_back(offsetReserved);
    bytes.push_back(flags_);

    bytes.push_back(static_cast<uint8_t>((windowSize_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(windowSize_ & 0xFF));
    bytes.push_back(static_cast<uint8_t>((checksum_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(checksum_ & 0xFF));
    bytes.push_back(static_cast<uint8_t>((urgentPointer_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(urgentPointer_ & 0xFF));

    bytes.insert(bytes.end(), payload_.begin(), payload_.end());
    return bytes;
}

std::optional<TCPSegment> TCPSegment::fromBytes(const std::vector<uint8_t>& raw) {
    if (raw.size() < HEADER_LEN) return std::nullopt;

    TCPSegment seg;
    size_t offset = 0;

    seg.sourcePort_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;
    seg.destPort_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;

    seg.seqNum_ = (static_cast<uint32_t>(raw[offset]) << 24) |
                  (static_cast<uint32_t>(raw[offset + 1]) << 16) |
                  (static_cast<uint32_t>(raw[offset + 2]) << 8) |
                  raw[offset + 3];
    offset += 4;

    seg.ackNum_ = (static_cast<uint32_t>(raw[offset]) << 24) |
                  (static_cast<uint32_t>(raw[offset + 1]) << 16) |
                  (static_cast<uint32_t>(raw[offset + 2]) << 8) |
                  raw[offset + 3];
    offset += 4;

    seg.dataOffset_ = (raw[offset] >> 4) & 0x0F;
    offset += 1;
    seg.flags_ = raw[offset];
    offset += 1;

    seg.windowSize_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;
    seg.checksum_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;
    seg.urgentPointer_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;

    size_t headerLen = seg.dataOffset_ * 4;
    if (raw.size() > headerLen) {
        seg.payload_.assign(raw.begin() + headerLen, raw.end());
    }

    return seg;
}

std::vector<uint8_t> TCPSegment::toBytesWithChecksum(const std::string& srcIp, const std::string& dstIp) const {
    auto bytes = toBytes();
    // Set checksum field to 0 for calculation
    bytes[16] = 0;
    bytes[17] = 0;
    uint16_t checksum = calculateTransportChecksum(srcIp, dstIp, 6, bytes);
    bytes[16] = static_cast<uint8_t>((checksum >> 8) & 0xFF);
    bytes[17] = static_cast<uint8_t>(checksum & 0xFF);
    return bytes;
}

} // namespace tcb
