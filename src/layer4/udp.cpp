#include "layer4/udp.hpp"
#include "utils/network_utils.hpp"

namespace tcb {

std::vector<uint8_t> UdpDatagram::toBytes() const {
    std::vector<uint8_t> bytes;
    uint16_t len = static_cast<uint16_t>(8 + payload_.size());
    bytes.reserve(len);

    bytes.push_back(static_cast<uint8_t>((sourcePort_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(sourcePort_ & 0xFF));
    bytes.push_back(static_cast<uint8_t>((destPort_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(destPort_ & 0xFF));
    bytes.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(len & 0xFF));
    bytes.push_back(static_cast<uint8_t>((checksum_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(checksum_ & 0xFF));

    bytes.insert(bytes.end(), payload_.begin(), payload_.end());
    return bytes;
}

std::optional<UdpDatagram> UdpDatagram::fromBytes(const std::vector<uint8_t>& raw) {
    if (raw.size() < 8) return std::nullopt;

    UdpDatagram dg;
    size_t offset = 0;
    dg.sourcePort_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;
    dg.destPort_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;
    dg.length_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;
    dg.checksum_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;

    if (raw.size() > offset) {
        dg.payload_.assign(raw.begin() + offset, raw.end());
    }
    return dg;
}

std::vector<uint8_t> UdpDatagram::toBytesWithChecksum(const std::string& srcIp, const std::string& dstIp) const {
    auto bytes = toBytes();
    // Set checksum field to 0 for calculation
    bytes[6] = 0;
    bytes[7] = 0;
    uint16_t checksum = calculateTransportChecksum(srcIp, dstIp, 17, bytes);
    bytes[6] = static_cast<uint8_t>((checksum >> 8) & 0xFF);
    bytes[7] = static_cast<uint8_t>(checksum & 0xFF);
    return bytes;
}

} // namespace tcb
