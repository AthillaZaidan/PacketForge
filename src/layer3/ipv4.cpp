#include "layer3/ipv4.hpp"

#include "utils/network_utils.hpp"

#include <cstring>

namespace tcb {

std::vector<uint8_t> Ipv4Packet::toBytes() const {
    std::vector<uint8_t> bytes;
    bytes.reserve(20 + payload_.size());

    bytes.push_back(versionIhl_);
    bytes.push_back(tos_);
    bytes.push_back(static_cast<uint8_t>((totalLength_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(totalLength_ & 0xFF));
    bytes.push_back(static_cast<uint8_t>((identification_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(identification_ & 0xFF));
    bytes.push_back(static_cast<uint8_t>((flagsFragment_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(flagsFragment_ & 0xFF));
    bytes.push_back(ttl_);
    bytes.push_back(protocol_);
    bytes.push_back(static_cast<uint8_t>((checksum_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(checksum_ & 0xFF));

    auto src = ipToBytes(sourceIp_);
    if (src.size() < 4) src.resize(4, 0);
    bytes.insert(bytes.end(), src.begin(), src.end());

    auto dst = ipToBytes(destIp_);
    if (dst.size() < 4) dst.resize(4, 0);
    bytes.insert(bytes.end(), dst.begin(), dst.end());

    bytes.insert(bytes.end(), payload_.begin(), payload_.end());

    return bytes;
}

std::optional<Ipv4Packet> Ipv4Packet::fromBytes(const std::vector<uint8_t>& raw) {
    if (raw.size() < 20) return std::nullopt;

    Ipv4Packet pkt;
    size_t offset = 0;

    pkt.versionIhl_ = raw[offset++];
    pkt.tos_ = raw[offset++];
    pkt.totalLength_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;
    pkt.identification_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;
    pkt.flagsFragment_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;
    pkt.ttl_ = raw[offset++];
    pkt.protocol_ = raw[offset++];
    pkt.checksum_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;

    pkt.sourceIp_ = bytesToIp(std::vector<uint8_t>(raw.begin() + offset, raw.begin() + offset + 4));
    offset += 4;
    pkt.destIp_ = bytesToIp(std::vector<uint8_t>(raw.begin() + offset, raw.begin() + offset + 4));
    offset += 4;

    uint8_t ihl = pkt.versionIhl_ & 0x0F;
    size_t headerLen = ihl * 4;
    if (raw.size() > headerLen) {
        pkt.payload_.assign(raw.begin() + headerLen, raw.end());
    }

    return pkt;
}

uint16_t Ipv4Packet::calculateChecksum() const {
    uint32_t sum = 0;

    sum += (static_cast<uint16_t>(versionIhl_) << 8) | tos_;
    sum += totalLength_;
    sum += identification_;
    sum += flagsFragment_;
    sum += (static_cast<uint16_t>(ttl_) << 8) | protocol_;
    // checksum field is treated as 0 during calculation

    auto src = ipToBytes(sourceIp_);
    auto dst = ipToBytes(destIp_);
    if (src.size() < 4) src.resize(4, 0);
    if (dst.size() < 4) dst.resize(4, 0);

    sum += (static_cast<uint16_t>(src[0]) << 8) | src[1];
    sum += (static_cast<uint16_t>(src[2]) << 8) | src[3];
    sum += (static_cast<uint16_t>(dst[0]) << 8) | dst[1];
    sum += (static_cast<uint16_t>(dst[2]) << 8) | dst[3];

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return static_cast<uint16_t>(~sum);
}

bool Ipv4Packet::verifyChecksum() const {
    return calculateChecksum() == checksum_;
}

} // namespace tcb
