#include "layer3/icmp.hpp"

namespace tcb {

std::vector<uint8_t> IcmpMessage::toBytes() const {
    std::vector<uint8_t> bytes;
    bytes.reserve(8 + payload_.size());

    bytes.push_back(type_);
    bytes.push_back(code_);
    bytes.push_back(static_cast<uint8_t>((checksum_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(checksum_ & 0xFF));
    bytes.push_back(static_cast<uint8_t>((identifier_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(identifier_ & 0xFF));
    bytes.push_back(static_cast<uint8_t>((sequence_ >> 8) & 0xFF));
    bytes.push_back(static_cast<uint8_t>(sequence_ & 0xFF));
    bytes.insert(bytes.end(), payload_.begin(), payload_.end());

    return bytes;
}

std::optional<IcmpMessage> IcmpMessage::fromBytes(const std::vector<uint8_t>& raw) {
    if (raw.size() < 8) return std::nullopt;

    IcmpMessage msg;
    size_t offset = 0;
    msg.type_ = raw[offset++];
    msg.code_ = raw[offset++];
    msg.checksum_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;
    msg.identifier_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;
    msg.sequence_ = (static_cast<uint16_t>(raw[offset]) << 8) | raw[offset + 1];
    offset += 2;

    if (raw.size() > offset) {
        msg.payload_.assign(raw.begin() + offset, raw.end());
    }

    return msg;
}

uint16_t IcmpMessage::calculateChecksum() const {
    uint32_t sum = 0;

    sum += (static_cast<uint16_t>(type_) << 8) | code_;
    // checksum zero during calculation
    sum += identifier_;
    sum += sequence_;

    for (size_t i = 0; i + 1 < payload_.size(); i += 2) {
        sum += (static_cast<uint16_t>(payload_[i]) << 8) | payload_[i + 1];
    }
    if (payload_.size() % 2 == 1) {
        sum += (static_cast<uint16_t>(payload_.back()) << 8);
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return static_cast<uint16_t>(~sum);
}

bool IcmpMessage::verifyChecksum() const {
    return calculateChecksum() == checksum_;
}

} // namespace tcb
