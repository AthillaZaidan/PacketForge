#ifndef TCB_LAYER3_ICMP_HPP
#define TCB_LAYER3_ICMP_HPP

#include <cstdint>
#include <optional>
#include <vector>

namespace tcb {

class IcmpMessage {
public:
    IcmpMessage() = default;

    uint8_t type() const { return type_; }
    uint8_t code() const { return code_; }
    uint16_t checksum() const { return checksum_; }
    uint16_t identifier() const { return identifier_; }
    uint16_t sequence() const { return sequence_; }
    const std::vector<uint8_t>& payload() const { return payload_; }

    void setType(uint8_t v) { type_ = v; }
    void setCode(uint8_t v) { code_ = v; }
    void setChecksum(uint16_t v) { checksum_ = v; }
    void setIdentifier(uint16_t v) { identifier_ = v; }
    void setSequence(uint16_t v) { sequence_ = v; }
    void setPayload(std::vector<uint8_t> payload) { payload_ = std::move(payload); }

    std::vector<uint8_t> toBytes() const;
    static std::optional<IcmpMessage> fromBytes(const std::vector<uint8_t>& raw);

    uint16_t calculateChecksum() const;
    bool verifyChecksum() const;

    static constexpr uint8_t TYPE_ECHO_REPLY        = 0;
    static constexpr uint8_t TYPE_DEST_UNREACHABLE  = 3;
    static constexpr uint8_t TYPE_ECHO_REQUEST      = 8;
    static constexpr uint8_t TYPE_TIME_EXCEEDED     = 11;

private:
    uint8_t type_ = 0;
    uint8_t code_ = 0;
    uint16_t checksum_ = 0;
    uint16_t identifier_ = 0;
    uint16_t sequence_ = 0;
    std::vector<uint8_t> payload_;
};

} // namespace tcb

#endif
