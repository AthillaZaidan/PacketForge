#ifndef TCB_LAYER3_IPV4_HPP
#define TCB_LAYER3_IPV4_HPP

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace tcb {

class Ipv4Packet {
public:
    Ipv4Packet() = default;

    uint8_t versionIhl() const { return versionIhl_; }
    uint8_t tos() const { return tos_; }
    uint16_t totalLength() const { return totalLength_; }
    uint16_t identification() const { return identification_; }
    uint16_t flagsFragment() const { return flagsFragment_; }
    uint8_t ttl() const { return ttl_; }
    uint8_t protocol() const { return protocol_; }
    uint16_t checksum() const { return checksum_; }
    std::string sourceIp() const { return sourceIp_; }
    std::string destIp() const { return destIp_; }
    const std::vector<uint8_t>& payload() const { return payload_; }

    void setVersionIhl(uint8_t v) { versionIhl_ = v; }
    void setTos(uint8_t v) { tos_ = v; }
    void setTotalLength(uint16_t v) { totalLength_ = v; }
    void setIdentification(uint16_t v) { identification_ = v; }
    void setFlagsFragment(uint16_t v) { flagsFragment_ = v; }
    void setTtl(uint8_t v) { ttl_ = v; }
    void setProtocol(uint8_t v) { protocol_ = v; }
    void setChecksum(uint16_t v) { checksum_ = v; }
    void setSourceIp(std::string ip) { sourceIp_ = std::move(ip); }
    void setDestIp(std::string ip) { destIp_ = std::move(ip); }
    void setPayload(std::vector<uint8_t> payload) { payload_ = std::move(payload); }

    std::vector<uint8_t> toBytes() const;
    static std::optional<Ipv4Packet> fromBytes(const std::vector<uint8_t>& raw);

    uint16_t calculateChecksum() const;
    bool verifyChecksum() const;

    static constexpr uint8_t PROTO_ICMP = 1;
    static constexpr uint8_t PROTO_TCP  = 6;
    static constexpr uint8_t PROTO_UDP  = 17;

private:
    uint8_t versionIhl_ = 0x45; // Version 4, IHL 5 (20 bytes)
    uint8_t tos_ = 0;
    uint16_t totalLength_ = 0;
    uint16_t identification_ = 0;
    uint16_t flagsFragment_ = 0;
    uint8_t ttl_ = 64;
    uint8_t protocol_ = 0;
    uint16_t checksum_ = 0;
    std::string sourceIp_;
    std::string destIp_;
    std::vector<uint8_t> payload_;
};

} // namespace tcb

#endif
