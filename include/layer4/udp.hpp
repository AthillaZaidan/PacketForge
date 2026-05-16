#ifndef TCB_LAYER4_UDP_HPP
#define TCB_LAYER4_UDP_HPP

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace tcb {

class UdpDatagram {
public:
    UdpDatagram() = default;

    uint16_t sourcePort() const { return sourcePort_; }
    uint16_t destPort() const { return destPort_; }
    uint16_t length() const { return length_; }
    uint16_t checksum() const { return checksum_; }
    const std::vector<uint8_t>& payload() const { return payload_; }

    void setSourcePort(uint16_t port) { sourcePort_ = port; }
    void setDestPort(uint16_t port) { destPort_ = port; }
    void setChecksum(uint16_t checksum) { checksum_ = checksum; }
    void setPayload(std::vector<uint8_t> payload) { payload_ = std::move(payload); }

    std::vector<uint8_t> toBytes() const;
    static std::optional<UdpDatagram> fromBytes(const std::vector<uint8_t>& raw);

    std::vector<uint8_t> toBytesWithChecksum(const std::string& srcIp, const std::string& dstIp) const;

private:
    uint16_t sourcePort_ = 0;
    uint16_t destPort_ = 0;
    uint16_t length_ = 0;
    uint16_t checksum_ = 0;
    std::vector<uint8_t> payload_;
};

} // namespace tcb

#endif
