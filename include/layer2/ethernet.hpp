#ifndef TCB_LAYER2_ETHERNET_HPP
#define TCB_LAYER2_ETHERNET_HPP

#include <cstdint>
#include <optional>
#include <vector>

namespace tcb {

constexpr uint16_t ETHER_TYPE_IPV4 = 0x0800;
constexpr uint16_t ETHER_TYPE_ARP  = 0x0806;

class EthernetFrame {
public:
    EthernetFrame() = default;

    const std::vector<uint8_t>& dstMac() const { return dstMac_; }
    const std::vector<uint8_t>& srcMac() const { return srcMac_; }
    uint16_t etherType() const { return etherType_; }
    std::optional<uint16_t> vlanId() const { return vlanId_; }
    const std::vector<uint8_t>& payload() const { return payload_; }

    void setDstMac(std::vector<uint8_t> mac) { dstMac_ = std::move(mac); }
    void setSrcMac(std::vector<uint8_t> mac) { srcMac_ = std::move(mac); }
    void setEtherType(uint16_t type) { etherType_ = type; }
    void setVlanId(uint16_t id) { vlanId_ = id; }
    void setPayload(std::vector<uint8_t> payload) { payload_ = std::move(payload); }

    std::vector<uint8_t> toBytes() const;
    static std::optional<EthernetFrame> fromBytes(const std::vector<uint8_t>& raw);

private:
    std::vector<uint8_t> dstMac_;      // 6 bytes
    std::vector<uint8_t> srcMac_;      // 6 bytes
    uint16_t etherType_ = 0;           // 2 bytes
    std::optional<uint16_t> vlanId_;   // 2 bytes if present
    std::vector<uint8_t> payload_;
};

} // namespace tcb

#endif
