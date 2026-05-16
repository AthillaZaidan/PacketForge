#ifndef TCB_LAYER4_TCP_HPP
#define TCB_LAYER4_TCP_HPP

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace tcb {

constexpr uint8_t TCP_FIN = 0x01;
constexpr uint8_t TCP_SYN = 0x02;
constexpr uint8_t TCP_RST = 0x04;
constexpr uint8_t TCP_PSH = 0x08;
constexpr uint8_t TCP_ACK = 0x10;

std::string tcpFlagsToString(uint8_t flags);

class TCPSegment {
public:
    TCPSegment() = default;

    uint16_t sourcePort() const { return sourcePort_; }
    uint16_t destPort() const { return destPort_; }
    uint32_t seqNum() const { return seqNum_; }
    uint32_t ackNum() const { return ackNum_; }
    uint8_t dataOffset() const { return dataOffset_; }
    uint8_t flags() const { return flags_; }
    uint16_t windowSize() const { return windowSize_; }
    uint16_t checksum() const { return checksum_; }
    uint16_t urgentPointer() const { return urgentPointer_; }
    const std::vector<uint8_t>& payload() const { return payload_; }

    void setSourcePort(uint16_t port) { sourcePort_ = port; }
    void setDestPort(uint16_t port) { destPort_ = port; }
    void setSeqNum(uint32_t seq) { seqNum_ = seq; }
    void setAckNum(uint32_t ack) { ackNum_ = ack; }
    void setDataOffset(uint8_t off) { dataOffset_ = off; }
    void setFlags(uint8_t flags) { flags_ = flags; }
    void setWindowSize(uint16_t win) { windowSize_ = win; }
    void setChecksum(uint16_t checksum) { checksum_ = checksum; }
    void setUrgentPointer(uint16_t ptr) { urgentPointer_ = ptr; }
    void setPayload(std::vector<uint8_t> payload) { payload_ = std::move(payload); }

    std::vector<uint8_t> toBytes() const;
    static std::optional<TCPSegment> fromBytes(const std::vector<uint8_t>& raw);

    std::vector<uint8_t> toBytesWithChecksum(const std::string& srcIp, const std::string& dstIp) const;

    static constexpr size_t HEADER_LEN = 20;

private:
    uint16_t sourcePort_ = 0;
    uint16_t destPort_ = 0;
    uint32_t seqNum_ = 0;
    uint32_t ackNum_ = 0;
    uint8_t dataOffset_ = 5; // 5 * 4 = 20 bytes
    uint8_t flags_ = 0;
    uint16_t windowSize_ = 65535;
    uint16_t checksum_ = 0;
    uint16_t urgentPointer_ = 0;
    std::vector<uint8_t> payload_;
};

} // namespace tcb

#endif
