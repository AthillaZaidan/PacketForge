#ifndef TCB_LAYER2_ARP_HPP
#define TCB_LAYER2_ARP_HPP

#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace tcb {

constexpr uint16_t ARP_OPCODE_REQUEST = 1;
constexpr uint16_t ARP_OPCODE_REPLY   = 2;

class ARPMessage {
public:
    ARPMessage() = default;

    uint16_t opcode() const { return opcode_; }
    const std::vector<uint8_t>& senderMac() const { return senderMac_; }
    const std::string& senderIp() const { return senderIp_; }
    const std::vector<uint8_t>& targetMac() const { return targetMac_; }
    const std::string& targetIp() const { return targetIp_; }

    void setOpcode(uint16_t opcode) { opcode_ = opcode; }
    void setSenderMac(std::vector<uint8_t> mac) { senderMac_ = std::move(mac); }
    void setSenderIp(std::string ip) { senderIp_ = std::move(ip); }
    void setTargetMac(std::vector<uint8_t> mac) { targetMac_ = std::move(mac); }
    void setTargetIp(std::string ip) { targetIp_ = std::move(ip); }

    std::vector<uint8_t> toBytes() const;
    static std::optional<ARPMessage> fromBytes(const std::vector<uint8_t>& raw);

private:
    uint16_t opcode_ = 0;
    std::vector<uint8_t> senderMac_; // 6 bytes
    std::string senderIp_;
    std::vector<uint8_t> targetMac_; // 6 bytes
    std::string targetIp_;
};

class ArpCache {
public:
    bool hasEntry(const std::string& ip) const;
    std::string getMac(const std::string& ip) const;
    void setEntry(const std::string& ip, const std::string& mac);
    void removeEntry(const std::string& ip);
    const std::unordered_map<std::string, std::string>& entries() const { return entries_; }

    void enqueuePacket(const std::string& ip, std::vector<uint8_t> packet);
    std::vector<std::vector<uint8_t>> dequeuePackets(const std::string& ip);

private:
    std::unordered_map<std::string, std::string> entries_;
    std::unordered_map<std::string, std::vector<std::vector<uint8_t>>> queue_;
};

} // namespace tcb

#endif
