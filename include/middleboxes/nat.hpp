#ifndef TCB_MIDDLEBOXES_NAT_HPP
#define TCB_MIDDLEBOXES_NAT_HPP

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace tcb {

class RouterNode;

enum class NatType {
    Static,
    Dynamic,
    PAT
};

struct NatEntry {
    std::string privateIp;
    uint16_t privatePort = 0;
    std::string publicIp;
    uint16_t publicPort = 0;
    NatType type = NatType::PAT;
};

class NatTable {
public:
    bool addStaticMapping(const std::string& privateIp, const std::string& publicIp);
    bool removeStaticMapping(const std::string& privateIp);

    void setPool(const std::string& poolStart, const std::string& poolEnd, NatType type);
    void setPublicInterfaceIp(const std::string& ip);

    // Returns the translated source IP/port for outbound packets
    std::string translateOutbound(const std::string& srcIp, uint16_t srcPort,
                                  std::string& outNewIp, uint16_t& outNewPort);

    // Returns the translated destination IP/port for inbound packets
    std::string translateInbound(const std::string& dstIp, uint16_t dstPort,
                                 std::string& outOrigIp, uint16_t& outOrigPort);

    const std::vector<NatEntry>& entries() const { return entries_; }
    bool isEnabled() const { return enabled_; }
    void setEnabled(bool v) { enabled_ = v; }
    NatType type() const { return type_; }
    const std::string& publicIp() const { return publicInterfaceIp_; }
    bool hasStaticMappingFor(const std::string& privateIp) const;
    bool hasStaticReverseFor(const std::string& publicIp) const;

private:
    bool enabled_ = false;
    NatType type_ = NatType::PAT;
    std::vector<NatEntry> entries_;

    // Pool for dynamic/PAT
    std::vector<std::string> publicIpPool_;
    size_t poolIndex_ = 0;
    std::string publicInterfaceIp_;

    // One-to-one static mappings
    std::unordered_map<std::string, std::string> staticMap_; // private -> public
    std::unordered_map<std::string, std::string> staticReverse_; // public -> private

    uint16_t nextPort_ = 10000;
};

}

#endif
