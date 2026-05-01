#ifndef TCB_CORE_HOST_NODE_HPP
#define TCB_CORE_HOST_NODE_HPP

#include "core/node.hpp"
#include "layer2/arp.hpp"
#include <string>
#include <vector>

namespace tcb {

class HostNode : public Node {
public:
    explicit HostNode(std::string name);

    const std::string& ipAddress() const;
    void setIpAddress(const std::string& ip);

    const std::string& defaultGateway() const;
    void setDefaultGateway(const std::string& gateway);

    void handleReceive(const Interface* fromInterface, const std::vector<uint8_t>& rawBytes) override;

    const ArpCache& arpCache() const { return arpCache_; }

    void sendArpRequest(const std::string& targetIp);
    void sendPacketTo(const std::string& targetIp, uint16_t etherType, const std::vector<uint8_t>& payload);

private:
    std::string ipAddress_;
    std::string defaultGateway_;
    ArpCache arpCache_;

    void handleArpRequest(const Interface* fromInterface, const ARPMessage& request);
    void handleArpReply(const ARPMessage& reply);
    void flushArpQueue(const std::string& ip);
};

}

#endif
