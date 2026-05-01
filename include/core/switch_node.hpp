#ifndef TCB_CORE_SWITCH_NODE_HPP
#define TCB_CORE_SWITCH_NODE_HPP

#include "core/node.hpp"
#include <string>
#include <unordered_map>
#include <vector>

namespace tcb {

struct VlanConfig {
    int port;
    std::string mode;
    int vlanId;
};

struct MacTableEntry {
    int port;
    int vlanId;
};

class SwitchNode : public Node {
public:
    explicit SwitchNode(std::string name);

    int numPorts() const;
    void setNumPorts(int numPorts);

    const std::vector<VlanConfig>& vlans() const;
    void setVlans(std::vector<VlanConfig> vlans);

    void handleReceive(const Interface* fromInterface, const std::vector<uint8_t>& rawBytes) override;

    const std::unordered_map<std::string, MacTableEntry>& macTable() const { return macTable_; }

private:
    int numPorts_;
    std::vector<VlanConfig> vlans_;
    std::unordered_map<std::string, MacTableEntry> macTable_;

    int getVlanForPort(int port) const;
    bool isTrunkPort(int port) const;
};

}

#endif
