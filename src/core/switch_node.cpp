#include "core/switch_node.hpp"

namespace tcb {

SwitchNode::SwitchNode(std::string name) : Node(std::move(name), NodeType::Switch), numPorts_(24) {}

int SwitchNode::numPorts() const { return numPorts_; }
void SwitchNode::setNumPorts(int numPorts) { numPorts_ = numPorts; }

const std::vector<VlanConfig>& SwitchNode::vlans() const { return vlans_; }
void SwitchNode::setVlans(std::vector<VlanConfig> vlans) { vlans_ = std::move(vlans); }

int SwitchNode::getVlanForPort(int port) const {
    for (const auto& vc : vlans_) {
        if (vc.port == port) {
            if (vc.mode == "access") return vc.vlanId;
            if (vc.mode == "trunk") return -1; // trunk has no fixed vlan
        }
    }
    return 1; // default vlan
}

bool SwitchNode::isTrunkPort(int port) const {
    for (const auto& vc : vlans_) {
        if (vc.port == port && vc.mode == "trunk") return true;
    }
    return false;
}

} // namespace tcb
