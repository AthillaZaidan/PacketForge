#include "core/switch_node.hpp"

#include "layer2/ethernet.hpp"
#include "utils/network_utils.hpp"

#include <iostream>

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

void SwitchNode::handleReceive(const Interface* fromInterface, const std::vector<uint8_t>& rawBytes) {
    auto frameOpt = EthernetFrame::fromBytes(rawBytes);
    if (!frameOpt.has_value()) return;

    const auto& frame = frameOpt.value();
    int inPort = fromInterface->portNumber();
    std::string srcMac = bytesToMac(frame.srcMac());

    // Determine VLAN ID for this frame
    int vlanId = 1;
    if (frame.vlanId().has_value()) {
        vlanId = frame.vlanId().value();
    } else {
        vlanId = getVlanForPort(inPort);
    }

    // Learn source MAC
    macTable_[srcMac] = {inPort, vlanId};
}

} // namespace tcb
