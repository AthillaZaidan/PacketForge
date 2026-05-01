#include "core/switch_node.hpp"

#include "core/interface.hpp"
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

    // Check if broadcast
    bool isBroadcast = true;
    for (auto b : frame.dstMac()) {
        if (b != 0xFF) { isBroadcast = false; break; }
    }

    std::string dstMac = bytesToMac(frame.dstMac());
    auto it = macTable_.find(dstMac);

    if (isBroadcast || it == macTable_.end()) {
        // Flood to all ports in same VLAN (except incoming port)
        std::vector<int> floodPorts;
        for (const auto& [portNum, iface] : interfaces()) {
            if (portNum == inPort) continue;
            int portVlan = getVlanForPort(portNum);
            if (isTrunkPort(portNum) || portVlan == vlanId) {
                floodPorts.push_back(portNum);
            }
        }
        if (!floodPorts.empty()) {
            std::cout << "[" << name() << "] Flooding frame from Port " << inPort << " to Port ";
            for (size_t i = 0; i < floodPorts.size(); ++i) {
                if (i > 0) std::cout << ", ";
                std::cout << floodPorts[i];
            }
            std::cout << ".\n";
            for (int portNum : floodPorts) {
                auto iface = getInterface(portNum);
                if (iface && iface->link()) {
                    // If sending out access port, strip VLAN tag
                    // If sending out trunk port, keep/add VLAN tag
                    if (isTrunkPort(portNum) && !frame.vlanId().has_value()) {
                        EthernetFrame taggedFrame = frame;
                        taggedFrame.setVlanId(static_cast<uint16_t>(vlanId));
                        iface->send(taggedFrame.toBytes());
                    } else {
                        iface->send(rawBytes);
                    }
                }
            }
        }
    } else {
        // Forward to known port
        int outPort = it->second.port;
        auto iface = getInterface(outPort);
        if (iface && iface->link() && outPort != inPort) {
            std::cout << "[" << name() << "] Forwarding frame from Port " << inPort
                      << " to Port " << outPort << " (MAC: " << dstMac << ").\n";
            if (isTrunkPort(outPort) && !frame.vlanId().has_value()) {
                EthernetFrame taggedFrame = frame;
                taggedFrame.setVlanId(static_cast<uint16_t>(vlanId));
                iface->send(taggedFrame.toBytes());
            } else {
                iface->send(rawBytes);
            }
        }
    }
}

} // namespace tcb
