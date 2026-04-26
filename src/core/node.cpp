#include "core/node.hpp"

#include "core/interface.hpp"

#include <iomanip>
#include <algorithm>
#include <cctype>
#include <sstream>
#include <utility>

namespace {

std::string generateDefaultMac(const std::string& nodeName, int port) {
    const std::size_t h = std::hash<std::string>{}(nodeName + std::to_string(port));
    std::ostringstream mac;
    mac << std::hex << std::setfill('0');
    mac << "02";
    for (int i = 0; i < 5; ++i) {
        const int shift = (4 - i) * 8;
        mac << ":" << std::setw(2) << ((h >> shift) & 0xFF);
    }
    return mac.str();
}

}

const char* tcb::nodeTypeToString(NodeType type) {
    switch (type) {
        case NodeType::Host:
            return "host";
        case NodeType::Switch:
            return "switch";
        case NodeType::Router:
            return "router";
        default:
            return "host";
    }
}

bool tcb::nodeTypeFromString(const std::string& value, NodeType& outType) {
    std::string lowered = value;
    std::transform(lowered.begin(), lowered.end(), lowered.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });

    if (lowered == "host") {
        outType = NodeType::Host;
        return true;
    }
    if (lowered == "switch") {
        outType = NodeType::Switch;
        return true;
    }
    if (lowered == "router") {
        outType = NodeType::Router;
        return true;
    }
    return false;
}

tcb::Node::Node(std::string name, NodeType type) : name_(std::move(name)), type_(type), receivedCount_(0) {}

const std::string& tcb::Node::name() const { return name_; }

tcb::NodeType tcb::Node::type() const { return type_; }

std::shared_ptr<tcb::Interface> tcb::Node::getOrCreateInterface(int portNumber, const std::string& macAddress) {
    const auto it = interfaces_.find(portNumber);
    if (it != interfaces_.end()) {
        return it->second;
    }

    const std::string finalMac = macAddress.empty() ? generateDefaultMac(name_, portNumber) : macAddress;
    auto interface = std::make_shared<Interface>(this, portNumber, finalMac);
    interfaces_.insert({portNumber, interface});
    return interface;
}

std::shared_ptr<tcb::Interface> tcb::Node::getInterface(int portNumber) const {
    const auto it = interfaces_.find(portNumber);
    if (it == interfaces_.end()) {
        return nullptr;
    }
    return it->second;
}

const std::unordered_map<int, std::shared_ptr<tcb::Interface>>& tcb::Node::interfaces() const { return interfaces_; }

void tcb::Node::handleReceive(const Interface*, const std::vector<std::uint8_t>&) { ++receivedCount_; }

std::size_t tcb::Node::receivedCount() const { return receivedCount_; }

