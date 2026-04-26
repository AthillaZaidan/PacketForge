#include "core/topology.hpp"

#include "core/interface.hpp"
#include "core/link.hpp"
#include "core/node.hpp"
#include "core/host_node.hpp"
#include "core/switch_node.hpp"
#include "core/router_node.hpp"

#include <algorithm>
#include <fstream>
#include <regex>
#include <sstream>
#include <map>
#include <utility>

namespace {

std::string jsonEscape(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (const char c : input) {
        if (c == '\\' || c == '"') {
            out.push_back('\\');
        }
        out.push_back(c);
    }
    return out;
}

bool readWholeFile(const std::string& path, std::string& out) {
    std::ifstream in(path);
    if (!in) {
        return false;
    }

    std::ostringstream buffer;
    buffer << in.rdbuf();
    out = buffer.str();
    return true;
}

bool writeWholeFile(const std::string& path, const std::string& data) {
    std::ofstream out(path);
    if (!out) {
        return false;
    }

    out << data;
    return static_cast<bool>(out);
}

bool findArrayPayload(const std::string& json, const std::string& key, std::string& payload) {
    const std::string marker = "\"" + key + "\"";
    const std::size_t keyPos = json.find(marker);
    if (keyPos == std::string::npos) {
        return false;
    }

    const std::size_t arrayStart = json.find('[', keyPos + marker.size());
    if (arrayStart == std::string::npos) {
        return false;
    }

    bool inString = false;
    bool escaped = false;
    int depth = 0;
    for (std::size_t i = arrayStart; i < json.size(); ++i) {
        const char ch = json[i];

        if (inString) {
            if (escaped) {
                escaped = false;
                continue;
            }
            if (ch == '\\') {
                escaped = true;
                continue;
            }
            if (ch == '"') {
                inString = false;
            }
            continue;
        }

        if (ch == '"') {
            inString = true;
            continue;
        }

        if (ch == '[') {
            ++depth;
            continue;
        }

        if (ch == ']') {
            --depth;
            if (depth == 0) {
                payload = json.substr(arrayStart + 1, i - arrayStart - 1);
                return true;
            }
        }
    }

    return false;
}

std::vector<std::string> extractTopLevelObjects(const std::string& arrayPayload) {
    std::vector<std::string> objects;
    bool inString = false;
    bool escaped = false;
    int depth = 0;
    std::size_t objStart = std::string::npos;

    for (std::size_t i = 0; i < arrayPayload.size(); ++i) {
        const char ch = arrayPayload[i];

        if (inString) {
            if (escaped) {
                escaped = false;
                continue;
            }
            if (ch == '\\') {
                escaped = true;
                continue;
            }
            if (ch == '"') {
                inString = false;
            }
            continue;
        }

        if (ch == '"') {
            inString = true;
            continue;
        }

        if (ch == '{') {
            if (depth == 0) {
                objStart = i;
            }
            ++depth;
            continue;
        }

        if (ch == '}') {
            --depth;
            if (depth == 0 && objStart != std::string::npos) {
                objects.push_back(arrayPayload.substr(objStart, i - objStart + 1));
                objStart = std::string::npos;
            }
        }
    }

    return objects;
}

bool extractStringField(const std::string& objectText, const std::string& key, std::string& value) {
    const std::regex pattern("\\\"" + key + "\\\"\\s*:\\s*\\\"([^\\\"]*)\\\"");
    std::smatch match;
    if (!std::regex_search(objectText, match, pattern)) {
        return false;
    }
    value = match[1].str();
    return true;
}

bool extractIntField(const std::string& objectText, const std::string& key, int& value) {
    const std::regex pattern("\\\"" + key + "\\\"\\s*:\\s*(-?[0-9]+)");
    std::smatch match;
    if (!std::regex_search(objectText, match, pattern)) {
        return false;
    }
    value = std::stoi(match[1].str());
    return true;
}

std::vector<std::string> extractQuotedStrings(const std::string& text) {
    std::vector<std::string> values;
    const std::regex valueRegex("\\\"([^\\\"]*)\\\"");
    for (std::sregex_iterator it(text.begin(), text.end(), valueRegex), end; it != end; ++it) {
        values.push_back((*it)[1].str());
    }
    return values;
}

bool parseEndpointToken(const std::string& token, std::string& nodeName, int& port) {
    const std::size_t separator = token.find(':');
    if (separator == std::string::npos) {
        nodeName = token;
        port = 0;
        return true;
    }

    nodeName = token.substr(0, separator);
    try {
        port = std::stoi(token.substr(separator + 1));
    } catch (...) {
        return false;
    }
    return true;
}

std::unique_ptr<tcb::Node> createNodeByType(const std::string& nodeName, tcb::NodeType type) {
    switch (type) {
        case tcb::NodeType::Host:
            return std::make_unique<tcb::HostNode>(nodeName);
        case tcb::NodeType::Switch:
            return std::make_unique<tcb::SwitchNode>(nodeName);
        case tcb::NodeType::Router:
            return std::make_unique<tcb::RouterNode>(nodeName);
        default:
            return std::make_unique<tcb::HostNode>(nodeName);
    }
}

}

bool tcb::Topology::createNode(const std::string& nodeName, NodeType type, std::string& message) {
    if (nodeName.empty()) {
        message = "node name cannot be empty";
        return false;
    }

    if (nodes_.find(nodeName) != nodes_.end()) {
        message = "node already exists: " + nodeName;
        return false;
    }

    nodes_[nodeName] = createNodeByType(nodeName, type);
    message = "node created: " + nodeName + " (type=" + std::string(nodeTypeToString(type)) + ")";
    return true;
}

bool tcb::Topology::createNode(const std::string& nodeName, std::string& message) {
    return createNode(nodeName, NodeType::Host, message);
}

bool tcb::Topology::linkNodes(const std::string& nodeA, int portA, const std::string& nodeB, int portB, int delayMs, std::string& message) {
    if (portA < 0 || portB < 0) {
        message = "port must be >= 0";
        return false;
    }

    Node* firstNode = findNode(nodeA);
    Node* secondNode = findNode(nodeB);
    if (firstNode == nullptr || secondNode == nullptr) {
        message = "node not found";
        return false;
    }

    auto firstInterface = firstNode->getOrCreateInterface(portA);
    auto secondInterface = secondNode->getOrCreateInterface(portB);

    if (firstInterface->link() != nullptr || secondInterface->link() != nullptr) {
        message = "one of the interfaces is already linked";
        return false;
    }

    links_.push_back(std::make_unique<Link>(firstInterface, secondInterface, delayMs));
    message = "linked " + nodeA + ":" + std::to_string(portA) + " <-> " + nodeB + ":" + std::to_string(portB);
    return true;
}

bool tcb::Topology::unlinkNodes(const std::string& nodeA, int portA, const std::string& nodeB, int portB, std::string& message) {
    Node* firstNode = findNode(nodeA);
    Node* secondNode = findNode(nodeB);
    if (firstNode == nullptr || secondNode == nullptr) {
        message = "node not found";
        return false;
    }

    auto firstInterface = firstNode->getInterface(portA);
    auto secondInterface = secondNode->getInterface(portB);
    if (firstInterface == nullptr || secondInterface == nullptr) {
        message = "interface not found";
        return false;
    }

    const auto it = std::find_if(links_.begin(), links_.end(), [&](const std::unique_ptr<Link>& link) {
        return link->connects(firstInterface.get(), secondInterface.get());
    });

    if (it == links_.end()) {
        message = "link not found";
        return false;
    }

    firstInterface->setLink(nullptr);
    secondInterface->setLink(nullptr);
    links_.erase(it);

    message = "unlinked " + nodeA + ":" + std::to_string(portA) + " and " + nodeB + ":" + std::to_string(portB);
    return true;
}

bool tcb::Topology::saveToFile(const std::string& path, std::string& message) const {
    std::ostringstream json;
    json << "{\n";
    json << "  \"hosts\": [\n";
    bool firstHost = true;
    std::map<std::string, const Node*> sortedNodes;
    for (const auto& [name, node] : nodes_) {
        sortedNodes.emplace(name, node.get());
    }
    for (const auto& [name, node] : sortedNodes) {
        if (node->type() != NodeType::Host) {
            continue;
        }
        if (!firstHost) {
            json << ",\n";
        }
        firstHost = false;
        const auto* host = dynamic_cast<const HostNode*>(node);
        json << "    {\n";
        json << "      \"name\": \"" << jsonEscape(name) << "\",\n";
        json << "      \"ip_address\": \"" << jsonEscape(host ? host->ipAddress() : "") << "\",\n";
        json << "      \"default_gateway\": \"" << jsonEscape(host ? host->defaultGateway() : "") << "\"\n";
        json << "    }";
    }
    json << "\n  ],\n";

    json << "  \"switches\": [\n";
    bool firstSwitch = true;
    for (const auto& [name, node] : sortedNodes) {
        if (node->type() != NodeType::Switch) {
            continue;
        }
        if (!firstSwitch) {
            json << ",\n";
        }
        firstSwitch = false;
        const auto* sw = dynamic_cast<const SwitchNode*>(node);

        json << "    {\n";
        json << "      \"name\": \"" << jsonEscape(name) << "\",\n";
        json << "      \"num_ports\": " << (sw ? sw->numPorts() : 24) << ",\n";
        json << "      \"vlans\": [";
        if (sw && !sw->vlans().empty()) {
            bool firstVlan = true;
            for (const auto& vlan : sw->vlans()) {
                if (!firstVlan) {
                    json << ", ";
                }
                firstVlan = false;
                json << "{ \"port\": " << vlan.port << ", \"mode\": \"" << jsonEscape(vlan.mode) << "\"";
                if (vlan.mode == "access") {
                    json << ", \"vlan_id\": " << vlan.vlanId;
                }
                json << " }";
            }
        }
        json << "]\n";
        json << "    }";
    }
    json << "\n  ],\n";

    json << "  \"routers\": [\n";
    bool firstRouter = true;
    for (const auto& [name, node] : sortedNodes) {
        if (node->type() != NodeType::Router) {
            continue;
        }
        if (!firstRouter) {
            json << ",\n";
        }
        firstRouter = false;
        const auto* router = dynamic_cast<const RouterNode*>(node);

        std::map<int, std::shared_ptr<Interface>> sortedInterfaces(node->interfaces().begin(), node->interfaces().end());

        json << "    {\n";
        json << "      \"name\": \"" << jsonEscape(name) << "\",\n";
        json << "      \"interfaces\": [";

        bool firstInterface = true;
        for (const auto& [port, iface] : sortedInterfaces) {
            if (!firstInterface) {
                json << ", ";
            }
            firstInterface = false;
            json << "{ \"port\": " << port << ", \"ip_address\": \"" << jsonEscape(iface->ipAddress()) << "\" }";
        }

        json << "],\n";
        json << "      \"routing_table\": [";
        if (router && !router->routingTable().empty()) {
            bool firstRoute = true;
            for (const auto& route : router->routingTable()) {
                if (!firstRoute) {
                    json << ", ";
                }
                firstRoute = false;
                json << "{ \"destination\": \"" << jsonEscape(route.destination) << "\", \"next_hop\": \"" << jsonEscape(route.nextHop) << "\", \"interface\": " << route.interfacePort << " }";
            }
        }
        json << "]\n";
        json << "    }";
    }
    json << "\n  ],\n";

    json << "  \"links\": [\n";

    bool firstLink = true;
    for (const auto& link : links_) {
        if (!firstLink) {
            json << ",\n";
        }
        firstLink = false;

        const auto a = link->interfaceA();
        const auto b = link->interfaceB();
        const bool aIsHost = a->node()->type() == NodeType::Host;
        const bool bIsHost = b->node()->type() == NodeType::Host;
        const std::string endpointA = aIsHost
            ? a->node()->name()
            : (a->node()->name() + ":" + std::to_string(a->portNumber()));
        const std::string endpointB = bIsHost
            ? b->node()->name()
            : (b->node()->name() + ":" + std::to_string(b->portNumber()));

        json << "    { \"endpoints\": [\"" << jsonEscape(endpointA) << "\", \"" << jsonEscape(endpointB)
             << "\"], \"delay\": " << link->delayMs() << " }";
    }

    json << "\n  ]\n";
    json << "}\n";

    if (!writeWholeFile(path, json.str())) {
        message = "failed writing file: " + path;
        return false;
    }

    message = "topology saved to " + path;
    return true;
}

bool tcb::Topology::loadFromFile(const std::string& path, std::string& message) {
    std::string content;
    if (!readWholeFile(path, content)) {
        message = "failed reading file: " + path;
        return false;
    }

    std::unordered_map<std::string, std::unique_ptr<Node>> loadedNodes;
    std::vector<std::unique_ptr<Link>> loadedLinks;

    auto parseNodesByType = [&](const std::string& arrayName, NodeType type) -> bool {
        std::string payload;
        if (!findArrayPayload(content, arrayName, payload)) {
            return true;
        }

        for (const std::string& objectText : extractTopLevelObjects(payload)) {
            std::string nodeName;
            if (!extractStringField(objectText, "name", nodeName) || nodeName.empty()) {
                message = "node without valid name in array: " + arrayName;
                return false;
            }
            if (loadedNodes.find(nodeName) != loadedNodes.end()) {
                message = "duplicate node name: " + nodeName;
                return false;
            }

            auto node = createNodeByType(nodeName, type);

            if (type == NodeType::Host) {
                auto* host = dynamic_cast<HostNode*>(node.get());
                std::string ip;
                if (extractStringField(objectText, "ip_address", ip)) {
                    host->setIpAddress(ip);
                }
                std::string gateway;
                if (extractStringField(objectText, "default_gateway", gateway)) {
                    host->setDefaultGateway(gateway);
                }
            } else if (type == NodeType::Switch) {
                auto* sw = dynamic_cast<SwitchNode*>(node.get());
                int numPorts = 24;
                if (extractIntField(objectText, "num_ports", numPorts)) {
                    sw->setNumPorts(numPorts);
                }
                std::string vlansPayload;
                if (findArrayPayload(objectText, "vlans", vlansPayload)) {
                    std::vector<VlanConfig> vlans;
                    for (const std::string& vlanObject : extractTopLevelObjects(vlansPayload)) {
                        VlanConfig vc;
                        if (extractIntField(vlanObject, "port", vc.port)) {
                            extractStringField(vlanObject, "mode", vc.mode);
                            if (vc.mode == "access") {
                                extractIntField(vlanObject, "vlan_id", vc.vlanId);
                            }
                            vlans.push_back(vc);
                        }
                    }
                    sw->setVlans(std::move(vlans));
                }
            } else if (type == NodeType::Router) {
                auto* router = dynamic_cast<RouterNode*>(node.get());
                std::string interfacesPayload;
                if (findArrayPayload(objectText, "interfaces", interfacesPayload)) {
                    for (const std::string& ifaceObject : extractTopLevelObjects(interfacesPayload)) {
                        int port = -1;
                        if (extractIntField(ifaceObject, "port", port) && port >= 0) {
                            auto iface = node->getOrCreateInterface(port);
                            std::string ip;
                            if (extractStringField(ifaceObject, "ip_address", ip)) {
                                iface->setIpAddress(ip);
                            }
                        }
                    }
                }
                std::string routesPayload;
                if (findArrayPayload(objectText, "routing_table", routesPayload)) {
                    std::vector<RouteEntry> routes;
                    for (const std::string& routeObject : extractTopLevelObjects(routesPayload)) {
                        RouteEntry re;
                        if (extractStringField(routeObject, "destination", re.destination)) {
                            extractStringField(routeObject, "next_hop", re.nextHop);
                            extractIntField(routeObject, "interface", re.interfacePort);
                            routes.push_back(re);
                        }
                    }
                    router->setRoutingTable(std::move(routes));
                }
            }

            loadedNodes[nodeName] = std::move(node);
        }

        return true;
    };

    if (!parseNodesByType("hosts", NodeType::Host) ||
        !parseNodesByType("switches", NodeType::Switch) ||
        !parseNodesByType("routers", NodeType::Router)) {
        return false;
    }

    std::string linksPayload;
    if (findArrayPayload(content, "links", linksPayload)) {
        for (const std::string& linkObject : extractTopLevelObjects(linksPayload)) {
            std::string endpointsPayload;
            if (!findArrayPayload(linkObject, "endpoints", endpointsPayload)) {
                message = "link without endpoints";
                return false;
            }

            const std::vector<std::string> endpointTokens = extractQuotedStrings(endpointsPayload);
            if (endpointTokens.size() != 2) {
                message = "link endpoints must contain exactly two entries";
                return false;
            }

            std::string aNodeName;
            std::string bNodeName;
            int aPort = 0;
            int bPort = 0;
            if (!parseEndpointToken(endpointTokens[0], aNodeName, aPort) ||
                !parseEndpointToken(endpointTokens[1], bNodeName, bPort)) {
                message = "invalid link endpoint format";
                return false;
            }

            int delayMs = 0;
            if (!extractIntField(linkObject, "delay", delayMs)) {
                extractIntField(linkObject, "delay_ms", delayMs);
            }

            const auto aNodeIt = loadedNodes.find(aNodeName);
            const auto bNodeIt = loadedNodes.find(bNodeName);
            if (aNodeIt == loadedNodes.end() || bNodeIt == loadedNodes.end()) {
                message = "link references unknown node";
                return false;
            }

            auto aInterface = aNodeIt->second->getOrCreateInterface(aPort);
            auto bInterface = bNodeIt->second->getOrCreateInterface(bPort);

            if (aInterface->link() != nullptr || bInterface->link() != nullptr) {
                message = "invalid link configuration in json";
                return false;
            }

            loadedLinks.push_back(std::make_unique<Link>(aInterface, bInterface, delayMs));
        }
    }

    nodes_ = std::move(loadedNodes);
    links_ = std::move(loadedLinks);

    message = "topology loaded from " + path;
    return true;
}

void tcb::Topology::clear() {
    links_.clear();
    nodes_.clear();
}

tcb::Node* tcb::Topology::findNode(const std::string& nodeName) const {
    const auto it = nodes_.find(nodeName);
    if (it == nodes_.end()) {
        return nullptr;
    }
    return it->second.get();
}