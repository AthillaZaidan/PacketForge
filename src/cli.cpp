#include "cli.hpp"

#include "core/host_node.hpp"
#include "core/interface.hpp"
#include "core/router_node.hpp"
#include "core/switch_node.hpp"
#include "layer2/ethernet.hpp"
#include "layer3/ipv4.hpp"
#include "layer3/icmp.hpp"
#include "layer4/tcp_socket.hpp"
#include "layer4/transport.hpp"
#include "layer4/udp.hpp"
#include "layer7/dhcp_server.hpp"
#include "layer7/dns_server.hpp"
#include "layer7/http_server.hpp"
#include "layer7/rip.hpp"
#include "utils/network_utils.hpp"
#include "utils/visualizer.hpp"

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>

namespace {

bool parseEndpoint(const std::string& token, std::string& nodeName, int& port) {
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

void buildAndSendPing(tcb::HostNode* host, const std::string& targetIp, uint8_t ttl = 64) {
    tcb::IcmpMessage icmp;
    icmp.setType(tcb::IcmpMessage::TYPE_ECHO_REQUEST);
    icmp.setCode(0);
    icmp.setIdentifier(1);
    icmp.setSequence(1);
    std::string payloadStr = "17072005";
    icmp.setPayload(std::vector<uint8_t>(payloadStr.begin(), payloadStr.end()));
    icmp.setChecksum(0);
    icmp.setChecksum(icmp.calculateChecksum());

    tcb::Ipv4Packet ipPkt;
    ipPkt.setSourceIp(tcb::stripCidr(host->ipAddress()));
    ipPkt.setDestIp(targetIp);
    ipPkt.setProtocol(tcb::Ipv4Packet::PROTO_ICMP);
    ipPkt.setTtl(ttl);
    ipPkt.setPayload(icmp.toBytes());
    ipPkt.setTotalLength(static_cast<uint16_t>(20 + ipPkt.payload().size()));
    ipPkt.setChecksum(0);
    ipPkt.setChecksum(ipPkt.calculateChecksum());

    host->recordPingStart(targetIp);
    host->sendPacketTo(targetIp, tcb::ETHER_TYPE_IPV4, ipPkt.toBytes());
}

}

bool tcb::Cli::executeLine(const std::string& line) {
    std::istringstream iss(line);
    std::string command;
    iss >> command;

    if (command.empty()) {
        return true;
    }

    if (command == "help") {
        printHelp();
        return true;
    }

    if (command == "create") {
        std::string type;
        std::string name;
        if (!(iss >> type >> name)) {
            std::cout << "usage: create <type> <name> [key=value ...]\n";
            std::cout << "  type: host | switch | router\n";
            std::cout << "  host args: ip=<cidr> gw=<ip>\n";
            std::cout << "  switch args: ports=<n>\n";
            return true;
        }

        NodeType nodeType;
        if (!nodeTypeFromString(type, nodeType)) {
            std::cout << "error: unknown node type '" << type << "'\n";
            std::cout << "supported types: host, switch, router\n";
            return true;
        }

        std::string message;
        if (!topology_.createNode(name, nodeType, message)) {
            std::cout << "error: " << message << "\n";
            return true;
        }
        std::cout << message << "\n";

        auto created = topology_.nodes().find(name);
        if (created == topology_.nodes().end()) return true;
        Node* node = created->second.get();

        std::string arg;
        while (iss >> arg) {
            auto eq = arg.find('=');
            if (eq == std::string::npos) {
                std::cout << "warning: ignoring '" << arg << "' (expected key=value)\n";
                continue;
            }
            std::string key = arg.substr(0, eq);
            std::string value = arg.substr(eq + 1);

            if (auto* host = dynamic_cast<HostNode*>(node)) {
                if (key == "ip") host->setIpAddress(value);
                else if (key == "gw" || key == "gateway") host->setDefaultGateway(value);
                else std::cout << "warning: unknown host arg '" << key << "'\n";
            } else if (auto* sw = dynamic_cast<SwitchNode*>(node)) {
                if (key == "ports") {
                    try { sw->setNumPorts(std::stoi(value)); }
                    catch (...) { std::cout << "warning: invalid ports='" << value << "'\n"; }
                } else {
                    std::cout << "warning: unknown switch arg '" << key << "'\n";
                }
            } else {
                std::cout << "warning: arg '" << key << "' not supported for this node type\n";
            }
        }
        return true;
    }

    if (command == "link") {
        std::string endpointA;
        std::string endpointB;
        int delayMs = 0;

        if (!(iss >> endpointA >> endpointB)) {
            std::cout << "usage: link <device1> <device2> [delay_ms]\n";
            std::cout << "  example: link H1 SW1:1\n";
            return true;
        }

        if (!(iss >> delayMs)) {
            delayMs = 0;
        }

        std::string nodeA, nodeB;
        int portA = 0, portB = 0;
        if (!parseEndpoint(endpointA, nodeA, portA) || !parseEndpoint(endpointB, nodeB, portB)) {
            std::cout << "error: invalid endpoint format\n";
            return true;
        }

        std::string message;
        if (topology_.linkNodes(nodeA, portA, nodeB, portB, delayMs, message)) {
            std::cout << message << "\n";
        } else {
            std::cout << "error: " << message << "\n";
        }
        return true;
    }

    if (command == "unlink") {
        std::string endpointA;
        std::string endpointB;

        if (!(iss >> endpointA >> endpointB)) {
            std::cout << "usage: unlink <device1> <device2>\n";
            std::cout << "  example: unlink H1 SW1:1\n";
            return true;
        }

        std::string nodeA, nodeB;
        int portA = 0, portB = 0;
        if (!parseEndpoint(endpointA, nodeA, portA) || !parseEndpoint(endpointB, nodeB, portB)) {
            std::cout << "error: invalid endpoint format\n";
            return true;
        }

        std::string message;
        if (topology_.unlinkNodes(nodeA, portA, nodeB, portB, message)) {
            std::cout << message << "\n";

            // Auto-trigger RIP updates on link changes
            for (auto& [name, node] : topology_.nodes()) {
                if (auto* r = dynamic_cast<RouterNode*>(node.get())) {
                    if (r->rip().enabled) {
                        r->rip().triggerUpdate();
                    }
                }
            }
        } else {
            std::cout << "error: " << message << "\n";
        }
        return true;
    }

    if (command == "save") {
        std::string path;
        if (!(iss >> path)) {
            path = "topology.json";
        }

        std::string message;
        if (topology_.saveToFile(path, message)) {
            std::cout << message << "\n";
        } else {
            std::cout << "error: " << message << "\n";
        }
        return true;
    }

    if (command == "load") {
        std::string path;
        if (!(iss >> path)) {
            path = "topology.json";
        }

        std::string message;
        if (topology_.loadFromFile(path, message)) {
            std::cout << message << "\n";
        } else {
            std::cout << "error: " << message << "\n";
        }
        return true;
    }

    if (command == "visualize") {
        std::string path;
        iss >> path;
        if (path.empty()) path = "topology.svg";

        std::string message;
        bool ok;
        if (path.size() >= 4 && path.substr(path.size() - 4) == ".dot") {
            ok = Visualizer::exportDot(topology_, path, message);
        } else {
            ok = Visualizer::exportSvg(topology_, path, message);
        }
        std::cout << (ok ? "" : "error: ") << message << "\n";
        return true;
    }

    if (command == "topology") {
        std::cout << "nodes:\n";
        std::map<std::string, const Node*> sortedNodes;
        for (const auto& [name, node] : topology_.nodes()) {
            sortedNodes.emplace(name, node.get());
        }
        if (sortedNodes.empty()) {
            std::cout << "  (none)\n";
        } else {
            for (const auto& [name, node] : sortedNodes) {
                std::cout << "  " << name << " [" << nodeTypeToString(node->type()) << "]";

                if (const auto* host = dynamic_cast<const HostNode*>(node)) {
                    if (!host->ipAddress().empty()) {
                        std::cout << " ip: " << host->ipAddress();
                    }
                    if (!host->defaultGateway().empty()) {
                        std::cout << ", gateway: " << host->defaultGateway();
                    }
                } else if (const auto* sw = dynamic_cast<const SwitchNode*>(node)) {
                    std::cout << " ports: " << sw->numPorts();
                    std::cout << ", vlans: " << sw->vlans().size();
                } else if (const auto* router = dynamic_cast<const RouterNode*>(node)) {
                    std::cout << " interfaces: " << node->interfaces().size();
                    std::cout << ", routes: " << router->routingTable().size();
                }

                std::cout << "\n";
            }
        }

        std::cout << "\nlinks:\n";
        if (topology_.links().empty()) {
            std::cout << "  (none)\n";
        } else {
            for (const auto& link : topology_.links()) {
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
                std::cout << "  " << endpointA << " <-> " << endpointB
                          << " (" << link->delayMs() << " ms)\n";
            }
        }

        return true;
    }

    // Node-specific commands: <node_name> <subcommand>
    auto nodeIt = topology_.nodes().find(command);
    if (nodeIt != topology_.nodes().end()) {
        std::string subcommand;
        iss >> subcommand;

        if (auto* sw = dynamic_cast<SwitchNode*>(nodeIt->second.get())) {
            if (subcommand == "mac") {
                const auto& table = sw->macTable();
                std::cout << "MAC Address Table for " << sw->name() << ":\n";
                if (table.empty()) {
                    std::cout << "  (empty)\n";
                } else {
                    for (const auto& [mac, entry] : table) {
                        std::cout << "  " << mac << " -> Port " << entry.port
                                  << " (VLAN " << entry.vlanId << ")\n";
                    }
                }
                return true;
            }
        }

        if (auto* router = dynamic_cast<RouterNode*>(nodeIt->second.get())) {
            if (subcommand == "route") {
                const auto& table = router->routingTable();
                std::cout << "Routing Table for " << router->name() << ":\n";
                if (table.empty()) {
                    std::cout << "  (empty)\n";
                } else {
                    for (const auto& entry : table) {
                        std::cout << "  " << entry.destination
                                  << " via " << entry.nextHop
                                  << " port" << entry.interfacePort
                                  << " metric=" << entry.metric << "\n";
                    }
                }
                return true;
            }

            // ─── ACL Commands ────────────────────────────────────
            if (subcommand == "acl") {
                std::string action;
                if (!(iss >> action)) {
                    std::cout << "usage: <router> acl add|del|show|clear ...\n";
                    return true;
                }

                if (action == "add") {
                    std::string aclAction, src, dst;
                    if (!(iss >> aclAction >> src >> dst)) {
                        std::cout << "usage: <router> acl add permit|deny <src_ip[/mask]> <dst_ip[/mask]> [protocol] [src_port] [dst_port]\n";
                        std::cout << "  use 'any' for wildcard\n";
                        return true;
                    }
                    int proto = 0, sPort = 0, dPort = 0;
                    std::string protoStr, sPortStr, dPortStr;
                    if (iss >> protoStr) {
                        if (protoStr == "tcp") proto = Ipv4Packet::PROTO_TCP;
                        else if (protoStr == "udp") proto = Ipv4Packet::PROTO_UDP;
                        else if (protoStr == "icmp") proto = Ipv4Packet::PROTO_ICMP;
                        else proto = std::stoi(protoStr);
                    }
                    if (iss >> sPortStr) sPort = static_cast<uint16_t>(std::stoi(sPortStr));
                    if (iss >> dPortStr) dPort = static_cast<uint16_t>(std::stoi(dPortStr));

                    int id = router->acl().addRule(aclAction, src, dst, static_cast<uint8_t>(proto), sPort, dPort);
                    std::cout << "[" << router->name() << ":ACL] Rule " << id << " added: " << aclAction << " " << src << " -> " << dst;
                    if (proto != 0) std::cout << " proto=" << (int)proto;
                    if (sPort != 0) std::cout << " sport=" << sPort;
                    if (dPort != 0) std::cout << " dport=" << dPort;
                    std::cout << "\n";
                    return true;
                }

                if (action == "del") {
                    int id;
                    if (!(iss >> id)) { std::cout << "usage: <router> acl del <id>\n"; return true; }
                    if (router->acl().removeRule(id))
                        std::cout << "[" << router->name() << ":ACL] Rule " << id << " removed\n";
                    else
                        std::cout << "[" << router->name() << ":ACL] Rule " << id << " not found\n";
                    return true;
                }

                if (action == "show") {
                    const auto& rules = router->acl().rules();
                    std::cout << "ACL Table for " << router->name() << ":\n";
                    if (rules.empty()) { std::cout << "  (empty)\n"; return true; }
                    for (const auto& r : rules) {
                        std::cout << "  [" << r.id << "] " << r.action << " src=" << (r.srcIp.empty() ? "any" : r.srcIp)
                                  << " dst=" << (r.dstIp.empty() ? "any" : r.dstIp)
                                  << " proto=" << (int)r.protocol
                                  << " sport=" << r.srcPort << " dport=" << r.dstPort << "\n";
                    }
                    return true;
                }

                if (action == "clear") {
                    router->acl().clear();
                    std::cout << "[" << router->name() << ":ACL] All rules cleared\n";
                    return true;
                }

                std::cout << "unknown ACL action: " << action << "\n";
                return true;
            }

            // ─── NAT Commands ────────────────────────────────────
            if (subcommand == "nat") {
                std::string natAction;
                if (!(iss >> natAction)) {
                    std::cout << "usage: <router> nat enable|disable|static|pool|show ...\n";
                    return true;
                }

                if (natAction == "enable") {
                    router->nat().setEnabled(true);
                    std::string outsideArg;
                    if (iss >> outsideArg) {
                        router->nat().setPublicInterfaceIp(outsideArg);
                    } else {
                        for (const auto& [port, iface] : router->interfaces()) {
                            if (!iface->ipAddress().empty()) {
                                router->nat().setPublicInterfaceIp(iface->ipAddress());
                                break;
                            }
                        }
                    }
                    std::cout << "[" << router->name() << ":NAT] Enabled (outside=" << router->nat().publicIp() << ")\n";
                    return true;
                }

                if (natAction == "outside") {
                    std::string ip;
                    if (!(iss >> ip)) {
                        std::cout << "usage: <router> nat outside <ip>\n";
                        return true;
                    }
                    router->nat().setPublicInterfaceIp(ip);
                    std::cout << "[" << router->name() << ":NAT] Outside interface set to " << router->nat().publicIp() << "\n";
                    return true;
                }

                if (natAction == "disable") {
                    router->nat().setEnabled(false);
                    std::cout << "[" << router->name() << ":NAT] Disabled\n";
                    return true;
                }

                if (natAction == "static") {
                    std::string privIp, pubIp;
                    if (!(iss >> privIp >> pubIp)) {
                        std::cout << "usage: <router> nat static <private_ip> <public_ip>\n";
                        return true;
                    }
                    router->nat().addStaticMapping(privIp, pubIp);
                    std::cout << "[" << router->name() << ":NAT] Static mapping " << privIp << " <-> " << pubIp << "\n";
                    return true;
                }

                if (natAction == "pool") {
                    std::string poolStart, poolEnd;
                    if (!(iss >> poolStart >> poolEnd)) {
                        std::cout << "usage: <router> nat pool <start_ip> <end_ip>\n";
                        return true;
                    }
                    router->nat().setPool(poolStart, poolEnd, NatType::Dynamic);
                    std::cout << "[" << router->name() << ":NAT] Pool set " << poolStart << "-" << poolEnd << "\n";
                    return true;
                }

                if (natAction == "show") {
                    std::cout << "NAT Table for " << router->name() << " (enabled=" << (router->nat().isEnabled() ? "yes" : "no") << "):\n";
                    const auto& entries = router->nat().entries();
                    if (entries.empty()) { std::cout << "  (empty)\n"; return true; }
                    for (const auto& e : entries) {
                        std::cout << "  " << e.privateIp << ":" << e.privatePort
                                  << " -> " << e.publicIp << ":" << e.publicPort
                                  << " [" << (e.type == NatType::Static ? "static" : (e.type == NatType::PAT ? "PAT" : "dynamic")) << "]\n";
                    }
                    return true;
                }

                std::cout << "unknown NAT action: " << natAction << "\n";
                return true;
            }

            // ─── RIP Commands ────────────────────────────────────
            if (subcommand == "rip") {
                std::string ripAction;
                if (!(iss >> ripAction)) {
                    std::cout << "usage: <router> rip enable|disable|update|show\n";
                    return true;
                }

                if (ripAction == "enable") {
                    router->rip().enabled = true;
                    router->rip().addConnectedRoutes();
                    router->rip().rebuildRoutingTableFromRip();
                    std::cout << "[" << router->name() << ":RIP] Enabled\n";
                    return true;
                }

                if (ripAction == "disable") {
                    router->rip().enabled = false;
                    router->clearDynamicRoutes();
                    std::cout << "[" << router->name() << ":RIP] Disabled\n";
                    return true;
                }

                if (ripAction == "update") {
                    router->rip().triggerUpdate();
                    std::cout << "[" << router->name() << ":RIP] Update triggered\n";
                    return true;
                }

                if (ripAction == "show") {
                    std::cout << "RIP Table for " << router->name() << " (enabled=" << (router->rip().enabled ? "yes" : "no") << "):\n";
                    const auto& routes = router->rip().ripRoutes();
                    if (routes.empty()) { std::cout << "  (empty)\n"; return true; }
                    for (const auto& rr : routes) {
                        std::cout << "  " << rr.network << " via " << rr.nextHop << " metric=" << rr.metric << "\n";
                    }
                    return true;
                }

                std::cout << "unknown RIP action: " << ripAction << "\n";
                return true;
            }

            if (subcommand == "arp") {
                const auto& cache = router->arpCache();
                std::cout << "ARP Cache for " << router->name() << ":\n";
                const auto& entries = cache.entries();
                if (entries.empty()) {
                    std::cout << "  (empty)\n";
                } else {
                    for (const auto& [ip, mac] : entries) {
                        std::cout << "  " << ip << " -> " << mac << "\n";
                    }
                }
                return true;
            }
        }

        if (auto* host = dynamic_cast<HostNode*>(nodeIt->second.get())) {
            if (subcommand == "arp") {
                const auto& cache = host->arpCache();
                std::cout << "ARP Cache for " << host->name() << ":\n";
                const auto& entries = cache.entries();
                if (entries.empty()) {
                    std::cout << "  (empty)\n";
                } else {
                    for (const auto& [ip, mac] : entries) {
                        std::cout << "  " << ip << " -> " << mac << "\n";
                    }
                }
                return true;
            }
            if (subcommand == "tcp_listen") {
                uint16_t port;
                if (!(iss >> port)) {
                    std::cout << "usage: <host> tcp_listen <port>\n";
                    return true;
                }
                host->transport().createListener(port);
                return true;
            }
            if (subcommand == "tcp_connect") {
                std::string remoteIp;
                uint16_t remotePort;
                if (!(iss >> remoteIp >> remotePort)) {
                    std::cout << "usage: <host> tcp_connect <ip> <port>\n";
                    return true;
                }
                auto socket = host->transport().connectTcp(remoteIp, remotePort);
                if (socket->state() == std::string(TCP_STATE_ESTABLISHED)) {
                    std::cout << host->name() << ": TCP connection established with " << remoteIp << ":" << remotePort << " from local port " << socket->localPort() << "\n";
                } else {
                    std::cout << host->name() << ": TCP connection failed to reach ESTABLISHED (state=" << socket->state() << ")\n";
                }
                return true;
            }
            if (subcommand == "tcp_send") {
                std::string remoteIp;
                uint16_t remotePort;
                std::string message;
                if (!(iss >> remoteIp >> remotePort)) {
                    std::cout << "usage: <host> tcp_send <ip> <port> <message>\n";
                    return true;
                }
                std::getline(iss, message);
                if (!message.empty() && message[0] == ' ') message.erase(0, 1);
                std::shared_ptr<tcb::TcpSocket> socket;
                for (const auto& conn : host->transport().allConnections()) {
                    if (conn->remoteIp() == remoteIp && conn->remotePort() == remotePort) {
                        socket = conn;
                        break;
                    }
                }
                if (!socket) {
                    std::cout << "[" << host->name() << ":TCP] No connection to " << remoteIp << ":" << remotePort << "\n";
                    return true;
                }
                socket->send(message);
                return true;
            }
            if (subcommand == "tcp_close") {
                std::string remoteIp;
                uint16_t remotePort;
                if (!(iss >> remoteIp >> remotePort)) {
                    std::cout << "usage: <host> tcp_close <ip> <port>\n";
                    return true;
                }
                std::shared_ptr<tcb::TcpSocket> socket;
                for (const auto& conn : host->transport().allConnections()) {
                    if (conn->remoteIp() == remoteIp && conn->remotePort() == remotePort) {
                        socket = conn;
                        break;
                    }
                }
                if (!socket) {
                    std::cout << "[" << host->name() << ":TCP] No connection to " << remoteIp << ":" << remotePort << "\n";
                    return true;
                }
                socket->close();
                return true;
            }
            if (subcommand == "tcp_state") {
                std::cout << "TCP sockets for " << host->name() << ":\n";
                auto listeners = host->transport().allListeners();
                if (!listeners.empty()) {
                    std::cout << "  Listeners:\n";
                    for (const auto& s : listeners) {
                        std::cout << "    " << s->localIp() << ":" << s->localPort() << " state=" << s->state() << "\n";
                    }
                }
                auto conns = host->transport().allConnections();
                if (!conns.empty()) {
                    std::cout << "  Connections:\n";
                    for (const auto& s : conns) {
                        std::cout << "    " << s->localIp() << ":" << s->localPort() << " <-> " << s->remoteIp() << ":" << s->remotePort() << " state=" << s->state() << "\n";
                    }
                }
                if (listeners.empty() && conns.empty()) {
                    std::cout << "  (no TCP sockets)\n";
                }
                return true;
            }
            if (subcommand == "tcp_inject") {
                std::string remoteIp;
                uint16_t remotePort;
                uint32_t seq;
                std::string payload;
                if (!(iss >> remoteIp >> remotePort >> seq)) {
                    std::cout << "usage: <host> tcp_inject <remote_ip> <remote_port> <seq> <payload>\n";
                    return true;
                }
                std::getline(iss, payload);
                if (!payload.empty() && payload[0] == ' ') payload.erase(0, 1);
                std::shared_ptr<tcb::TcpSocket> socket;
                for (const auto& conn : host->transport().allConnections()) {
                    if (conn->remoteIp() == remoteIp && conn->remotePort() == remotePort) {
                        socket = conn;
                        break;
                    }
                }
                if (!socket) {
                    std::cout << "[" << host->name() << ":TCP] No connection to " << remoteIp << ":" << remotePort << "\n";
                    return true;
                }
                tcb::TCPSegment seg;
                seg.setSourcePort(socket->remotePort());
                seg.setDestPort(socket->localPort());
                seg.setSeqNum(seq);
                seg.setAckNum(socket->sendSeq());
                seg.setFlags(tcb::TCP_PSH | tcb::TCP_ACK);
                seg.setPayload(std::vector<uint8_t>(payload.begin(), payload.end()));
                socket->injectSegment(seg);
                return true;
            }
            if (subcommand == "tcp_buffer") {
                uint16_t port;
                if (!(iss >> port)) {
                    std::cout << "usage: <host> tcp_buffer <port>\n";
                    return true;
                }
                std::vector<std::shared_ptr<tcb::TcpSocket>> matches;
                for (const auto& conn : host->transport().allConnections()) {
                    if (conn->localPort() == port) {
                        matches.push_back(conn);
                    }
                }
                if (matches.empty()) {
                    auto listener = host->transport().findListener(port);
                    if (listener) matches.push_back(listener);
                }
                if (matches.empty()) {
                    std::cout << "[" << host->name() << ":TCP] No socket on port " << port << "\n";
                    return true;
                }
                for (const auto& socket : matches) {
                    const auto& buf = socket->receiveBuffer();
                    std::cout << "[" << host->name() << ":TCP] Receive buffer on port " << port;
                    if (socket->remotePort() != 0) {
                        std::cout << " (conn " << socket->remoteIp() << ":" << socket->remotePort() << ")";
                    }
                    std::cout << ": ";
                    if (buf.empty()) {
                        std::cout << "(empty)\n";
                    } else {
                        std::cout << std::string(buf.begin(), buf.end()) << "\n";
                    }
                }
                return true;
            }
            if (subcommand == "udp_listen") {
                uint16_t port;
                if (!(iss >> port)) {
                    std::cout << "usage: <host> udp_listen <port>\n";
                    return true;
                }
                host->transport().bindUdp(port, [host](const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& /*payload*/) {
                    std::cout << "[" << host->name() << ":UDP] Handler on port " << srcPort << " received data from " << srcIp << ":" << srcPort << "\n";
                });
                std::cout << "[" << host->name() << ":UDP] Listening on UDP port " << port << "\n";
                return true;
            }
            if (subcommand == "udp_send") {
                std::string dstIp;
                uint16_t dstPort;
                std::string message;
                if (!(iss >> dstIp >> dstPort)) {
                    std::cout << "usage: <host> udp_send <ip> <port> <message>\n";
                    return true;
                }
                std::getline(iss, message);
                if (!message.empty() && message[0] == ' ') message.erase(0, 1);
                uint16_t srcPort = host->transport().allocateEphemeralPort();
                host->transport().sendUdp(dstIp, dstPort, srcPort, std::vector<uint8_t>(message.begin(), message.end()));
                return true;
            }
            if (subcommand == "ping") {
                std::string targetIp;
                if (!(iss >> targetIp)) {
                    std::cout << "usage: <host> ping <ip_address>\n";
                    return true;
                }
                std::cout << "[" << host->name() << "] Pinging " << targetIp << "...\n";
                buildAndSendPing(host, targetIp);
                return true;
            }
            if (subcommand == "http_server") {
                std::string action;
                if (!(iss >> action)) {
                    std::cout << "usage: <host> http_server start|stop [docroot]\n";
                    return true;
                }
                if (action == "start") {
                    std::string docRoot;
                    iss >> docRoot;
                    auto server = std::make_shared<HttpServer>(host, docRoot);
                    if (server->start()) {
                        httpServers_[host->name()] = server;
                    }
                    return true;
                }
                if (action == "stop") {
                    auto it = httpServers_.find(host->name());
                    if (it == httpServers_.end()) {
                        std::cout << "[" << host->name() << ":HTTP] No server running\n";
                        return true;
                    }
                    it->second->stop();
                    httpServers_.erase(it);
                    return true;
                }
                std::cout << "usage: <host> http_server start|stop [docroot]\n";
                return true;
            }
            if (subcommand == "http_get") {
                std::string url;
                if (!(iss >> url)) {
                    std::cout << "usage: <host> http_get <url>\n";
                    return true;
                }
                auto& client = httpClients_[host->name()];
                if (!client) client = std::make_shared<HttpClient>(host);
                client->get(url, nullptr);
                return true;
            }
            if (subcommand == "dhcp_server") {
                std::string action;
                if (!(iss >> action)) {
                    std::cout << "usage: <host> dhcp_server start <pool_start> <pool_end> [mask] [gateway]\n";
                    return true;
                }
                if (action == "start") {
                    std::string poolStart, poolEnd, mask, gateway;
                    if (!(iss >> poolStart >> poolEnd)) {
                        std::cout << "usage: <host> dhcp_server start <pool_start> <pool_end> [mask] [gateway]\n";
                        return true;
                    }
                    if (!(iss >> mask)) mask = "255.255.255.0";
                    if (!(iss >> gateway)) gateway = stripCidr(host->ipAddress());
                    auto server = std::make_shared<DhcpServer>(host, poolStart, poolEnd, mask, gateway);
                    server->start();
                    dhcpServers_[host->name()] = server;
                    return true;
                }
                if (action == "stop") {
                    auto it = dhcpServers_.find(host->name());
                    if (it != dhcpServers_.end()) {
                        it->second->stop();
                        dhcpServers_.erase(it);
                    }
                    return true;
                }
                std::cout << "usage: <host> dhcp_server start|stop ...\n";
                return true;
            }
            if (subcommand == "dhcp_discover") {
                auto client = std::make_shared<DhcpClient>(host);
                dhcpClients_[host->name()] = client;
                client->discover();
                return true;
            }
            if (subcommand == "dns_server") {
                std::string action;
                if (!(iss >> action)) {
                    std::cout << "usage: <host> dns_server start|stop\n";
                    return true;
                }
                if (action == "start") {
                    auto& server = dnsServers_[host->name()];
                    if (!server) server = std::make_shared<DnsServer>(host);
                    server->start();
                    return true;
                }
                if (action == "stop") {
                    auto it = dnsServers_.find(host->name());
                    if (it != dnsServers_.end()) {
                        it->second->stop();
                        dnsServers_.erase(it);
                    }
                    return true;
                }
                std::cout << "usage: <host> dns_server start|stop\n";
                return true;
            }
            if (subcommand == "dns_add") {
                std::string name;
                std::string ip;
                if (!(iss >> name >> ip)) {
                    std::cout << "usage: <host> dns_add <name> <ip>\n";
                    return true;
                }
                auto& server = dnsServers_[host->name()];
                if (!server) server = std::make_shared<DnsServer>(host);
                server->addRecord(name, ip);
                std::cout << "[" << host->name() << ":DNS] Record added " << name << " -> " << ip << "\n";
                return true;
            }
            if (subcommand == "dns_resolve") {
                std::string serverIp, name;
                if (!(iss >> serverIp >> name)) {
                    std::cout << "usage: <host> dns_resolve <server_ip> <name>\n";
                    return true;
                }
                auto& client = dnsClients_[host->name()];
                if (!client) client = std::make_shared<DnsClient>(host);
                client->resolve(serverIp, name, nullptr);
                return true;
            }
            if (subcommand == "traceroute") {
                std::string targetIp;
                if (!(iss >> targetIp)) {
                    std::cout << "usage: <host> traceroute <ip_address>\n";
                    return true;
                }
                std::cout << "[" << host->name() << "] Traceroute to " << targetIp << "\n";
                for (int ttl = 1; ttl <= 30; ++ttl) {
                    host->clearLastIcmpResponse();
                    buildAndSendPing(host, targetIp, static_cast<uint8_t>(ttl));
                    if (!host->lastIcmpResponseIp().empty()) {
                        std::cout << "  " << ttl << "  " << host->lastIcmpResponseIp() << "\n";
                        if (host->lastIcmpResponseType() == IcmpMessage::TYPE_ECHO_REPLY) {
                            break;
                        }
                    } else {
                        std::cout << "  " << ttl << "  *\n";
                    }
                }
                return true;
            }
        }

        std::cout << "unknown subcommand '" << subcommand << "' for node " << command << "\n";
        return true;
    }

    if (command == "exit" || command == "quit") {
        return false;
    }

    std::cout << "unknown command: " << command << "\n";
    std::cout << "type 'help' for available commands\n";
    return true;
}

void tcb::Cli::printHelp() const {
    std::cout << "available commands:\n";
    std::cout << "  create <type> <name> [key=value ...]\n";
    std::cout << "    type: host | switch | router\n";
    std::cout << "    host args: ip=<cidr> gw=<ip>\n";
    std::cout << "    switch args: ports=<n>\n";
    std::cout << "  link <device1> <device2> [delay_ms]\n";
    std::cout << "    example: link H1 SW1:1\n";
    std::cout << "  unlink <device1> <device2>\n";
    std::cout << "    example: unlink H1 SW1:1\n";
    std::cout << "  topology\n";
    std::cout << "  visualize [filename.svg]\n";
    std::cout << "    exports topology graph as SVG\n";
    std::cout << "  save [filename]\n";
    std::cout << "  load [filename]\n";
    std::cout << "  <host> ping <ip>\n";
    std::cout << "  <host> traceroute <ip>\n";
    std::cout << "  <host|router> arp\n";
    std::cout << "  <router> route\n";
    std::cout << "  <switch> mac\n";
    std::cout << "  <router> acl add|del|show|clear ...\n";
    std::cout << "    example: R1 acl add deny 192.168.1.0/24 10.0.0.5\n";
    std::cout << "  <router> nat enable|disable|static|pool|show ...\n";
    std::cout << "    example: R1 nat static 192.168.1.10 10.0.0.100\n";
    std::cout << "  <router> rip enable|disable|update|show\n";
    std::cout << "  <host> http_server start|stop [docroot]\n";
    std::cout << "  <host> http_get <url>\n";
    std::cout << "  <host> dhcp_server start ...\n";
    std::cout << "  <host> dhcp_discover\n";
    std::cout << "  <host> dns_server start|stop\n";
    std::cout << "  <host> dns_add <name> <ip>\n";
    std::cout << "  <host> dns_resolve <server_ip> <name>\n";
    std::cout << "  visualize [filename.svg|filename.dot]\n";
    std::cout << "  help\n";
    std::cout << "  quit\n";
}

int tcb::Cli::run() {
    std::string line;

    std::cout << "Tcb> ";
    while (std::getline(std::cin, line)) {
        if (!executeLine(line)) {
            break;
        }

        std::cout << "Tcb> ";
    }

    return 0;
}
