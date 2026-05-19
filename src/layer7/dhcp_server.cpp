#include "layer7/dhcp_server.hpp"

#include "core/host_node.hpp"
#include "core/interface.hpp"
#include "utils/network_utils.hpp"

#include <iostream>
#include <random>
#include <sstream>

namespace tcb {

namespace {

std::unordered_map<std::string, std::string> parseFields(const std::string& msg) {
    std::unordered_map<std::string, std::string> fields;
    std::istringstream iss(msg);
    std::string token;
    while (iss >> token) {
        auto eq = token.find('=');
        if (eq == std::string::npos) continue;
        fields[token.substr(0, eq)] = token.substr(eq + 1);
    }
    return fields;
}

std::string fromBytes(const std::vector<uint8_t>& b) {
    return std::string(b.begin(), b.end());
}

uint32_t randomXid() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    return std::uniform_int_distribution<uint32_t>(1, 0x7FFFFFFF)(gen);
}

} // namespace

DhcpServer::DhcpServer(HostNode* host, const std::string& poolStart, const std::string& poolEnd,
                       const std::string& subnetMask, const std::string& gateway)
    : host_(host), subnetMask_(subnetMask), gateway_(gateway) {
    uint32_t start = ipToUint32(poolStart);
    uint32_t end = ipToUint32(poolEnd);
    for (uint32_t ip = start; ip <= end; ++ip) {
        pool_.push_back(uint32ToIp(ip));
    }
}

bool DhcpServer::start() {
    socket_ = std::make_shared<MagiSocket>(host_, MagiSocket::AF_INET, MagiSocket::SOCK_DGRAM);
    socket_->bind(stripCidr(host_->ipAddress()), DHCP_SERVER_PORT);
    socket_->onDatagram([this](const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload) {
        handleMessage(srcIp, srcPort, payload);
    });
    std::cout << "[" << host_->name() << ":DHCP] Server listening on port " << DHCP_SERVER_PORT
              << " pool=" << pool_.front() << "-" << pool_.back() << "\n";
    return true;
}

void DhcpServer::stop() {
    if (socket_) {
        socket_->close();
        socket_.reset();
    }
}

std::string DhcpServer::takeAvailableIp() {
    if (pool_.empty()) return "";
    auto ip = pool_.front();
    pool_.erase(pool_.begin());
    return ip;
}

void DhcpServer::releaseIp(const std::string& ip) {
    pool_.push_back(ip);
}

void DhcpServer::handleMessage(const std::string& /*srcIp*/, uint16_t /*srcPort*/, const std::vector<uint8_t>& payload) {
    auto msg = fromBytes(payload);
    auto fields = parseFields(msg);
    const std::string& type = fields["type"];
    uint32_t xid = static_cast<uint32_t>(std::stoul(fields["xid"]));
    const std::string& chaddr = fields["chaddr"];

    if (type == "DISCOVER") {
        std::cout << "[" << host_->name() << ":DHCP] DISCOVER xid=" << xid << " chaddr=" << chaddr << "\n";
        auto ip = takeAvailableIp();
        if (ip.empty()) {
            std::cout << "[" << host_->name() << ":DHCP] Pool exhausted, dropping\n";
            return;
        }
        offered_[xid] = ip;
        std::ostringstream oss;
        oss << "type=OFFER xid=" << xid << " yiaddr=" << ip
            << " mask=" << subnetMask_ << " gw=" << gateway_
            << " server=" << stripCidr(host_->ipAddress())
            << " chaddr=" << chaddr;
        std::cout << "[" << host_->name() << ":DHCP] OFFER " << ip << " to " << chaddr << "\n";
        socket_->sendto("255.255.255.255", DHCP_CLIENT_PORT, oss.str());
    } else if (type == "REQUEST") {
        const std::string& requested = fields["requested"];
        std::cout << "[" << host_->name() << ":DHCP] REQUEST xid=" << xid << " requested=" << requested << "\n";
        auto it = offered_.find(xid);
        if (it == offered_.end() || it->second != requested) {
            std::ostringstream oss;
            oss << "type=NAK xid=" << xid << " chaddr=" << chaddr;
            socket_->sendto("255.255.255.255", DHCP_CLIENT_PORT, oss.str());
            return;
        }
        leases_[chaddr] = requested;
        offered_.erase(it);
        std::ostringstream oss;
        oss << "type=ACK xid=" << xid << " yiaddr=" << requested
            << " mask=" << subnetMask_ << " gw=" << gateway_
            << " server=" << stripCidr(host_->ipAddress())
            << " chaddr=" << chaddr;
        std::cout << "[" << host_->name() << ":DHCP] ACK " << requested << " to " << chaddr << "\n";
        socket_->sendto("255.255.255.255", DHCP_CLIENT_PORT, oss.str());
    }
}

DhcpClient::DhcpClient(HostNode* host) : host_(host) {}

bool DhcpClient::discover() {
    socket_ = std::make_shared<MagiSocket>(host_, MagiSocket::AF_INET, MagiSocket::SOCK_DGRAM);
    socket_->bind("0.0.0.0", DHCP_CLIENT_PORT);
    socket_->onDatagram([this](const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload) {
        handleMessage(srcIp, srcPort, payload);
    });

    xid_ = randomXid();
    std::string chaddr;
    for (const auto& [port, iface] : host_->interfaces()) {
        (void)port;
        if (iface) { chaddr = iface->macAddress(); break; }
    }

    std::ostringstream oss;
    oss << "type=DISCOVER xid=" << xid_ << " chaddr=" << chaddr;
    std::cout << "[" << host_->name() << ":DHCP] Sending DISCOVER xid=" << xid_ << "\n";
    socket_->sendto("255.255.255.255", DHCP_SERVER_PORT, oss.str());
    return done_;
}

void DhcpClient::handleMessage(const std::string& /*srcIp*/, uint16_t /*srcPort*/, const std::vector<uint8_t>& payload) {
    auto msg = fromBytes(payload);
    auto fields = parseFields(msg);
    const std::string& type = fields["type"];
    uint32_t xid = static_cast<uint32_t>(std::stoul(fields["xid"]));
    if (xid != xid_) return;

    if (type == "OFFER") {
        const std::string& offered = fields["yiaddr"];
        const std::string& server = fields["server"];
        std::cout << "[" << host_->name() << ":DHCP] OFFER " << offered << " from " << server << "\n";
        std::ostringstream oss;
        oss << "type=REQUEST xid=" << xid << " requested=" << offered
            << " server=" << server << " chaddr=" << fields["chaddr"];
        socket_->sendto("255.255.255.255", DHCP_SERVER_PORT, oss.str());
    } else if (type == "ACK") {
        const std::string& assigned = fields["yiaddr"];
        const std::string& mask = fields["mask"];
        const std::string& gw = fields["gw"];
        int prefix = 24;
        {
            uint32_t m = ipToUint32(mask);
            prefix = __builtin_popcount(m);
        }
        std::ostringstream cidr;
        cidr << assigned << "/" << prefix;
        host_->setIpAddress(cidr.str());
        host_->setDefaultGateway(gw);
        done_ = true;
        std::cout << "[" << host_->name() << ":DHCP] ACK assigned " << cidr.str() << " gw=" << gw << "\n";
    } else if (type == "NAK") {
        std::cout << "[" << host_->name() << ":DHCP] NAK received\n";
    }
}

} // namespace tcb
