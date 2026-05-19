#include "layer7/dns_server.hpp"

#include "core/host_node.hpp"
#include "layer4/transport.hpp"
#include "utils/network_utils.hpp"

#include <iostream>
#include <sstream>

namespace tcb {

namespace {

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == sep) { out.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    out.push_back(cur);
    return out;
}

std::string fromBytes(const std::vector<uint8_t>& b) {
    return std::string(b.begin(), b.end());
}

}

DnsServer::DnsServer(HostNode* host) : host_(host) {}

void DnsServer::addRecord(const std::string& name, const std::string& ip) {
    records_[name] = ip;
}

bool DnsServer::start() {
    socket_ = std::make_shared<MagiSocket>(host_, MagiSocket::AF_INET, MagiSocket::SOCK_DGRAM);
    socket_->bind(stripCidr(host_->ipAddress()), DNS_PORT);
    socket_->onDatagram([this](const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload) {
        handleMessage(srcIp, srcPort, payload);
    });
    std::cout << "[" << host_->name() << ":DNS] Server listening on port " << DNS_PORT
              << " records=" << records_.size() << "\n";
    return true;
}

void DnsServer::stop() {
    if (socket_) {
        socket_->close();
        socket_.reset();
    }
}

void DnsServer::handleMessage(const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload) {
    auto msg = fromBytes(payload);
    auto parts = split(msg, '|');
    if (parts.size() < 3 || parts[0] != "Q") {
        std::cout << "[" << host_->name() << ":DNS] Malformed query from " << srcIp << ":" << srcPort << "\n";
        return;
    }
    const std::string& qid = parts[1];
    const std::string& name = parts[2];
    std::cout << "[" << host_->name() << ":DNS] Query " << name << " from " << srcIp << ":" << srcPort << "\n";

    std::ostringstream reply;
    auto it = records_.find(name);
    if (it != records_.end()) {
        reply << "A|" << qid << "|" << name << "|" << it->second;
        std::cout << "[" << host_->name() << ":DNS] Answer " << name << " -> " << it->second << "\n";
    } else {
        reply << "NX|" << qid << "|" << name;
        std::cout << "[" << host_->name() << ":DNS] No record for " << name << "\n";
    }
    socket_->sendto(srcIp, srcPort, reply.str());
}

DnsClient::DnsClient(HostNode* host) : host_(host) {}

bool DnsClient::resolve(const std::string& serverIp, const std::string& name, Callback cb) {
    if (!socket_) {
        socket_ = std::make_shared<MagiSocket>(host_, MagiSocket::AF_INET, MagiSocket::SOCK_DGRAM);
        uint16_t srcPort = host_->transport().allocateEphemeralPort();
        socket_->bind(stripCidr(host_->ipAddress()), srcPort);
        socket_->onDatagram([this](const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload) {
            handleMessage(srcIp, srcPort, payload);
        });
    }
    uint32_t qid = nextQid_++;
    pending_[qid] = {name, std::move(cb)};
    std::ostringstream q;
    q << "Q|" << qid << "|" << name;
    std::cout << "[" << host_->name() << ":DNS] Resolving " << name << " via " << serverIp << "\n";
    socket_->sendto(serverIp, DNS_PORT, q.str());
    return true;
}

void DnsClient::handleMessage(const std::string& /*srcIp*/, uint16_t /*srcPort*/, const std::vector<uint8_t>& payload) {
    auto msg = fromBytes(payload);
    auto parts = split(msg, '|');
    if (parts.size() < 3) return;
    const std::string& kind = parts[0];
    uint32_t qid = static_cast<uint32_t>(std::stoul(parts[1]));
    auto it = pending_.find(qid);
    if (it == pending_.end()) return;
    auto cb = it->second.second;
    auto name = it->second.first;
    pending_.erase(it);

    if (kind == "A" && parts.size() >= 4) {
        std::cout << "[" << host_->name() << ":DNS] Resolved " << name << " -> " << parts[3] << "\n";
        if (cb) cb(name, parts[3], true);
    } else {
        std::cout << "[" << host_->name() << ":DNS] NX for " << name << "\n";
        if (cb) cb(name, "", false);
    }
}

} // namespace tcb
