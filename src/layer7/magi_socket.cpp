#include "layer7/magi_socket.hpp"

#include "core/host_node.hpp"
#include "layer4/tcp_socket.hpp"
#include "layer4/transport.hpp"
#include "utils/network_utils.hpp"

#include <iostream>

namespace tcb {

MagiSocket::MagiSocket(HostNode* host, int family, int type)
    : host_(host), family_(family), type_(type) {}

MagiSocket::~MagiSocket() {
    close();
}

std::string MagiSocket::state() const {
    if (tcpSocket_) return tcpSocket_->state();
    if (udpBound_) return "BOUND";
    if (bound_) return "BOUND";
    return "CLOSED";
}

bool MagiSocket::bind(const std::string& ip, uint16_t port) {
    localIp_ = ip;
    localPort_ = port;
    bound_ = true;
    return true;
}

bool MagiSocket::listen(int /*backlog*/) {
    if (!isStream()) return false;
    if (!bound_) {
        std::cout << "[" << host_->name() << ":MagiSocket] listen() called on unbound socket\n";
        return false;
    }
    tcpSocket_ = host_->transport().createListener(localPort_);
    auto self = shared_from_this();
    tcpSocket_->setAcceptCallback([self](std::shared_ptr<TcpSocket> child) {
        if (self->acceptHandler_) {
            auto childMs = std::make_shared<MagiSocket>(self->host_, AF_INET, SOCK_STREAM);
            childMs->attachTcpSocket(child);
            self->acceptHandler_(childMs);
        }
    });
    return true;
}

std::shared_ptr<MagiSocket> MagiSocket::accept() {
    if (!tcpSocket_) return nullptr;
    auto& pending = tcpSocket_->pendingAccept();
    if (pending.empty()) return nullptr;
    auto child = pending.front();
    pending.erase(pending.begin());
    auto childMs = std::make_shared<MagiSocket>(host_, AF_INET, SOCK_STREAM);
    childMs->attachTcpSocket(child);
    return childMs;
}

void MagiSocket::attachTcpSocket(std::shared_ptr<TcpSocket> socket) {
    tcpSocket_ = socket;
    localIp_ = socket->localIp();
    localPort_ = socket->localPort();
    remoteIp_ = socket->remoteIp();
    remotePort_ = socket->remotePort();
    bound_ = true;

    auto self = shared_from_this();
    socket->setDataCallback([self](const std::vector<uint8_t>& chunk) {
        if (self->dataHandler_) self->dataHandler_(self, chunk);
    });
    socket->setCloseCallback([self]() {
        if (self->closeHandler_) self->closeHandler_(self);
    });
}

bool MagiSocket::connect(const std::string& ip, uint16_t port) {
    if (!isStream()) return false;
    tcpSocket_ = host_->transport().connectTcp(ip, port);
    remoteIp_ = ip;
    remotePort_ = port;
    localIp_ = tcpSocket_->localIp();
    localPort_ = tcpSocket_->localPort();

    auto self = shared_from_this();
    tcpSocket_->setDataCallback([self](const std::vector<uint8_t>& chunk) {
        if (self->dataHandler_) self->dataHandler_(self, chunk);
    });
    tcpSocket_->setCloseCallback([self]() {
        if (self->closeHandler_) self->closeHandler_(self);
    });

    return tcpSocket_->state() == TCP_STATE_ESTABLISHED;
}

bool MagiSocket::send(const std::vector<uint8_t>& data) {
    if (!tcpSocket_) return false;
    return tcpSocket_->send(data);
}

std::vector<uint8_t> MagiSocket::recv(std::size_t maxBytes) {
    if (!tcpSocket_) return {};
    const auto& buf = tcpSocket_->receiveBuffer();
    if (lastReadCursor_ >= buf.size()) return {};
    auto begin = buf.begin() + lastReadCursor_;
    auto end = buf.end();
    if (maxBytes > 0 && static_cast<std::size_t>(end - begin) > maxBytes) {
        end = begin + maxBytes;
    }
    std::vector<uint8_t> out(begin, end);
    lastReadCursor_ += out.size();
    return out;
}

void MagiSocket::close() {
    if (tcpSocket_) {
        if (tcpSocket_->state() == TCP_STATE_ESTABLISHED ||
            tcpSocket_->state() == TCP_STATE_CLOSE_WAIT ||
            tcpSocket_->state() == TCP_STATE_SYN_RECEIVED) {
            tcpSocket_->close();
        }
    }
    if (udpBound_) {
        host_->transport().unbindUdp(localPort_);
        udpBound_ = false;
    }
}

void MagiSocket::setDataHandler(DataHandler handler) {
    dataHandler_ = std::move(handler);
}

void MagiSocket::setCloseHandler(CloseHandler handler) {
    closeHandler_ = std::move(handler);
}

void MagiSocket::setAcceptHandler(AcceptHandler handler) {
    acceptHandler_ = std::move(handler);
}

bool MagiSocket::sendto(const std::string& ip, uint16_t port, const std::vector<uint8_t>& data) {
    if (!isDatagram()) return false;
    uint16_t srcPort = localPort_;
    if (srcPort == 0) {
        srcPort = host_->transport().allocateEphemeralPort();
        localPort_ = srcPort;
    }
    host_->transport().sendUdp(ip, port, srcPort, data);
    return true;
}

void MagiSocket::onDatagram(DatagramHandler handler) {
    if (!isDatagram()) return;
    datagramHandler_ = std::move(handler);
    if (!bound_) return;
    auto self = shared_from_this();
    host_->transport().bindUdp(localPort_, [self](const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload) {
        if (self->datagramHandler_) self->datagramHandler_(srcIp, srcPort, payload);
    });
    udpBound_ = true;
}

} // namespace tcb
