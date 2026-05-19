#include "layer4/tcp_socket.hpp"
#include "layer4/transport.hpp"
#include "core/host_node.hpp"
#include "layer2/ethernet.hpp"
#include "layer3/ipv4.hpp"
#include "utils/network_utils.hpp"

#include <iostream>

namespace tcb {

TcpSocket::TcpSocket(TransportManager* manager) : manager_(manager) {}

void TcpSocket::transitionTo(const std::string& newState) {
    std::cout << "[" << manager_->hostName() << ":TCP] " << state_ << " -> " << newState << "\n";
    state_ = newState;
}

void TcpSocket::bind(const std::string& ip, uint16_t port) {
    localIp_ = ip;
    localPort_ = port;
}

void TcpSocket::listen() {
    state_ = TCP_STATE_LISTEN;
    std::cout << "[" << manager_->hostName() << ":TCP] Socket listening on " << localIp_ << ":" << localPort_ << " state=" << state_ << "\n";
}

void TcpSocket::connect(const std::string& remoteIp, uint16_t remotePort) {
    remoteIp_ = remoteIp;
    remotePort_ = remotePort;
    if (localPort_ == 0) {
        localPort_ = manager_->allocateEphemeralPort();
    }
    if (localIp_.empty()) {
        localIp_ = manager_->hostIp();
    }
    sendSeq_ = 1000;
    recvNext_ = 0;
    transitionTo(TCP_STATE_SYN_SENT);

    std::cout << "[" << manager_->hostName() << ":TCP] SEND SYN seq=" << sendSeq_ << " ack=0 " << localPort_ << " -> " << remotePort_ << "\n";

    // Register before sending so incoming SYN-ACK can be routed back to this socket
    manager_->registerConnection(localIp_, localPort_, remoteIp_, remotePort_, shared_from_this());

    TCPSegment seg;
    seg.setSourcePort(localPort_);
    seg.setDestPort(remotePort_);
    seg.setSeqNum(sendSeq_);
    seg.setAckNum(0);
    seg.setFlags(TCP_SYN);
    sendSeq_++; // increment before send because the network call is synchronous
    sendSegment(seg);
}

void TcpSocket::close() {
    if (state_ == TCP_STATE_ESTABLISHED || state_ == TCP_STATE_SYN_RECEIVED) {
        transitionTo(TCP_STATE_FIN_WAIT_1);
        std::cout << "[" << manager_->hostName() << ":TCP] SEND FIN+ACK seq=" << sendSeq_ << " ack=" << recvNext_ << "\n";
        sendSeq_++;
        sendSegment(TCP_FIN | TCP_ACK);
    } else if (state_ == TCP_STATE_CLOSE_WAIT) {
        transitionTo(TCP_STATE_LAST_ACK);
        std::cout << "[" << manager_->hostName() << ":TCP] SEND FIN+ACK seq=" << sendSeq_ << " ack=" << recvNext_ << "\n";
        sendSeq_++;
        sendSegment(TCP_FIN | TCP_ACK);
    }
}

bool TcpSocket::send(const std::vector<uint8_t>& payload) {
    if (state_ != TCP_STATE_ESTABLISHED) {
        std::cout << "[" << manager_->hostName() << ":TCP] Cannot send PSH data while state=" << state_ << ". Connection is not established.\n";
        return false;
    }

    TCPSegment seg;
    seg.setSourcePort(localPort_);
    seg.setDestPort(remotePort_);
    seg.setSeqNum(sendSeq_);
    seg.setAckNum(recvNext_);
    seg.setFlags(TCP_PSH | TCP_ACK);
    seg.setPayload(payload);

    std::cout << "[" << manager_->hostName() << ":TCP] SEND PSH+ACK seq=" << sendSeq_ << " len=" << payload.size() << " ack=" << recvNext_ << "\n";
    sendSegment(seg);
    sendSeq_ += static_cast<uint32_t>(payload.size());
    return true;
}

void TcpSocket::sendSegment(const TCPSegment& segment) {
    manager_->sendTcpSegment(remoteIp_, segment);
}

void TcpSocket::sendSegment(uint8_t flags, const std::vector<uint8_t>& payload) {
    TCPSegment seg;
    seg.setSourcePort(localPort_);
    seg.setDestPort(remotePort_);
    seg.setSeqNum(sendSeq_);
    seg.setAckNum(recvNext_);
    seg.setFlags(flags);
    seg.setPayload(payload);
    sendSegment(seg);
}

void TcpSocket::sendAck() {
    TCPSegment seg;
    seg.setSourcePort(localPort_);
    seg.setDestPort(remotePort_);
    seg.setSeqNum(sendSeq_);
    seg.setAckNum(recvNext_);
    seg.setFlags(TCP_ACK);
    sendSegment(seg);
}

void TcpSocket::tryReassemble() {
    while (true) {
        auto it = outOfOrder_.find(recvNext_);
        if (it == outOfOrder_.end()) break;
        receiveBuffer_.insert(receiveBuffer_.end(), it->second.begin(), it->second.end());
        recvNext_ += static_cast<uint32_t>(it->second.size());
        outOfOrder_.erase(it);
        std::cout << "[" << manager_->hostName() << ":TCP] Reassembled out-of-order chunk. recvNext=" << recvNext_ << "\n";
    }
}

void TcpSocket::handleIncomingSegment(const TCPSegment& seg, const std::string& srcIp, const std::string& /*dstIp*/) {
    if (state_ == TCP_STATE_LISTEN) {
        if (seg.flags() & TCP_SYN) {
            auto child = std::make_shared<TcpSocket>(manager_);
            child->localIp_ = localIp_;
            child->localPort_ = localPort_;
            child->remoteIp_ = srcIp;
            child->remotePort_ = seg.sourcePort();
            child->state_ = TCP_STATE_SYN_RECEIVED;
            child->recvNext_ = seg.seqNum() + 1;
            child->sendSeq_ = 5000;

            std::cout << "[" << manager_->hostName() << ":TCP] LISTEN received SYN from " << srcIp << ":" << seg.sourcePort() << " seq=" << seg.seqNum() << "\n";
            std::cout << "[" << manager_->hostName() << ":TCP] SYN_RECEIVED SEND SYN+ACK seq=" << child->sendSeq_ << " ack=" << child->recvNext_ << " " << localPort_ << " -> " << seg.sourcePort() << "\n";

            // Register child BEFORE sending, because network is synchronous
            manager_->registerConnection(child->localIp_, child->localPort_, child->remoteIp_, child->remotePort_, child);
            pendingAccept_.push_back(child);
            if (acceptCallback_) acceptCallback_(child);

            uint32_t synSeq = child->sendSeq_;
            child->sendSeq_++; // SYN consumes 1 seq
            TCPSegment reply;
            reply.setSourcePort(localPort_);
            reply.setDestPort(seg.sourcePort());
            reply.setSeqNum(synSeq);
            reply.setAckNum(child->recvNext_);
            reply.setFlags(TCP_SYN | TCP_ACK);
            child->sendSegment(reply);
        }
        return;
    }

    if (state_ == TCP_STATE_SYN_SENT) {
        if ((seg.flags() & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)) {
            if (seg.ackNum() != sendSeq_) {
                std::cout << "[" << manager_->hostName() << ":TCP] SYN-ACK has invalid ack=" << seg.ackNum() << " expected=" << sendSeq_ << ". Dropping.\n";
                return;
            }
            recvNext_ = seg.seqNum() + 1;
            std::cout << "[" << manager_->hostName() << ":TCP] Received SYN+ACK seq=" << seg.seqNum() << " ack=" << seg.ackNum() << "\n";
            transitionTo(TCP_STATE_ESTABLISHED);
            std::cout << "[" << manager_->hostName() << ":TCP] SEND ACK ack=" << recvNext_ << "\n";
            sendAck();
        }
        return;
    }

    if (state_ == TCP_STATE_SYN_RECEIVED) {
        if (seg.flags() & TCP_ACK) {
            if (seg.ackNum() != sendSeq_) {
                std::cout << "[" << manager_->hostName() << ":TCP] ACK has invalid ack=" << seg.ackNum() << " expected=" << sendSeq_ << ". Dropping.\n";
                return;
            }
            std::cout << "[" << manager_->hostName() << ":TCP] Received ACK ack=" << seg.ackNum() << "\n";
            transitionTo(TCP_STATE_ESTABLISHED);
        }
        return;
    }

    if (state_ == TCP_STATE_ESTABLISHED) {
        if (seg.flags() & TCP_FIN) {
            recvNext_ = seg.seqNum() + 1;
            std::cout << "[" << manager_->hostName() << ":TCP] Received FIN seq=" << seg.seqNum() << "\n";
            transitionTo(TCP_STATE_CLOSE_WAIT);
            std::cout << "[" << manager_->hostName() << ":TCP] SEND ACK ack=" << recvNext_ << "\n";
            sendAck();
            if (closeCallback_) closeCallback_();
            return;
        }

        if ((seg.flags() & TCP_PSH) || seg.payload().size() > 0) {
            if (seg.seqNum() == recvNext_) {
                receiveBuffer_.insert(receiveBuffer_.end(), seg.payload().begin(), seg.payload().end());
                recvNext_ += static_cast<uint32_t>(seg.payload().size());
                std::cout << "[" << manager_->hostName() << ":TCP] Appended payload len=" << seg.payload().size() << " seq=" << seg.seqNum() << " recvNext=" << recvNext_ << "\n";
                tryReassemble();
                sendAck();
                if (dataCallback_) dataCallback_(seg.payload());
            } else if (seg.seqNum() > recvNext_) {
                outOfOrder_[seg.seqNum()] = seg.payload();
                std::cout << "[" << manager_->hostName() << ":TCP] Out-of-order segment stored seq=" << seg.seqNum() << " expected=" << recvNext_ << "\n";
                sendAck();
            } else {
                std::cout << "[" << manager_->hostName() << ":TCP] Duplicate/old segment seq=" << seg.seqNum() << " expected=" << recvNext_ << ". Ignoring.\n";
                sendAck();
            }
            return;
        }

        if (seg.flags() & TCP_ACK) {
            // Data ACK, no action needed in this simplified model
            return;
        }
        return;
    }

    if (state_ == TCP_STATE_FIN_WAIT_1) {
        if (seg.flags() & TCP_ACK) {
            std::cout << "[" << manager_->hostName() << ":TCP] Received ACK for FIN\n";
            if (seg.flags() & TCP_FIN) {
                recvNext_ = seg.seqNum() + 1;
                std::cout << "[" << manager_->hostName() << ":TCP] Received FIN seq=" << seg.seqNum() << "\n";
                transitionTo(TCP_STATE_TIME_WAIT);
                std::cout << "[" << manager_->hostName() << ":TCP] SEND ACK ack=" << recvNext_ << "\n";
                sendAck();
                transitionTo(TCP_STATE_CLOSED);
                manager_->unregisterConnection(localIp_, localPort_, remoteIp_, remotePort_);
            } else {
                transitionTo(TCP_STATE_FIN_WAIT_2);
            }
            return;
        }
        if (seg.flags() & TCP_FIN) {
            recvNext_ = seg.seqNum() + 1;
            std::cout << "[" << manager_->hostName() << ":TCP] Received FIN seq=" << seg.seqNum() << "\n";
            transitionTo(TCP_STATE_CLOSING);
            std::cout << "[" << manager_->hostName() << ":TCP] SEND ACK ack=" << recvNext_ << "\n";
            sendAck();
            return;
        }
        return;
    }

    if (state_ == TCP_STATE_FIN_WAIT_2) {
        if (seg.flags() & TCP_FIN) {
            recvNext_ = seg.seqNum() + 1;
            std::cout << "[" << manager_->hostName() << ":TCP] Received FIN seq=" << seg.seqNum() << "\n";
            transitionTo(TCP_STATE_TIME_WAIT);
            std::cout << "[" << manager_->hostName() << ":TCP] SEND ACK ack=" << recvNext_ << "\n";
            sendAck();
            transitionTo(TCP_STATE_CLOSED);
            manager_->unregisterConnection(localIp_, localPort_, remoteIp_, remotePort_);
        }
        return;
    }

    if (state_ == TCP_STATE_CLOSE_WAIT) {
        // Waiting for application close()
        return;
    }

    if (state_ == TCP_STATE_LAST_ACK) {
        if (seg.flags() & TCP_ACK) {
            std::cout << "[" << manager_->hostName() << ":TCP] Received ACK for FIN\n";
            transitionTo(TCP_STATE_CLOSED);
            manager_->unregisterConnection(localIp_, localPort_, remoteIp_, remotePort_);
        }
        return;
    }

    if (state_ == TCP_STATE_CLOSING) {
        if (seg.flags() & TCP_ACK) {
            transitionTo(TCP_STATE_TIME_WAIT);
            transitionTo(TCP_STATE_CLOSED);
            manager_->unregisterConnection(localIp_, localPort_, remoteIp_, remotePort_);
        }
        return;
    }

    if (state_ == TCP_STATE_TIME_WAIT) {
        transitionTo(TCP_STATE_CLOSED);
        manager_->unregisterConnection(localIp_, localPort_, remoteIp_, remotePort_);
        return;
    }
}

void TcpSocket::injectSegment(const TCPSegment& segment) {
    handleIncomingSegment(segment, remoteIp_, localIp_);
}

} // namespace tcb
