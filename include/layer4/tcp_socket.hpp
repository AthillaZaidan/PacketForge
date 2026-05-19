#ifndef TCB_LAYER4_TCP_SOCKET_HPP
#define TCB_LAYER4_TCP_SOCKET_HPP

#include "layer4/tcp.hpp"
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace tcb {

class TransportManager;

constexpr const char* TCP_STATE_CLOSED = "CLOSED";
constexpr const char* TCP_STATE_LISTEN = "LISTEN";
constexpr const char* TCP_STATE_SYN_SENT = "SYN_SENT";
constexpr const char* TCP_STATE_SYN_RECEIVED = "SYN_RCVD";
constexpr const char* TCP_STATE_ESTABLISHED = "ESTABLISHED";
constexpr const char* TCP_STATE_FIN_WAIT_1 = "FIN_WAIT_1";
constexpr const char* TCP_STATE_FIN_WAIT_2 = "FIN_WAIT_2";
constexpr const char* TCP_STATE_CLOSE_WAIT = "CLOSE_WAIT";
constexpr const char* TCP_STATE_LAST_ACK = "LAST_ACK";
constexpr const char* TCP_STATE_TIME_WAIT = "TIME_WAIT";
constexpr const char* TCP_STATE_CLOSING = "CLOSING";

class TcpSocket : public std::enable_shared_from_this<TcpSocket> {
public:
    explicit TcpSocket(TransportManager* manager);

    // Accessors
    const std::string& state() const { return state_; }
    const std::string& localIp() const { return localIp_; }
    uint16_t localPort() const { return localPort_; }
    const std::string& remoteIp() const { return remoteIp_; }
    uint16_t remotePort() const { return remotePort_; }
    uint32_t sendSeq() const { return sendSeq_; }
    uint32_t recvNext() const { return recvNext_; }
    const std::vector<uint8_t>& receiveBuffer() const { return receiveBuffer_; }

    void setLocalIp(const std::string& ip) { localIp_ = ip; }
    void setLocalPort(uint16_t port) { localPort_ = port; }
    void setRemoteIp(const std::string& ip) { remoteIp_ = ip; }
    void setRemotePort(uint16_t port) { remotePort_ = port; }

    // Lifecycle
    void bind(const std::string& ip, uint16_t port);
    void listen();
    void connect(const std::string& remoteIp, uint16_t remotePort);
    void close();

    // Data
    bool send(const std::vector<uint8_t>& payload);
    bool send(const std::string& payload) { return send(std::vector<uint8_t>(payload.begin(), payload.end())); }

    // Incoming segment processing
    void handleIncomingSegment(const TCPSegment& segment, const std::string& srcIp, const std::string& dstIp);

    // Child sockets for listener
    std::vector<std::shared_ptr<TcpSocket>>& pendingAccept() { return pendingAccept_; }

    void injectSegment(const TCPSegment& segment);

    using DataCallback = std::function<void(const std::vector<uint8_t>&)>;
    using CloseCallback = std::function<void()>;
    using AcceptCallback = std::function<void(std::shared_ptr<TcpSocket>)>;

    void setDataCallback(DataCallback cb) { dataCallback_ = std::move(cb); }
    void setCloseCallback(CloseCallback cb) { closeCallback_ = std::move(cb); }
    void setAcceptCallback(AcceptCallback cb) { acceptCallback_ = std::move(cb); }

private:
    TransportManager* manager_;
    std::string state_ = TCP_STATE_CLOSED;

    std::string localIp_;
    uint16_t localPort_ = 0;
    std::string remoteIp_;
    uint16_t remotePort_ = 0;

    uint32_t sendSeq_ = 0;
    uint32_t recvNext_ = 0;

    std::vector<uint8_t> receiveBuffer_;
    std::map<uint32_t, std::vector<uint8_t>> outOfOrder_;
    std::vector<std::shared_ptr<TcpSocket>> pendingAccept_;

    DataCallback dataCallback_;
    CloseCallback closeCallback_;
    AcceptCallback acceptCallback_;

    void transitionTo(const std::string& newState);
    void sendSegment(const TCPSegment& segment);
    void sendSegment(uint8_t flags, const std::vector<uint8_t>& payload = {});
    void sendAck();
    void tryReassemble();
};

} // namespace tcb

#endif
