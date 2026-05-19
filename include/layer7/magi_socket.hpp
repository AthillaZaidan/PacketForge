#ifndef TCB_LAYER7_MAGI_SOCKET_HPP
#define TCB_LAYER7_MAGI_SOCKET_HPP

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace tcb {

class HostNode;
class TcpSocket;

class MagiSocket : public std::enable_shared_from_this<MagiSocket> {
public:
    static constexpr int AF_INET = 2;
    static constexpr int SOCK_STREAM = 1;
    static constexpr int SOCK_DGRAM = 2;

    MagiSocket(HostNode* host, int family, int type);
    ~MagiSocket();

    int family() const { return family_; }
    int type() const { return type_; }
    bool isStream() const { return type_ == SOCK_STREAM; }
    bool isDatagram() const { return type_ == SOCK_DGRAM; }

    const std::string& localIp() const { return localIp_; }
    uint16_t localPort() const { return localPort_; }
    const std::string& remoteIp() const { return remoteIp_; }
    uint16_t remotePort() const { return remotePort_; }
    std::string state() const;

    bool bind(const std::string& ip, uint16_t port);
    void close();

    bool listen(int backlog = 5);
    std::shared_ptr<MagiSocket> accept();
    bool connect(const std::string& ip, uint16_t port);
    bool send(const std::vector<uint8_t>& data);
    bool send(const std::string& data) { return send(std::vector<uint8_t>(data.begin(), data.end())); }
    std::vector<uint8_t> recv(std::size_t maxBytes = 0);

    using DataHandler = std::function<void(std::shared_ptr<MagiSocket>, const std::vector<uint8_t>&)>;
    using CloseHandler = std::function<void(std::shared_ptr<MagiSocket>)>;
    using AcceptHandler = std::function<void(std::shared_ptr<MagiSocket>)>;

    void setDataHandler(DataHandler handler);
    void setCloseHandler(CloseHandler handler);
    void setAcceptHandler(AcceptHandler handler);

    bool sendto(const std::string& ip, uint16_t port, const std::vector<uint8_t>& data);
    bool sendto(const std::string& ip, uint16_t port, const std::string& data) {
        return sendto(ip, port, std::vector<uint8_t>(data.begin(), data.end()));
    }

    using DatagramHandler = std::function<void(const std::string& srcIp, uint16_t srcPort, const std::vector<uint8_t>& payload)>;
    void onDatagram(DatagramHandler handler);

    HostNode* host() const { return host_; }
    std::shared_ptr<TcpSocket> rawTcp() const { return tcpSocket_; }

    void attachTcpSocket(std::shared_ptr<TcpSocket> socket);

private:
    HostNode* host_;
    int family_;
    int type_;
    bool bound_ = false;
    std::string localIp_;
    uint16_t localPort_ = 0;
    std::string remoteIp_;
    uint16_t remotePort_ = 0;

    std::shared_ptr<TcpSocket> tcpSocket_;
    DataHandler dataHandler_;
    CloseHandler closeHandler_;
    AcceptHandler acceptHandler_;
    std::size_t lastReadCursor_ = 0;

    DatagramHandler datagramHandler_;
    bool udpBound_ = false;
};

} // namespace tcb

#endif
