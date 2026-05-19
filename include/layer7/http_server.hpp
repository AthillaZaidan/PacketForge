#ifndef TCB_LAYER7_HTTP_SERVER_HPP
#define TCB_LAYER7_HTTP_SERVER_HPP

#include "layer7/magi_socket.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>

namespace tcb {

class HostNode;

constexpr uint16_t HTTP_PORT = 80;

class HttpServer {
public:
    HttpServer(HostNode* host, const std::string& docRoot);

    bool start(uint16_t port = HTTP_PORT);
    void stop();

    const std::string& docRoot() const { return docRoot_; }

private:
    HostNode* host_;
    std::string docRoot_;
    std::shared_ptr<MagiSocket> listener_;
    std::unordered_map<MagiSocket*, std::string> recvBuffers_;

    void handleAccept(std::shared_ptr<MagiSocket> conn);
    void handleData(std::shared_ptr<MagiSocket> conn, const std::vector<uint8_t>& chunk);
    void respond(std::shared_ptr<MagiSocket> conn, const std::string& request);
    std::string loadResource(const std::string& path, bool& foundOut);
};

class HttpClient {
public:
    using Callback = std::function<void(int status, const std::string& body)>;

    explicit HttpClient(HostNode* host);

    bool get(const std::string& url, Callback cb);

private:
    HostNode* host_;
    struct PendingRequest {
        std::shared_ptr<MagiSocket> sock;
        std::string buffer;
        Callback cb;
    };
    std::unordered_map<MagiSocket*, std::shared_ptr<PendingRequest>> pending_;

    void handleData(MagiSocket* key, const std::vector<uint8_t>& chunk);
    void handleClose(MagiSocket* key);
    void deliver(MagiSocket* key);
};

} // namespace tcb

#endif
