#include "layer7/http_server.hpp"

#include "core/host_node.hpp"
#include "utils/network_utils.hpp"

#include <fstream>
#include <iostream>
#include <sstream>

namespace tcb {

namespace {

bool parseUrl(const std::string& url, std::string& hostOut, uint16_t& portOut, std::string& pathOut) {
    std::string rest = url;
    if (rest.rfind("http://", 0) == 0) rest = rest.substr(7);

    auto slash = rest.find('/');
    std::string hostPort = (slash == std::string::npos) ? rest : rest.substr(0, slash);
    pathOut = (slash == std::string::npos) ? "/" : rest.substr(slash);

    auto colon = hostPort.find(':');
    if (colon == std::string::npos) {
        hostOut = hostPort;
        portOut = HTTP_PORT;
    } else {
        hostOut = hostPort.substr(0, colon);
        try { portOut = static_cast<uint16_t>(std::stoi(hostPort.substr(colon + 1))); }
        catch (...) { return false; }
    }
    return !hostOut.empty();
}

}

HttpServer::HttpServer(HostNode* host, const std::string& docRoot) : host_(host), docRoot_(docRoot) {}

bool HttpServer::start(uint16_t port) {
    listener_ = std::make_shared<MagiSocket>(host_, MagiSocket::AF_INET, MagiSocket::SOCK_STREAM);
    listener_->bind(stripCidr(host_->ipAddress()), port);
    listener_->setAcceptHandler([this](std::shared_ptr<MagiSocket> conn) {
        handleAccept(conn);
    });
    if (!listener_->listen()) return false;
    std::cout << "[" << host_->name() << ":HTTP] Server listening on port " << port
              << " docRoot=" << (docRoot_.empty() ? "<inline>" : docRoot_) << "\n";
    return true;
}

void HttpServer::stop() {
    if (listener_) {
        listener_->close();
        listener_.reset();
    }
    recvBuffers_.clear();
    std::cout << "[" << host_->name() << ":HTTP] Server stopped\n";
}

void HttpServer::handleAccept(std::shared_ptr<MagiSocket> conn) {
    std::cout << "[" << host_->name() << ":HTTP] Accepted connection from "
              << conn->remoteIp() << ":" << conn->remotePort() << "\n";
    conn->setDataHandler([this](std::shared_ptr<MagiSocket> s, const std::vector<uint8_t>& chunk) {
        handleData(s, chunk);
    });
}

void HttpServer::handleData(std::shared_ptr<MagiSocket> conn, const std::vector<uint8_t>& chunk) {
    auto& buf = recvBuffers_[conn.get()];
    buf.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
    if (buf.find("\r\n\r\n") == std::string::npos && buf.find("\n\n") == std::string::npos) return;
    auto request = buf;
    recvBuffers_.erase(conn.get());
    respond(conn, request);
}

std::string HttpServer::loadResource(const std::string& path, bool& foundOut) {
    foundOut = false;
    if (docRoot_.empty()) {
        foundOut = true;
        return "<html><body><h1>MAGI System</h1><p>Hello from " + host_->name() + "</p></body></html>";
    }
    std::string filePath = docRoot_;
    if (path == "/" || path.empty()) {
        filePath += "/index.html";
    } else {
        if (path[0] != '/') filePath += "/";
        filePath += path;
    }
    std::ifstream f(filePath);
    if (!f) return "";
    foundOut = true;
    std::ostringstream oss;
    oss << f.rdbuf();
    return oss.str();
}

void HttpServer::respond(std::shared_ptr<MagiSocket> conn, const std::string& request) {
    std::istringstream iss(request);
    std::string method, path, version;
    iss >> method >> path >> version;
    std::cout << "[" << host_->name() << ":HTTP] Request " << method << " " << path << "\n";

    bool found = false;
    std::string body = loadResource(path, found);
    std::ostringstream resp;
    if (found) {
        resp << "HTTP/1.1 200 OK\r\n";
        resp << "Content-Type: text/html\r\n";
        resp << "Content-Length: " << body.size() << "\r\n";
        resp << "Connection: close\r\n\r\n";
        resp << body;
    } else {
        std::string nb = "<html><body><h1>404 Not Found</h1></body></html>";
        resp << "HTTP/1.1 404 Not Found\r\n";
        resp << "Content-Type: text/html\r\n";
        resp << "Content-Length: " << nb.size() << "\r\n";
        resp << "Connection: close\r\n\r\n";
        resp << nb;
    }
    conn->send(resp.str());
    std::cout << "[" << host_->name() << ":HTTP] Response sent (" << (found ? 200 : 404) << ")\n";
    conn->close();
}

HttpClient::HttpClient(HostNode* host) : host_(host) {}

bool HttpClient::get(const std::string& url, Callback cb) {
    std::string serverIp;
    uint16_t port = HTTP_PORT;
    std::string path = "/";
    if (!parseUrl(url, serverIp, port, path)) {
        std::cout << "[" << host_->name() << ":HTTP] Invalid URL: " << url << "\n";
        if (cb) cb(-1, "");
        return false;
    }

    auto sock = std::make_shared<MagiSocket>(host_, MagiSocket::AF_INET, MagiSocket::SOCK_STREAM);
    auto state = std::make_shared<PendingRequest>();
    state->sock = sock;
    state->cb = std::move(cb);
    pending_[sock.get()] = state;

    MagiSocket* key = sock.get();
    sock->setDataHandler([this, key](std::shared_ptr<MagiSocket>, const std::vector<uint8_t>& chunk) {
        handleData(key, chunk);
    });
    sock->setCloseHandler([this, key](std::shared_ptr<MagiSocket>) {
        handleClose(key);
    });

    if (!sock->connect(serverIp, port)) {
        std::cout << "[" << host_->name() << ":HTTP] Connect failed to " << serverIp << ":" << port << "\n";
        if (state->cb) state->cb(-1, "");
        pending_.erase(key);
        return false;
    }

    std::ostringstream req;
    req << "GET " << path << " HTTP/1.1\r\n";
    req << "Host: " << serverIp << "\r\n";
    req << "User-Agent: MagiClient/1.0\r\n";
    req << "Connection: close\r\n\r\n";
    std::cout << "[" << host_->name() << ":HTTP] GET " << serverIp << ":" << port << path << "\n";
    sock->send(req.str());
    return true;
}

void HttpClient::handleData(MagiSocket* key, const std::vector<uint8_t>& chunk) {
    auto it = pending_.find(key);
    if (it == pending_.end()) return;
    it->second->buffer.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
}

void HttpClient::handleClose(MagiSocket* key) {
    deliver(key);
}

void HttpClient::deliver(MagiSocket* key) {
    auto it = pending_.find(key);
    if (it == pending_.end()) return;
    auto state = it->second;
    pending_.erase(it);

    auto& buf = state->buffer;
    int status = -1;
    std::string body;
    auto headerEnd = buf.find("\r\n\r\n");
    if (headerEnd == std::string::npos) headerEnd = buf.find("\n\n");
    if (headerEnd != std::string::npos) {
        std::string header = buf.substr(0, headerEnd);
        body = buf.substr(headerEnd + (buf[headerEnd] == '\r' ? 4 : 2));
        std::istringstream iss(header);
        std::string version, codeStr;
        iss >> version >> codeStr;
        try { status = std::stoi(codeStr); } catch (...) { status = -1; }
    }

    std::cout << "[" << host_->name() << ":HTTP] Response " << status
              << " body_len=" << body.size() << "\n";
    if (status == 200 || status == 404) {
        std::cout << "----- body -----\n" << body << "\n----------------\n";
    }
    if (state->cb) state->cb(status, body);
}

} // namespace tcb
