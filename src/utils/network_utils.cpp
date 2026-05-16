#include "utils/network_utils.hpp"

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <random>
#include <sstream>

namespace tcb {

std::vector<uint8_t> macToBytes(const std::string& mac) {
    std::vector<uint8_t> result;
    std::istringstream iss(mac);
    std::string token;
    while (std::getline(iss, token, ':')) {
        if (token.size() == 2) {
            result.push_back(static_cast<uint8_t>(std::stoi(token, nullptr, 16)));
        }
    }
    return result;
}

std::string bytesToMac(const std::vector<uint8_t>& bytes) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (i > 0) oss << ':';
        oss << std::setw(2) << static_cast<int>(bytes[i]);
    }
    return oss.str();
}

std::vector<uint8_t> ipToBytes(const std::string& ip) {
    std::vector<uint8_t> result;
    std::istringstream iss(ip);
    std::string token;
    while (std::getline(iss, token, '.')) {
        result.push_back(static_cast<uint8_t>(std::stoi(token)));
    }
    return result;
}

std::string bytesToIp(const std::vector<uint8_t>& bytes) {
    std::ostringstream oss;
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (i > 0) oss << '.';
        oss << static_cast<int>(bytes[i]);
    }
    return oss.str();
}

std::string generateMacAddress() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(0, 255);

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    oss << "02"; // locally administered
    for (int i = 0; i < 5; ++i) {
        oss << ':' << std::setw(2) << dis(gen);
    }
    return oss.str();
}

uint32_t ipToUint32(const std::string& ip) {
    auto b = ipToBytes(ip);
    if (b.size() < 4) b.resize(4, 0);
    return (static_cast<uint32_t>(b[0]) << 24) |
           (static_cast<uint32_t>(b[1]) << 16) |
           (static_cast<uint32_t>(b[2]) << 8) |
           static_cast<uint32_t>(b[3]);
}

std::string uint32ToIp(uint32_t ip) {
    std::vector<uint8_t> b(4);
    b[0] = static_cast<uint8_t>((ip >> 24) & 0xFF);
    b[1] = static_cast<uint8_t>((ip >> 16) & 0xFF);
    b[2] = static_cast<uint8_t>((ip >> 8) & 0xFF);
    b[3] = static_cast<uint8_t>(ip & 0xFF);
    return bytesToIp(b);
}

bool parseCidr(const std::string& cidr, std::string& ipOut, int& prefixLenOut) {
    std::size_t pos = cidr.find('/');
    if (pos == std::string::npos) {
        ipOut = cidr;
        prefixLenOut = 32;
        return true;
    }
    ipOut = cidr.substr(0, pos);
    try {
        prefixLenOut = std::stoi(cidr.substr(pos + 1));
    } catch (...) {
        return false;
    }
    return prefixLenOut >= 0 && prefixLenOut <= 32;
}

std::string getNetworkAddress(const std::string& ip, int prefixLen) {
    uint32_t addr = ipToUint32(ip);
    uint32_t mask = 0xFFFFFFFFu << (32 - prefixLen);
    return uint32ToIp(addr & mask);
}

bool isSameSubnet(const std::string& ip1, const std::string& ip2, int prefixLen) {
    uint32_t a = ipToUint32(ip1);
    uint32_t b = ipToUint32(ip2);
    uint32_t mask = 0xFFFFFFFFu << (32 - prefixLen);
    return (a & mask) == (b & mask);
}

std::string stripCidr(const std::string& ipWithCidr) {
    std::size_t pos = ipWithCidr.find('/');
    if (pos == std::string::npos) return ipWithCidr;
    return ipWithCidr.substr(0, pos);
}

bool hasCidr(const std::string& ip) {
    return ip.find('/') != std::string::npos;
}

uint16_t calculateTransportChecksum(const std::string& srcIp, const std::string& dstIp, uint8_t protocol, const std::vector<uint8_t>& segmentBytes) {
    uint32_t sum = 0;

    auto src = ipToBytes(srcIp);
    auto dst = ipToBytes(dstIp);
    if (src.size() < 4) src.resize(4, 0);
    if (dst.size() < 4) dst.resize(4, 0);

    sum += (static_cast<uint16_t>(src[0]) << 8) | src[1];
    sum += (static_cast<uint16_t>(src[2]) << 8) | src[3];
    sum += (static_cast<uint16_t>(dst[0]) << 8) | dst[1];
    sum += (static_cast<uint16_t>(dst[2]) << 8) | dst[3];
    sum += static_cast<uint16_t>(protocol);
    sum += static_cast<uint16_t>(segmentBytes.size());

    size_t i = 0;
    for (; i + 1 < segmentBytes.size(); i += 2) {
        sum += (static_cast<uint16_t>(segmentBytes[i]) << 8) | segmentBytes[i + 1];
    }
    if (i < segmentBytes.size()) {
        sum += (static_cast<uint16_t>(segmentBytes[i]) << 8);
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return static_cast<uint16_t>(~sum);
}

} // namespace tcb
