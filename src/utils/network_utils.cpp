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

} // namespace tcb
