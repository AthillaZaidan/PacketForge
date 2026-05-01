#ifndef TCB_UTILS_NETWORK_UTILS_HPP
#define TCB_UTILS_NETWORK_UTILS_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace tcb {

std::vector<uint8_t> macToBytes(const std::string& mac);
std::string bytesToMac(const std::vector<uint8_t>& bytes);

std::vector<uint8_t> ipToBytes(const std::string& ip);
std::string bytesToIp(const std::vector<uint8_t>& bytes);

std::string generateMacAddress();

} // namespace tcb

#endif
