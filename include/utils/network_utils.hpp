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

uint32_t ipToUint32(const std::string& ip);
std::string uint32ToIp(uint32_t ip);

bool parseCidr(const std::string& cidr, std::string& ipOut, int& prefixLenOut);
std::string getNetworkAddress(const std::string& ip, int prefixLen);

bool isSameSubnet(const std::string& ip1, const std::string& ip2, int prefixLen);

std::string stripCidr(const std::string& ipWithCidr);

bool hasCidr(const std::string& ip);

}
#endif
