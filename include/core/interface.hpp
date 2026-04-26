#ifndef TCB_CORE_INTERFACE_HPP
#define TCB_CORE_INTERFACE_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace tcb {

class Link;
class Node;

class Interface {
public:
	Interface(Node* node, int portNumber, std::string macAddress, std::string ipAddress = "");

	Node* node() const;
	int portNumber() const;
	const std::string& macAddress() const;
	const std::string& ipAddress() const;

	void setIpAddress(const std::string& ipAddress);

	void send(const std::vector<std::uint8_t>& rawBytes) const;
	void receive(const std::vector<std::uint8_t>& rawBytes) const;

	void setLink(Link* link);
	Link* link() const;

private:
	Node* node_;
	int portNumber_;
	std::string macAddress_;
	std::string ipAddress_;
	Link* link_;
};

}

#endif