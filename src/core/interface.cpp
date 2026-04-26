#include "core/interface.hpp"

#include "core/link.hpp"
#include "core/node.hpp"

#include <utility>

tcb::Interface::Interface(Node* node, int portNumber, std::string macAddress, std::string ipAddress)
	: node_(node), portNumber_(portNumber), macAddress_(std::move(macAddress)), ipAddress_(std::move(ipAddress)), link_(nullptr) {}

tcb::Node* tcb::Interface::node() const { return node_; }

int tcb::Interface::portNumber() const { return portNumber_; }

const std::string& tcb::Interface::macAddress() const { return macAddress_; }

const std::string& tcb::Interface::ipAddress() const { return ipAddress_; }

void tcb::Interface::setIpAddress(const std::string& ipAddress) { ipAddress_ = ipAddress; }

void tcb::Interface::send(const std::vector<std::uint8_t>& rawBytes) const {
	if (link_ != nullptr) {
		link_->transmit(this, rawBytes);
	}
}

void tcb::Interface::receive(const std::vector<std::uint8_t>& rawBytes) const {
	if (node_ != nullptr) {
		node_->handleReceive(this, rawBytes);
	}
}

void tcb::Interface::setLink(Link* link) { link_ = link; }

tcb::Link* tcb::Interface::link() const { return link_; }