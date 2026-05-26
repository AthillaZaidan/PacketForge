# TCB System - OSI Layer Network Simulator

Simulator jaringan berbasis C++ untuk memodelkan komunikasi antar node pada beberapa layer OSI.
Project ini menyediakan CLI interaktif untuk membuat topologi, menghubungkan perangkat, serta simpan/muat konfigurasi JSON.

## Gambaran Project

Komponen utama yang ada di repository:

- Core: node, interface, link, packet, topology. (completed)
- Layer 2: Ethernet frame, ARP, switch MAC table, VLAN. (completed)
- Layer 3: IPv4, ICMP, router (longest prefix match). (completed)
- Layer 4: TCP state machine, UDP, transport manager. (completed)
- Layer 7: MagiSocket wrapper API, DHCP (DORA), DNS, HTTP. (completed)
- Middleboxes: ACL (firewall), NAT/PAT (mapping table). (completed)
- Dynamic routing: RIPv2 (enable/disable/update/show). (completed)
- Topology Visualizer: SVG dan DOT export (`visualize`). (completed)
- CLI interaktif: topologi, `mac`, `arp`, `ping`, `traceroute`, TCP/UDP, L7 (HTTP/DNS/DHCP), bonus (`acl`, `nat`, `rip`, `visualize`).

## Prasyarat

- OS: Linux (direkomendasikan).
- Compiler: g++ dengan dukungan C++17.
- Build tool: make.

Contoh instalasi dependency di Ubuntu/Debian:

```bash
sudo apt update
sudo apt install -y build-essential make
```

## Cara Build dan Run

Di root project:

```bash
make build
make run
```

Target binary akan berada di:

```text
build/tcb_system
```

Untuk membersihkan hasil build:

```bash
make clean
```

## CLI Commands

Setelah `make run`, program akan masuk ke prompt:

```text
Tcb>
```

Contoh sesi singkat:

```text
Tcb> create host H1 ip=192.168.1.10/24 gw=192.168.1.1
Tcb> create switch SW1 ports=8
Tcb> link H1 SW1:1 10
Tcb> topology
Tcb> save test/topology.json
Tcb> quit
```

### Referensi command utama

| Perintah | Keterangan |
|---|---|
| `create <type> <name> [key=value ...]` | Buat node (`host`, `switch`, `router`). Args opsional: `ip=`, `gw=`, `ports=`. |
| `link <a> <b> [delay_ms]` | Sambungkan dua interface. |
| `unlink <a> <b>` | Putus link (memicu RIP update bila aktif). |
| `save [file]` / `load [file]` | Simpan / muat topologi ke JSON. |
| `topology` | List node + link. |
| `visualize [file.svg\|.dot]` | Export graf topologi. |
| `<host> ping/traceroute <ip>` | ICMP echo / hop-by-hop. |
| `<host> tcp_listen/tcp_connect/tcp_send/tcp_close/tcp_buffer` | Socket TCP. |
| `<host> udp_listen/udp_send` | Datagram UDP. |
| `<host> http_server start/stop [docroot]` / `http_get <url>` | HTTP server/client. |
| `<host> dhcp_server start <start> <end> [mask] [gw]` / `dhcp_discover` | DORA. |
| `<host> dns_server start/stop` / `dns_add <name> <ip>` / `dns_resolve <server> <name>` | DNS. |
| `<router> route/arp` | Inspeksi routing & ARP cache. |
| `<router> acl add/del/show/clear ...` | Firewall ACL. |
| `<router> nat enable/disable/static/pool/show` | NAT/PAT. |
| `<router> rip enable/disable/update/show` | RIPv2. |
| `<switch> mac` | MAC table switch. |

## Status Milestone

Status berikut disesuaikan dengan modul yang sudah tersedia di source code:

- [x] Milestone 0: Fondasi simulasi (core class, packet, topology, load/save JSON).
- [x] Milestone 1: Layer 2 (Ethernet, ARP, switch).
- [x] Milestone 2: Layer 3 (IPv4, ICMP, router).
- [x] Milestone 3: Layer 4 (TCP, UDP, socket layer).
- [x] Milestone 4: Layer 7 (MagiSocket, DHCP, DNS, HTTP).
- [x] Bonus: Topology Visualizer (SVG + DOT).
- [x] Bonus: ACL Firewall (router-level deny/permit).
- [x] Bonus: NAT/PAT (static mapping + pool + enable/disable).
- [x] Bonus: Dynamic Routing RIPv2 (enable, manual update, show).
- [ ] Bonus belum: GUI/Web Dashboard, IP Fragmentation, Async/Concurrent Engine.

## Struktur Direktori Singkat

```text
include/        # Header files per layer
src/            # Implementasi source per layer
test/           # Topologi dan data test JSON
build/          # Output binary/object hasil kompilasi
Makefile        # Script build dan run utama
```

## Pembagian Tugas

Silakan sesuaikan sesuai kontribusi final tim:

- Made Branenda Jordhy (13524026) : milestone 4, topology visualizer, resolve revisi spek
- Muhammad Nur Majiid (13524028) : milestone 0, CLI, JSON load/save
- Jason Edward Salim (13524034) : milestone 3
- Athilla Zaidan Zidna Fann (13524068) : milestone 2
