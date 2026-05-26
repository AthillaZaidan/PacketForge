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
- Middleboxes: ACL, NAT. (belum diimplementasikan)
- CLI interaktif untuk manajemen topologi + perintah `mac`, `arp`, `ping`, `traceroute`, TCP/UDP commands, dan perintah Layer 7.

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
Tcb> create host H1
Tcb> create switch SW1
Tcb> link H1 SW1:1 10
Tcb> topology
Tcb> save test/topology.json
Tcb> quit
```

## Status Milestone

Status berikut disesuaikan dengan modul yang sudah tersedia di source code:

- [x] Milestone 0: Fondasi simulasi (core class, packet, topology, load/save JSON).
- [x] Milestone 1: Layer 2 (Ethernet, ARP, switch).
- [x] Milestone 2: Layer 3 (IPv4, ICMP, router).
- [x] Milestone 3: Layer 4 (TCP, UDP, socket layer).
- [x] Milestone 4: Layer 7 (MagiSocket, DHCP, DNS, HTTP).
- [x] Milestone 5 (bonus): Topology Visualizer (`visualize` → SVG / DOT).
- [ ] Milestone 5 (bonus lainnya): ACL, NAT, RIPv2, GUI, fragmentation.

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

- Made Branenda Jordhy (13524026) : milestone 4, topology visualizer, resolve revisi spek, lg ngerjain gui (if possible)
- Muhammad Nur Majiid (13524028) : milestone 0, CLI, JSON load/save
- Jason Edward Salim (13524034) : milestone 3
- Athilla Zaidan Zidna Fann (13524068) : milestone 2
