# picow_wireguard6

Opravený IPv6 WireGuard pro Pico W. První commit je původní kód, druhý obsahuje jen nutné změny aby prošel handshake a chodily UDP pakety oběma směry, třetí přidává serverovou část a testovací klíče.

Co bylo špatně:
- v `main.c` zůstávala IPv6 adresa na `wg_netif` ve stavu `TENTATIVE` (předávalo se `NETIF_NO_INDEX`), takže lwIP vracel `ERR_RTE`
- `wg.bind_netif` bylo `NULL` místo `netif_default` a `pcb_mereni` nebylo svázané s `wg_netif`
- `wireguardif.c` používalo pro IPv6 `ip6_addr_netcmp` (ignoruje masku) a u příchozích paketů kontrolovalo `iphdr->dest` místo `iphdr->src`
- `wireguard_random_bytes` v `wireguard-platform.c` mělo nekonečnou smyčku a přepisovalo paměť, `wireguard_tai64n_now` nebralo čas ze SNTP
- v knihovně byla stará kopie `lwipopts.h` a v `lwipopts.h` bylo zapnuté `LWIP_IPV6_FORWARD`

Server (`server/`):
- `server/wg0.conf` a `server/udp_server.py` pro klasický kernelový WireGuard
- `server/wg_udp_server.c` jako userspace IPv6 WireGuard server bez root práv (překlad přes `cc -O2 -Ipi-pico-wireguard-lwip/src -Iserver/lwip_stub server/wg_udp_server.c pi-pico-wireguard-lwip/src/wireguard.c pi-pico-wireguard-lwip/src/crypto.c pi-pico-wireguard-lwip/src/crypto/refc/*.c -o wg_udp_server`)
- testovací klíče v `main.c`, `server/wg0.conf` a `server/server.key` k sobě patří (server pub `XSqRUMJxLgFu9hejbzKzDpjCkibzNaek3Ql6sMRQBXk=`, pico pub `fcmh6Mqg5ccXQ/dtCSOkyvhpQws028bo9jQ1ozgUVyI=`)