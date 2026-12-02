# picow_wireguard6

Opravený IPv6 WireGuard pro Pico W. První commit je původní kód, druhý obsahuje jen nutné změny aby prošel handshake a chodily UDP pakety oběma směry.

Co bylo špatně:
- v `main.c` zůstávala IPv6 adresa na `wg_netif` ve stavu `TENTATIVE` (předávalo se `NETIF_NO_INDEX`), takže lwIP vracel `ERR_RTE`
- `wg.bind_netif` bylo `NULL` místo `netif_default` a `pcb_mereni` nebylo svázané s `wg_netif`
- `wireguardif.c` používalo pro IPv6 `ip6_addr_netcmp` (ignoruje masku) a u příchozích paketů kontrolovalo `iphdr->dest` místo `iphdr->src`
- `wireguard_random_bytes` v `wireguard-platform.c` mělo nekonečnou smyčku a přepisovalo paměť, `wireguard_tai64n_now` nebralo čas ze SNTP
- v knihovně byla stará kopie `lwipopts.h` a v `lwipopts.h` bylo zapnuté `LWIP_IPV6_FORWARD`