#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/random.h>
#endif

#include "wireguard.h"
#include "crypto.h"

uint32_t wireguard_sys_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)((uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L));
}

void wireguard_random_bytes(void *bytes, size_t size) {
#if defined(__OpenBSD__) || defined(__FreeBSD__) || defined(__APPLE__)
    arc4random_buf(bytes, size);
#else
    uint8_t *out = (uint8_t *)bytes;
    while (size > 0) {
        ssize_t n = getrandom(out, size, 0);
        if (n > 0) {
            out += (size_t)n;
            size -= (size_t)n;
        }
    }
#endif
}

void wireguard_tai64n_now(uint8_t *output) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t sec = 0x400000000000000aULL + (uint64_t)ts.tv_sec;
    uint32_t nsec = (uint32_t)ts.tv_nsec;
    U64TO8_BIG(output + 0, sec);
    U32TO8_BIG(output + 8, nsec);
}

static void print_ts(void) {
    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    printf("[%02d:%02d:%02d] ", tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec);
}

static uint16_t ipv6_upper_checksum(const uint8_t src[16], const uint8_t dst[16], uint8_t next_hdr, const uint8_t *payload, uint16_t len) {
    uint32_t sum = 0;
    for (int i = 0; i < 16; i += 2) {
        sum += (uint32_t)((src[i] << 8) | src[i + 1]);
        sum += (uint32_t)((dst[i] << 8) | dst[i + 1]);
    }
    sum += (uint32_t)len;
    sum += (uint32_t)next_hdr;
    for (uint16_t i = 0; i + 1 < len; i += 2) {
        sum += (uint32_t)((payload[i] << 8) | payload[i + 1]);
    }
    if (len & 1U) {
        sum += (uint32_t)(payload[len - 1] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

static bool send_encrypted_packet(int sock, const struct sockaddr_in6 *peer_addr, struct wireguard_keypair *kp, const uint8_t *plain, size_t plain_len) {
    if (!kp || !kp->valid || !kp->sending_valid) {
        return false;
    }
    if (wireguard_expired(kp->keypair_millis, REJECT_AFTER_TIME) ||
        kp->sending_counter >= REJECT_AFTER_MESSAGES) {
        keypair_destroy(kp);
        return false;
    }
    if (plain_len > 1488) {
        return false;
    }
    size_t padded_len = (plain_len + 15U) & ~15U;
    uint8_t out[16 + 1500 + WIREGUARD_AUTHTAG_LEN];
    memset(out, 0, sizeof(struct message_transport_data) + padded_len + WIREGUARD_AUTHTAG_LEN);
    struct message_transport_data *hdr = (struct message_transport_data *)out;
    hdr->type = MESSAGE_TRANSPORT_DATA;
    hdr->receiver = kp->remote_index;
    U64TO8_LITTLE(hdr->counter, kp->sending_counter);
    if (plain_len > 0) {
        memcpy(hdr->enc_packet, plain, plain_len);
    }
    wireguard_encrypt_packet(hdr->enc_packet, hdr->enc_packet, padded_len, kp);
    size_t wire_len = sizeof(struct message_transport_data) + padded_len + WIREGUARD_AUTHTAG_LEN;
    return sendto(sock, out, wire_len, 0, (const struct sockaddr *)peer_addr, sizeof(*peer_addr)) == (ssize_t)wire_len;
}

static bool send_udp_reply(int sock, const struct sockaddr_in6 *peer_addr, struct wireguard_keypair *kp,
                           const uint8_t src_ip[16], uint16_t src_port,
                           const uint8_t dst_ip[16], uint16_t dst_port,
                           const char *msg) {
    size_t mlen = strlen(msg);
    uint16_t udp_len = (uint16_t)(8 + mlen);
    uint8_t pkt[40 + 8 + 128];
    if (mlen > 128) {
        return false;
    }
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x60;
    pkt[4] = (uint8_t)(udp_len >> 8);
    pkt[5] = (uint8_t)(udp_len & 0xFF);
    pkt[6] = 17;
    pkt[7] = 64;
    memcpy(pkt + 8, src_ip, 16);
    memcpy(pkt + 24, dst_ip, 16);

    uint8_t *udp = pkt + 40;
    udp[0] = (uint8_t)(src_port >> 8);
    udp[1] = (uint8_t)(src_port & 0xFF);
    udp[2] = (uint8_t)(dst_port >> 8);
    udp[3] = (uint8_t)(dst_port & 0xFF);
    udp[4] = (uint8_t)(udp_len >> 8);
    udp[5] = (uint8_t)(udp_len & 0xFF);
    memcpy(udp + 8, msg, mlen);
    uint16_t csum = ipv6_upper_checksum(src_ip, dst_ip, 17, udp, udp_len);
    if (csum == 0) {
        csum = 0xFFFF;
    }
    udp[6] = (uint8_t)(csum >> 8);
    udp[7] = (uint8_t)(csum & 0xFF);

    return send_encrypted_packet(sock, peer_addr, kp, pkt, 40 + udp_len);
}

static int run_genkey(void) {
    uint8_t priv[32], pub[32];
    static const uint8_t basepoint[32] = {9};
    wireguard_random_bytes(priv, sizeof(priv));
    priv[0] &= 248;
    priv[31] = (priv[31] & 127) | 64;
    wireguard_x25519(pub, priv, basepoint);

    char priv_b64[64], pub_b64[64];
    size_t plen = sizeof(priv_b64), qlen = sizeof(pub_b64);
    wireguard_base64_encode(priv, 32, priv_b64, &plen);
    wireguard_base64_encode(pub, 32, pub_b64, &qlen);
    printf("PRIV=%s\nPUB=%s\n", priv_b64, pub_b64);
    crypto_zero(priv, sizeof(priv));
    crypto_zero(priv_b64, sizeof(priv_b64));
    return 0;
}

static bool load_key_file(const char *path, uint8_t key_out[32]) {
    FILE *f = fopen(path, "r");
    if (!f) {
        perror("fopen keyfile");
        return false;
    }
    char line[128];
    bool ok = false;
    if (fgets(line, sizeof(line), f) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' || line[len - 1] == ' ' || line[len - 1] == '\t')) {
            line[--len] = '\0';
        }
        size_t out_len = 32;
        ok = wireguard_base64_decode(line, key_out, &out_len) && out_len == 32;
    }
    fclose(f);
    crypto_zero(line, sizeof(line));
    return ok;
}

static int open_ctrl_socket(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("ctrl socket");
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    strcpy(addr.sun_path, path);
    unlink(path);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 4) < 0) {
        perror("ctrl bind/listen");
        close(fd);
        return -1;
    }
    chmod(path, 0600);
    return fd;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--genkey") == 0) {
        return run_genkey();
    }
    if (argc != 7 && argc != 9) {
        fprintf(stderr, "Usage: %s <bind_ipv6> <wg_port> <server_privkey_file> <peer_pubkey> <peer_inner_ipv6> <inner_udp_port> [punch_ipv6 punch_port]\n", argv[0]);
        return 1;
    }

    const char *bind_ip_str = argv[1];
    uint16_t wg_port = (uint16_t)atoi(argv[2]);
    const char *srv_key_path = argv[3];
    const char *peer_pub_b64 = argv[4];
    const char *peer_inner_str = argv[5];
    uint16_t inner_udp_port = (uint16_t)atoi(argv[6]);

    uint8_t srv_priv[32], peer_pub[32], allowed_src[16], srv_inner_ip[16];
    size_t plen = sizeof(peer_pub);
    if (!load_key_file(srv_key_path, srv_priv) ||
        !wireguard_base64_decode(peer_pub_b64, peer_pub, &plen) || plen != 32 ||
        inet_pton(AF_INET6, peer_inner_str, allowed_src) != 1) {
        crypto_zero(srv_priv, sizeof(srv_priv));
        fprintf(stderr, "Invalid key or IPv6 argument.\n");
        return 1;
    }
    inet_pton(AF_INET6, "fd68:abcd::1", srv_inner_ip);

    wireguard_init();
    struct wireguard_device device;
    memset(&device, 0, sizeof(device));
    bool dev_ok = wireguard_device_init(&device, srv_priv);
    crypto_zero(srv_priv, sizeof(srv_priv));
    if (!dev_ok) {
        fprintf(stderr, "wireguard_device_init failed.\n");
        return 1;
    }

    struct wireguard_peer *peer = peer_alloc(&device);
    if (!peer || !wireguard_peer_init(&device, peer, peer_pub, NULL)) {
        fprintf(stderr, "wireguard_peer_init failed.\n");
        return 1;
    }

    int sock = socket(AF_INET6, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in6 bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin6_family = AF_INET6;
    bind_addr.sin6_port = htons(wg_port);
    if (inet_pton(AF_INET6, bind_ip_str, &bind_addr.sin6_addr) != 1) {
        fprintf(stderr, "Invalid bind_ipv6: %s\n", bind_ip_str);
        return 1;
    }
    if (bind(sock, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        perror("bind");
        return 1;
    }

    int ctrl_fd = open_ctrl_socket("ctrl.sock");

    char srv_pub_b64[64];
    size_t pub_b64_len = sizeof(srv_pub_b64);
    wireguard_base64_encode(device.public_key, 32, srv_pub_b64, &pub_b64_len);
    print_ts();
    printf("WireGuard IPv6 responder listening on [%s]:%u (server pubkey=%s, allowed=%s, udp_port=%u)\n",
           bind_ip_str, wg_port, srv_pub_b64, peer_inner_str, inner_udp_port);
    fflush(stdout);

    bool has_punch = false;
    struct sockaddr_in6 punch_addr;
    memset(&punch_addr, 0, sizeof(punch_addr));
    if (argc == 9) {
        punch_addr.sin6_family = AF_INET6;
        punch_addr.sin6_port = htons((uint16_t)atoi(argv[8]));
        if (inet_pton(AF_INET6, argv[7], &punch_addr.sin6_addr) == 1) {
            has_punch = true;
            uint8_t zero = 0;
            sendto(sock, &zero, 1, 0, (struct sockaddr *)&punch_addr, sizeof(punch_addr));
            print_ts();
            printf("Sent UDP state probe to [%s]:%u\n", argv[7], (unsigned)atoi(argv[8]));
            fflush(stdout);
        }
    }

    bool has_peer_addr = false;
    struct sockaddr_in6 last_peer_addr;
    memset(&last_peer_addr, 0, sizeof(last_peer_addr));
    uint16_t last_peer_inner_port = inner_udp_port;
    uint32_t last_rx_ms = wireguard_sys_now();
    uint32_t last_punch_ms = last_rx_ms;

    uint8_t buf[2048];
    uint8_t plain[2048];

    while (true) {
        struct pollfd fds[2];
        nfds_t nfds = 1;
        fds[0].fd = sock;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        if (ctrl_fd >= 0) {
            fds[1].fd = ctrl_fd;
            fds[1].events = POLLIN;
            fds[1].revents = 0;
            nfds = 2;
        }

        int ready = poll(fds, nfds, 2000);
        if (ready < 0) {
            continue;
        }

        uint32_t now_ms = wireguard_sys_now();
        if (has_punch && (now_ms - last_rx_ms) >= 25000U && (now_ms - last_punch_ms) >= 15000U) {
            uint8_t zero = 0;
            sendto(sock, &zero, 1, 0, (struct sockaddr *)&punch_addr, sizeof(punch_addr));
            last_punch_ms = now_ms;
        }

        if (nfds == 2 && (fds[1].revents & POLLIN)) {
            int cfd = accept(ctrl_fd, NULL, NULL);
            if (cfd >= 0) {
                char cmd[64];
                ssize_t cn = read(cfd, cmd, sizeof(cmd) - 1);
                if (cn > 0) {
                    cmd[cn] = '\0';
                    while (cn > 0 && (cmd[cn - 1] == '\n' || cmd[cn - 1] == '\r')) {
                        cmd[--cn] = '\0';
                    }
                    char resp_buf[160];
                    if (strcmp(cmd, "RESTART") == 0) {
                        if (!has_peer_addr || !peer->curr_keypair.valid) {
                            snprintf(resp_buf, sizeof(resp_buf), "ERR no active WireGuard session\n");
                        } else if (send_udp_reply(sock, &last_peer_addr, &peer->curr_keypair,
                                                  srv_inner_ip, inner_udp_port,
                                                  allowed_src, last_peer_inner_port, "RESTART\n")) {
                            print_ts();
                            printf("TX CMD -> [%s]:%u: RESTART\n", peer_inner_str, last_peer_inner_port);
                            fflush(stdout);
                            snprintf(resp_buf, sizeof(resp_buf), "OK sent RESTART to [%s]:%u via WireGuard\n",
                                     peer_inner_str, last_peer_inner_port);
                        } else {
                            snprintf(resp_buf, sizeof(resp_buf), "ERR WireGuard session expired or not ready\n");
                        }
                    } else if (strcmp(cmd, "STATUS") == 0) {
                        if (has_peer_addr && peer->curr_keypair.valid &&
                            !wireguard_expired(peer->curr_keypair.keypair_millis, REJECT_AFTER_TIME)) {
                            char outer_s[INET6_ADDRSTRLEN];
                            inet_ntop(AF_INET6, &last_peer_addr.sin6_addr, outer_s, sizeof(outer_s));
                            snprintf(resp_buf, sizeof(resp_buf), "UP peer=[%s]:%u inner=[%s]:%u last_rx=%us ago\n",
                                     outer_s, ntohs(last_peer_addr.sin6_port),
                                     peer_inner_str, last_peer_inner_port,
                                     (unsigned)((now_ms - last_rx_ms) / 1000U));
                        } else {
                            snprintf(resp_buf, sizeof(resp_buf), "DOWN waiting for WireGuard handshake\n");
                        }
                    } else {
                        snprintf(resp_buf, sizeof(resp_buf), "ERR unknown command: %s\n", cmd);
                    }
                    ssize_t wr = write(cfd, resp_buf, strlen(resp_buf));
                    (void)wr;
                }
                close(cfd);
            }
        }

        if (!(fds[0].revents & POLLIN)) {
            continue;
        }

        struct sockaddr_in6 from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr *)&from, &from_len);
        if (n <= 0) {
            continue;
        }

        char outer_str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &from.sin6_addr, outer_str, sizeof(outer_str));
        uint16_t outer_port = ntohs(from.sin6_port);

        uint8_t type = wireguard_get_message_type(buf, (size_t)n);
        if (type == MESSAGE_HANDSHAKE_INITIATION) {
            struct message_handshake_initiation *msg = (struct message_handshake_initiation *)buf;
            if (!wireguard_check_mac1(&device, buf, sizeof(*msg) - 2 * WIREGUARD_COOKIE_LEN, msg->mac1)) {
                print_ts();
                printf("DROP initiation bad mac1 from [%s]:%u\n", outer_str, outer_port);
                fflush(stdout);
                continue;
            }
            struct wireguard_peer *p = wireguard_process_initiation_message(&device, msg);
            if (!p) {
                print_ts();
                printf("DROP initiation (bad key/replay/ratelimit) from [%s]:%u\n", outer_str, outer_port);
                fflush(stdout);
                continue;
            }
            struct message_handshake_response resp;
            if (wireguard_create_handshake_response(&device, p, &resp)) {
                wireguard_start_session(p, false);
                last_peer_addr = from;
                has_peer_addr = true;
                last_rx_ms = wireguard_sys_now();
                sendto(sock, &resp, sizeof(resp), 0, (struct sockaddr *)&from, from_len);
                print_ts();
                printf("HANDSHAKE OK with [%s]:%u\n", outer_str, outer_port);
                fflush(stdout);
            }
        } else if (type == MESSAGE_TRANSPORT_DATA) {
            struct message_transport_data *hdr = (struct message_transport_data *)buf;
            struct wireguard_peer *p = peer_lookup_by_receiver(&device, hdr->receiver);
            if (!p) {
                continue;
            }
            struct wireguard_keypair *kp = get_peer_keypair_for_idx(p, hdr->receiver);
            if (!kp) {
                continue;
            }
            if (!kp->receiving_valid ||
                wireguard_expired(kp->keypair_millis, REJECT_AFTER_TIME) ||
                kp->sending_counter >= REJECT_AFTER_MESSAGES) {
                keypair_destroy(kp);
                continue;
            }
            uint64_t nonce = U8TO64_LITTLE(hdr->counter);
            if (nonce >= REJECT_AFTER_MESSAGES) {
                continue;
            }
            size_t enc_len = (size_t)n - sizeof(*hdr);
            if (enc_len < WIREGUARD_AUTHTAG_LEN) {
                continue;
            }
            if (!wireguard_decrypt_packet(plain, hdr->enc_packet, enc_len, nonce, kp)) {
                print_ts();
                printf("DROP transport bad AEAD from [%s]:%u\n", outer_str, outer_port);
                fflush(stdout);
                continue;
            }
            if (!wireguard_check_replay(kp, nonce)) {
                continue;
            }
            keypair_update(p, kp);
            last_peer_addr = from;
            has_peer_addr = true;
            last_rx_ms = wireguard_sys_now();

            size_t plain_len = enc_len - WIREGUARD_AUTHTAG_LEN;
            if (plain_len == 0) {
                print_ts();
                printf("KEEPALIVE from [%s]:%u (counter=%llu)\n", outer_str, outer_port, (unsigned long long)nonce);
                fflush(stdout);
                continue;
            }

            if (plain_len < 40 || (plain[0] >> 4) != 6) {
                continue;
            }

            uint16_t ip6_plen = (uint16_t)((plain[4] << 8) | plain[5]);
            uint8_t nexth = plain[6];
            const uint8_t *src6 = plain + 8;
            const uint8_t *dst6 = plain + 24;
            if (40U + ip6_plen > plain_len || memcmp(src6, allowed_src, 16) != 0) {
                print_ts();
                printf("DROP inner IPv6 packet (bad len/src)\n");
                fflush(stdout);
                continue;
            }

            memcpy(srv_inner_ip, dst6, 16);

            char src_str[INET6_ADDRSTRLEN], dst_str[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, src6, src_str, sizeof(src_str));
            inet_ntop(AF_INET6, dst6, dst_str, sizeof(dst_str));

            if (nexth == 17 && ip6_plen >= 8) {
                const uint8_t *udp = plain + 40;
                uint16_t sport = (uint16_t)((udp[0] << 8) | udp[1]);
                uint16_t dport = (uint16_t)((udp[2] << 8) | udp[3]);
                uint16_t ulen = (uint16_t)((udp[4] << 8) | udp[5]);
                if (ulen < 8 || ulen > ip6_plen) {
                    continue;
                }
                bool csum_ok = !(udp[6] == 0 && udp[7] == 0) &&
                               ipv6_upper_checksum(src6, dst6, 17, udp, ulen) == 0;
                if (!csum_ok) {
                    print_ts();
                    printf("DROP inner UDP bad checksum [%s]:%u -> [%s]:%u\n", src_str, sport, dst_str, dport);
                    fflush(stdout);
                    continue;
                }
                last_peer_inner_port = sport;
                size_t data_len = ulen - 8;
                char msg[512];
                size_t copy_len = data_len < sizeof(msg) - 1 ? data_len : sizeof(msg) - 1;
                memcpy(msg, udp + 8, copy_len);
                msg[copy_len] = '\0';
                while (copy_len > 0 && (msg[copy_len - 1] == '\n' || msg[copy_len - 1] == '\r')) {
                    msg[--copy_len] = '\0';
                }
                print_ts();
                printf("RX UDP [%s]:%u -> [%s]:%u (csum=ok, %zuB): %s\n",
                       src_str, sport, dst_str, dport, data_len, msg);
                fflush(stdout);
                if (dport == inner_udp_port && strcmp(msg, "RESTARTING") != 0) {
                    send_udp_reply(sock, &from, &p->curr_keypair, dst6, dport, src6, sport, "ACK\n");
                }
            } else {
                print_ts();
                printf("RX IPv6 nexth=%u [%s] -> [%s] plen=%u\n", nexth, src_str, dst_str, ip6_plen);
                fflush(stdout);
            }
        }
    }
}
