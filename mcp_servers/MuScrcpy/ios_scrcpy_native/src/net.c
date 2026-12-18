#include "net.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#endif

bool net_init(void) {
#ifdef _WIN32
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
#else
    signal(SIGPIPE, SIG_IGN);
    return true;
#endif
}

void net_cleanup(void) {
#ifdef _WIN32
    WSACleanup();
#endif
}

bool net_is_usbmux_host(const char *host) {
    return host && strncmp(host, "usbmux:", 7) == 0;
}

bool net_parse_url(const char *url, char *out_host, size_t host_cap, int *out_port) {
    if (!url || !out_host || host_cap < 12 || !out_port) return false;
    if (strncmp(url, "usbmux://", 9) == 0) {
        const char *udid = url + 9;
        snprintf(out_host, host_cap, "usbmux:%s", udid);
        *out_port = 8099;
        return true;
    }
    const char *p = url;
    if (strncmp(p, "http://", 7) == 0) {
        p += 7;
    } else if (strncmp(p, "https://", 8) == 0) {
        p += 8;
    }
    const char *slash = strchr(p, '/');
    size_t auth_len = slash ? (size_t)(slash - p) : strlen(p);
    if (auth_len == 0 || auth_len >= host_cap) return false;

    const char *colon = NULL;
    for (size_t i = 0; i < auth_len; i++) {
        if (p[i] == ':') {
            colon = p + i;
            break;
        }
    }
    if (colon) {
        size_t hlen = (size_t)(colon - p);
        if (hlen == 0 || hlen >= host_cap) return false;
        memcpy(out_host, p, hlen);
        out_host[hlen] = '\0';
        int port = atoi(colon + 1);
        *out_port = (port > 0 && port <= 65535) ? port : 8099;
    } else {
        memcpy(out_host, p, auth_len);
        out_host[auth_len] = '\0';
        *out_port = 8099;
    }
    return true;
}

bool net_load_saved_wifi_profile(char *out_url, size_t url_cap, char *out_token, size_t tok_cap) {
    const char *home = getenv("HOME");
#ifdef _WIN32
    if (!home || !home[0]) home = getenv("USERPROFILE");
#endif
    if (!home || !home[0]) return false;

    char path[1024];
#ifdef _WIN32
    snprintf(path, sizeof(path), "%s\\.ios_re_wifi.json", home);
#else
    snprintf(path, sizeof(path), "%s/.ios_re_wifi.json", home);
#endif
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';

    bool ok_url = net_json_get_string(buf, "agent_url", out_url, url_cap);
    bool ok_tok = net_json_get_string(buf, "token", out_token, tok_cap);
    return ok_url && ok_tok && out_url[0] != '\0' && out_token[0] != '\0';
}

static void set_sock_timeouts(net_sock_t sock, int timeout_ms) {
#ifdef _WIN32
    DWORD tv = (DWORD)(timeout_ms > 0 ? timeout_ms : 5000);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv;
    int ms = timeout_ms > 0 ? timeout_ms : 5000;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

static bool recv_exact_raw(net_sock_t sock, uint8_t *dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = net_recv_chunk(sock, dst + got, len - got);
        if (n <= 0) return false;
        got += (size_t)n;
    }
    return true;
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static net_sock_t open_usbmux_daemon_sock(int timeout_ms) {
#ifdef _WIN32
    return net_connect_tcp("127.0.0.1", 27015, timeout_ms, false);
#else
    net_sock_t sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock == NET_INVALID_SOCK) return NET_INVALID_SOCK;
    int one = 1;
#ifdef SO_NOSIGPIPE
    setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    set_sock_timeouts(sock, timeout_ms);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "/var/run/usbmuxd");
    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        net_close_sock(sock);
        return NET_INVALID_SOCK;
    }
    return sock;
#endif
}

static bool usbmux_exchange_plist(net_sock_t sock, const char *xml, uint32_t tag, char **out_xml) {
    size_t xlen = strlen(xml);
    uint8_t hdr[16];
    write_le32(hdr + 0, (uint32_t)(16 + xlen));
    write_le32(hdr + 4, 1); // plist protocol
    write_le32(hdr + 8, 8); // plist message
    write_le32(hdr + 12, tag);
    if (!net_send_all(sock, hdr, 16) || !net_send_all(sock, xml, xlen)) return false;

    uint8_t rhdr[16];
    if (!recv_exact_raw(sock, rhdr, 16)) return false;
    uint32_t total = read_le32(rhdr);
    if (total < 16 || total > 2 * 1024 * 1024) return false;
    size_t blen = (size_t)(total - 16);
    char *body = (char *)malloc(blen + 1);
    if (!body) return false;
    if (!recv_exact_raw(sock, (uint8_t *)body, blen)) {
        free(body);
        return false;
    }
    body[blen] = '\0';
    *out_xml = body;
    return true;
}

static int parse_usbmux_device_id(const char *xml, const char *want_udid) {
    if (!xml) return -1;
    bool any = (!want_udid || !want_udid[0] || strcmp(want_udid, "auto") == 0);
    const char *p = xml;
    while ((p = strstr(p, "<key>DeviceID</key>")) != NULL) {
        const char *int_open = strstr(p, "<integer>");
        if (!int_open) break;
        int dev_id = atoi(int_open + 9);
        const char *next_dev = strstr(int_open, "<key>DeviceID</key>");
        const char *conn_usb = strstr(p, "<string>USB</string>");
        bool is_usb = (conn_usb != NULL && (!next_dev || conn_usb < next_dev));
        if (is_usb) {
            if (any) return dev_id;
            const char *ser_key = strstr(p, "<key>SerialNumber</key>");
            if (ser_key && (!next_dev || ser_key < next_dev)) {
                const char *s_open = strstr(ser_key, "<string>");
                if (s_open && (!next_dev || s_open < next_dev)) {
                    s_open += 8;
                    const char *s_close = strstr(s_open, "</string>");
                    if (s_close) {
                        size_t slen = (size_t)(s_close - s_open);
                        if (slen == strlen(want_udid) && strncmp(s_open, want_udid, slen) == 0) {
                            return dev_id;
                        }
                    }
                }
            }
        }
        p = int_open + 9;
    }
    return -1;
}

net_sock_t net_connect_usbmux(const char *udid_or_empty, int remote_port, int timeout_ms) {
    // Step 1: ListDevices to resolve DeviceID
    net_sock_t ls_sock = open_usbmux_daemon_sock(timeout_ms);
    if (ls_sock == NET_INVALID_SOCK) return NET_INVALID_SOCK;
    static const char *kListXml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
        "<plist version=\"1.0\"><dict>"
        "<key>MessageType</key><string>ListDevices</string>"
        "<key>ClientVersionString</key><string>ios-scrcpy</string>"
        "<key>ProgName</key><string>ios-scrcpy</string>"
        "<key>kLibUSBMuxVersion</key><integer>3</integer>"
        "</dict></plist>";
    char *list_resp = NULL;
    bool ok_list = usbmux_exchange_plist(ls_sock, kListXml, 1, &list_resp);
    net_close_sock(ls_sock);
    if (!ok_list || !list_resp) {
        free(list_resp);
        return NET_INVALID_SOCK;
    }
    int dev_id = parse_usbmux_device_id(list_resp, udid_or_empty);
    free(list_resp);
    if (dev_id < 0) return NET_INVALID_SOCK;

    // Step 2: Connect straight to remote_port (network byte order)
    net_sock_t sock = open_usbmux_daemon_sock(timeout_ms);
    if (sock == NET_INVALID_SOCK) return NET_INVALID_SOCK;
    uint16_t port_be = htons((uint16_t)remote_port);
    char conn_xml[512];
    snprintf(conn_xml, sizeof(conn_xml),
             "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
             "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
             "<plist version=\"1.0\"><dict>"
             "<key>MessageType</key><string>Connect</string>"
             "<key>ClientVersionString</key><string>ios-scrcpy</string>"
             "<key>ProgName</key><string>ios-scrcpy</string>"
             "<key>kLibUSBMuxVersion</key><integer>3</integer>"
             "<key>DeviceID</key><integer>%d</integer>"
             "<key>PortNumber</key><integer>%u</integer>"
             "</dict></plist>",
             dev_id, (unsigned int)port_be);
    char *conn_resp = NULL;
    bool ok_conn = usbmux_exchange_plist(sock, conn_xml, 2, &conn_resp);
    bool zero_rc = (ok_conn && conn_resp && strstr(conn_resp, "<key>Number</key>") && strstr(conn_resp, "<integer>0</integer>"));
    free(conn_resp);
    if (!zero_rc) {
        net_close_sock(sock);
        return NET_INVALID_SOCK;
    }
    int rcv_buf = 524288;
    setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (const char *)&rcv_buf, sizeof(rcv_buf));
    return sock;
}

net_sock_t net_connect_tcp(const char *host, int port, int timeout_ms, bool low_latency) {
    if (net_is_usbmux_host(host)) {
        return net_connect_usbmux(host + 7, port > 0 ? port : 8099, timeout_ms);
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return NET_INVALID_SOCK;
    }

    net_sock_t sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock == NET_INVALID_SOCK) {
        freeaddrinfo(res);
        return NET_INVALID_SOCK;
    }

    int one = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
#ifdef SO_NOSIGPIPE
    setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof(one));
#endif
    if (low_latency) {
        int rcv_buf = 524288;
        setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (const char *)&rcv_buf, sizeof(rcv_buf));
    }
    set_sock_timeouts(sock, timeout_ms);

    if (connect(sock, res->ai_addr, (int)res->ai_addrlen) != 0) {
        freeaddrinfo(res);
        net_close_sock(sock);
        return NET_INVALID_SOCK;
    }
    freeaddrinfo(res);
    return sock;
}

void net_shutdown_sock(net_sock_t sock) {
    if (sock == NET_INVALID_SOCK) return;
#ifdef _WIN32
    shutdown(sock, SD_BOTH);
#else
    shutdown(sock, SHUT_RDWR);
#endif
}

void net_close_sock(net_sock_t sock) {
    if (sock == NET_INVALID_SOCK) return;
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
}

bool net_send_all(net_sock_t sock, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
#ifdef _WIN32
        int n = send(sock, (const char *)(p + sent), (int)(len - sent), 0);
#else
        ssize_t n = send(sock, p + sent, len - sent, 0);
#endif
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

int net_recv_chunk(net_sock_t sock, void *buf, size_t cap) {
#ifdef _WIN32
    return recv(sock, (char *)buf, (int)cap, 0);
#else
    return (int)recv(sock, buf, cap, 0);
#endif
}

bool net_http_request(const char *host,
                      int port,
                      const char *token,
                      const char *method,
                      const char *path,
                      const char *json_body,
                      int timeout_ms,
                      int *out_status,
                      uint8_t **out_body,
                      size_t *out_len) {
    if (out_status) *out_status = 0;
    if (out_body) *out_body = NULL;
    if (out_len) *out_len = 0;

    net_sock_t sock = net_connect_tcp(host, port, timeout_ms, false);
    if (sock == NET_INVALID_SOCK) return false;

    const char *http_host = net_is_usbmux_host(host) ? "127.0.0.1" : host;
    bool use_tok = (token && token[0] && !net_is_usbmux_host(host));

    size_t body_len = json_body ? strlen(json_body) : 0;
    size_t req_cap = 512 + strlen(path) + (use_tok ? strlen(token) : 0) + body_len;
    char *req = (char *)malloc(req_cap);
    if (!req) {
        net_close_sock(sock);
        return false;
    }

    int n = 0;
    if (json_body) {
        n = snprintf(req, req_cap,
                     "%s %s HTTP/1.1\r\n"
                     "Host: %s:%d\r\n"
                     "%s%s%s"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n\r\n",
                     method, path, http_host, port,
                     use_tok ? "X-Auth-Token: " : "",
                     use_tok ? token : "",
                     use_tok ? "\r\n" : "",
                     body_len);
    } else {
        n = snprintf(req, req_cap,
                     "%s %s HTTP/1.1\r\n"
                     "Host: %s:%d\r\n"
                     "%s%s%s"
                     "Connection: close\r\n\r\n",
                     method, path, http_host, port,
                     use_tok ? "X-Auth-Token: " : "",
                     use_tok ? token : "",
                     use_tok ? "\r\n" : "");
    }

    bool ok = (n > 0) && net_send_all(sock, req, (size_t)n);
    if (ok && body_len > 0) {
        ok = net_send_all(sock, json_body, body_len);
    }
    free(req);
    if (!ok) {
        net_close_sock(sock);
        return false;
    }

    size_t cap = 8192;
    size_t total = 0;
    uint8_t *raw = (uint8_t *)malloc(cap);
    if (!raw) {
        net_close_sock(sock);
        return false;
    }
    const size_t max_resp = 16 * 1024 * 1024;
    for (;;) {
        if (total + 4096 > cap) {
            if (cap >= max_resp) break;
            size_t ncap = cap * 2;
            if (ncap > max_resp) ncap = max_resp;
            uint8_t *tmp = (uint8_t *)realloc(raw, ncap);
            if (!tmp) {
                free(raw);
                net_close_sock(sock);
                return false;
            }
            raw = tmp;
            cap = ncap;
        }
        int r = net_recv_chunk(sock, raw + total, cap - total);
        if (r <= 0) break;
        total += (size_t)r;
    }
    net_close_sock(sock);

    size_t hdr_end = 0;
    bool found = false;
    for (size_t i = 0; i + 3 < total; i++) {
        if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            hdr_end = i;
            found = true;
            break;
        }
    }
    if (!found) {
        free(raw);
        return false;
    }

    int status = 0;
    const char *sp = (const char *)memchr(raw, ' ', hdr_end);
    if (sp) status = atoi(sp + 1);
    if (out_status) *out_status = status;

    size_t bstart = hdr_end + 4;
    size_t blen = (total > bstart) ? (total - bstart) : 0;
    if (out_body) {
        uint8_t *body = (uint8_t *)malloc(blen + 1);
        if (!body) {
            free(raw);
            return false;
        }
        if (blen > 0) memcpy(body, raw + bstart, blen);
        body[blen] = '\0';
        *out_body = body;
    }
    if (out_len) *out_len = blen;
    free(raw);
    return status > 0;
}

char *net_json_escape(const char *src) {
    if (!src) {
        char *empty = (char *)malloc(1);
        if (empty) empty[0] = '\0';
        return empty;
    }
    size_t len = strlen(src);
    char *dst = (char *)malloc(len * 6 + 1);
    if (!dst) return NULL;
    size_t j = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)src[i];
        switch (c) {
            case '\"': dst[j++] = '\\'; dst[j++] = '\"'; break;
            case '\\': dst[j++] = '\\'; dst[j++] = '\\'; break;
            case '\b': dst[j++] = '\\'; dst[j++] = 'b'; break;
            case '\f': dst[j++] = '\\'; dst[j++] = 'f'; break;
            case '\n': dst[j++] = '\\'; dst[j++] = 'n'; break;
            case '\r': dst[j++] = '\\'; dst[j++] = 'r'; break;
            case '\t': dst[j++] = '\\'; dst[j++] = 't'; break;
            default:
                if (c < 0x20) {
                    j += (size_t)snprintf(dst + j, 7, "\\u%04x", (unsigned int)c);
                } else {
                    dst[j++] = (char)c;
                }
                break;
        }
    }
    dst[j] = '\0';
    return dst;
}

static const char *find_json_key_value(const char *json, const char *key) {
    if (!json || !key) return NULL;
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    const char *p = json;
    while ((p = strstr(p, needle)) != NULL) {
        const char *q = p + strlen(needle);
        while (*q && isspace((unsigned char)*q)) q++;
        if (*q == ':') {
            q++;
            while (*q && isspace((unsigned char)*q)) q++;
            return q;
        }
        p += strlen(needle);
    }
    return NULL;
}

bool net_json_get_string(const char *json, const char *key, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return false;
    out[0] = '\0';
    const char *v = find_json_key_value(json, key);
    if (!v || *v != '\"') return false;
    v++;
    size_t j = 0;
    while (*v && *v != '\"' && j + 1 < out_cap) {
        if (*v == '\\' && v[1]) {
            v++;
            if (*v == 'n') out[j++] = '\n';
            else if (*v == 'r') out[j++] = '\r';
            else if (*v == 't') out[j++] = '\t';
            else out[j++] = *v;
            v++;
        } else {
            out[j++] = *v++;
        }
    }
    out[j] = '\0';
    return true;
}

bool net_json_get_double(const char *json, const char *key, double *out_val) {
    if (!out_val) return false;
    const char *v = find_json_key_value(json, key);
    if (!v) return false;
    char *end = NULL;
    double val = strtod(v, &end);
    if (end == v) return false;
    *out_val = val;
    return true;
}

bool net_json_get_bool(const char *json, const char *key, bool *out_val) {
    if (!out_val) return false;
    const char *v = find_json_key_value(json, key);
    if (!v) return false;
    if (strncmp(v, "true", 4) == 0 || *v == '1') {
        *out_val = true;
        return true;
    }
    if (strncmp(v, "false", 5) == 0 || *v == '0') {
        *out_val = false;
        return true;
    }
    return false;
}
