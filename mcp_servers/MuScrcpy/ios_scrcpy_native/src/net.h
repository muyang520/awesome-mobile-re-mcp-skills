#ifndef IOS_SCRCPY_NET_H
#define IOS_SCRCPY_NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET net_sock_t;
#define NET_INVALID_SOCK INVALID_SOCKET
#else
typedef int net_sock_t;
#define NET_INVALID_SOCK (-1)
#endif

bool net_init(void);
void net_cleanup(void);

// Supports both `http://host:port` AND direct zero-iproxy `usbmux://<udid>` (or `usbmux://auto`)!
bool net_parse_url(const char *url, char *out_host, size_t host_cap, int *out_port);
bool net_is_usbmux_host(const char *host);
bool net_load_saved_wifi_profile(char *out_url, size_t url_cap, char *out_token, size_t tok_cap);

// Direct Apple usbmuxd USB connection (macOS/Linux `/var/run/usbmuxd`, Windows `127.0.0.1:27015` — ZERO iproxy!)
net_sock_t net_connect_usbmux(const char *udid_or_empty, int remote_port, int timeout_ms);
net_sock_t net_connect_tcp(const char *host, int port, int timeout_ms, bool low_latency);
void net_close_sock(net_sock_t sock);
void net_shutdown_sock(net_sock_t sock);
bool net_send_all(net_sock_t sock, const void *buf, size_t len);
int net_recv_chunk(net_sock_t sock, void *buf, size_t cap);

// Performs a single HTTP/1.1 GET or POST request (with optional X-Auth-Token and JSON body).
// Caller must free(*out_body) when non-NULL.
bool net_http_request(const char *host,
                      int port,
                      const char *token,
                      const char *method,
                      const char *path,
                      const char *json_body,
                      int timeout_ms,
                      int *out_status,
                      uint8_t **out_body,
                      size_t *out_len);

char *net_json_escape(const char *src);
bool net_json_get_string(const char *json, const char *key, char *out, size_t out_cap);
bool net_json_get_double(const char *json, const char *key, double *out_val);
bool net_json_get_bool(const char *json, const char *key, bool *out_val);

#endif // IOS_SCRCPY_NET_H
