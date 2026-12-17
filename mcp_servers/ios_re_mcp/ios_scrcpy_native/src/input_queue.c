#include "input_queue.h"
#include "net.h"

#define SDL_MAIN_HANDLED
#include <SDL.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct InputJob {
    char path[32];
    char *body;
    char *sync_json;
    char *touch_line;
    bool is_auto_type;
    bool pull_clipboard_after;
    char *raw_text;
    struct InputJob *next;
} InputJob;

struct InputQueue {
    char host[256];
    int port;
    char token[128];
    char sync_host[128];
    int sync_port;
    bool has_sync_hub;
    net_sock_t touch_sock;
    bool touch_ready;
    bool touch_unsupported;
    SDL_mutex *mutex;
    SDL_cond *cond;
    SDL_Thread *worker;
    bool stop;
    InputJob *head;
    InputJob *tail;
};

static void free_job(InputJob *j) {
    if (!j) return;
    free(j->body);
    free(j->sync_json);
    free(j->touch_line);
    free(j->raw_text);
    free(j);
}

static bool touch_stream_connect(InputQueue *q) {
    if (q->touch_unsupported) return false;
    if (q->touch_sock != NET_INVALID_SOCK) {
        net_close_sock(q->touch_sock);
        q->touch_sock = NET_INVALID_SOCK;
    }
    q->touch_ready = false;
    net_sock_t s = net_connect_tcp(q->host, q->port, 2500, true);
    if (s == NET_INVALID_SOCK) return false;

    char req[512];
    int rlen = 0;
    if (q->token[0]) {
        rlen = snprintf(req, sizeof(req),
            "GET /stream/touch HTTP/1.1\r\nHost: %s:%d\r\nX-Auth-Token: %s\r\nConnection: close\r\n\r\n",
            q->host, q->port, q->token);
    } else {
        rlen = snprintf(req, sizeof(req),
            "GET /stream/touch HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n",
            q->host, q->port);
    }
    if (rlen <= 0 || !net_send_all(s, req, (size_t)rlen)) {
        net_close_sock(s);
        return false;
    }
    char hdr[1024];
    size_t got = 0;
    while (got + 1 < sizeof(hdr)) {
        int n = net_recv_chunk(s, hdr + got, sizeof(hdr) - 1 - got);
        if (n <= 0) break;
        got += (size_t)n;
        hdr[got] = '\0';
        if (strstr(hdr, "\r\n\r\n")) break;
    }
    int st = 0;
    if (got > 12) sscanf(hdr, "HTTP/%*s %d", &st);
    if (st == 404) {
        q->touch_unsupported = true;
        net_close_sock(s);
        return false;
    }
    if (st != 200) {
        net_close_sock(s);
        return false;
    }
    q->touch_sock = s;
    q->touch_ready = true;
    return true;
}

static void touch_stream_write(InputQueue *q, const char *line) {
    if (!line || q->touch_unsupported) return;
    if (q->touch_sock == NET_INVALID_SOCK && !touch_stream_connect(q)) return;
    size_t len = strlen(line);
    if (!net_send_all(q->touch_sock, line, len)) {
        net_close_sock(q->touch_sock);
        q->touch_sock = NET_INVALID_SOCK;
        q->touch_ready = false;
        if (touch_stream_connect(q)) {
            net_send_all(q->touch_sock, line, len);
        }
    }
}

static int worker_fn(void *userdata) {
    InputQueue *q = (InputQueue *)userdata;
    (void)touch_stream_connect(q);
    for (;;) {
        SDL_LockMutex(q->mutex);
        while (!q->stop && !q->head) {
            SDL_CondWaitTimeout(q->cond, q->mutex, 18000);
            if (!q->stop && !q->head && q->touch_ready && q->touch_sock != NET_INVALID_SOCK) {
                SDL_UnlockMutex(q->mutex);
                touch_stream_write(q, "{\"t\":\"p\"}\n");
                SDL_LockMutex(q->mutex);
            }
        }
        if (q->stop) {
            SDL_UnlockMutex(q->mutex);
            break;
        }
        InputJob *job = q->head;
        q->head = job->next;
        if (!q->head) q->tail = NULL;
        SDL_UnlockMutex(q->mutex);

        if (job->touch_line) {
            touch_stream_write(q, job->touch_line);
            free_job(job);
            continue;
        }

        char *payload = job->body;
        char *sync_payload = job->sync_json;
        if (job->is_auto_type && job->raw_text) {
            char *esc = net_json_escape(job->raw_text);
            if (esc) {
                size_t cap = strlen(esc) + 96;
                payload = (char *)malloc(cap);
                if (payload) snprintf(payload, cap, "{\"text\":\"%s\",\"method\":\"auto\"}", esc);
                if (q->has_sync_hub) {
                    sync_payload = (char *)malloc(cap + 32);
                    if (sync_payload) snprintf(sync_payload, cap + 32, "{\"action\":\"type\",\"text\":\"%s\",\"method\":\"auto\"}", esc);
                }
                free(esc);
            }
        }
        if (payload) {
            int st = 0;
            uint8_t *resp = NULL;
            net_http_request(q->host, q->port, q->token, "POST", job->path, payload, 5000, &st, &resp, NULL);
            free(resp);
            if (payload != job->body) free(payload);
        }
        if (q->has_sync_hub && sync_payload) {
            int st = 0;
            uint8_t *resp = NULL;
            net_http_request(q->sync_host, q->sync_port, "", "POST", "/event", sync_payload, 1200, &st, &resp, NULL);
            free(resp);
            if (sync_payload != job->sync_json) free(sync_payload);
        }
        if (job->pull_clipboard_after) {
            SDL_Delay(140);
            int st = 0;
            uint8_t *cb_body = NULL;
            if (net_http_request(q->host, q->port, q->token, "GET", "/clipboard", NULL, 2500, &st, &cb_body, NULL) && st == 200 && cb_body) {
                char *clip = (char *)malloc(16384);
                if (clip) {
                    if (net_json_get_string((const char *)cb_body, "text", clip, 16384) && clip[0]) {
                        SDL_SetClipboardText(clip);
                    }
                    free(clip);
                }
            }
            free(cb_body);
        }
        free_job(job);
    }
    return 0;
}

InputQueue *input_queue_create(const char *host, int port, const char *token, const char *sync_hub_url) {
    InputQueue *q = (InputQueue *)calloc(1, sizeof(InputQueue));
    if (!q) return NULL;
    snprintf(q->host, sizeof(q->host), "%s", host ? host : "127.0.0.1");
    q->port = port > 0 ? port : 8099;
    snprintf(q->token, sizeof(q->token), "%s", token ? token : "");
    if (sync_hub_url && sync_hub_url[0]) {
        if (net_parse_url(sync_hub_url, q->sync_host, sizeof(q->sync_host), &q->sync_port)) {
            q->has_sync_hub = true;
        }
    }
    q->touch_sock = NET_INVALID_SOCK;
    q->mutex = SDL_CreateMutex();
    q->cond = SDL_CreateCond();
    q->worker = SDL_CreateThread(worker_fn, "ios_scrcpy_input", q);
    return q;
}

void input_queue_destroy(InputQueue *q) {
    if (!q) return;
    SDL_LockMutex(q->mutex);
    q->stop = true;
    SDL_CondSignal(q->cond);
    SDL_UnlockMutex(q->mutex);
    if (q->worker) SDL_WaitThread(q->worker, NULL);
    if (q->touch_sock != NET_INVALID_SOCK) {
        net_close_sock(q->touch_sock);
        q->touch_sock = NET_INVALID_SOCK;
    }
    InputJob *cur = q->head;
    while (cur) {
        InputJob *nxt = cur->next;
        free_job(cur);
        cur = nxt;
    }
    SDL_DestroyCond(q->cond);
    SDL_DestroyMutex(q->mutex);
    free(q);
}

static void enqueue_raw(InputQueue *q, const char *path, char *body_owned, char *sync_owned, bool pull_cb) {
    if (!q || !path || !body_owned) {
        free(body_owned);
        free(sync_owned);
        return;
    }
    InputJob *job = (InputJob *)calloc(1, sizeof(InputJob));
    if (!job) {
        free(body_owned);
        free(sync_owned);
        return;
    }
    snprintf(job->path, sizeof(job->path), "%s", path);
    job->body = body_owned;
    job->sync_json = sync_owned;
    job->pull_clipboard_after = pull_cb;

    SDL_LockMutex(q->mutex);
    if (q->tail) {
        q->tail->next = job;
        q->tail = job;
    } else {
        q->head = q->tail = job;
    }
    SDL_CondSignal(q->cond);
    SDL_UnlockMutex(q->mutex);
}

void input_queue_tap(InputQueue *q, double x, double y, double nx, double ny, double duration) {
    char *body = (char *)malloc(128);
    if (!body) return;
    snprintf(body, 128, "{\"x\":%.1f,\"y\":%.1f,\"duration\":%.3f}", x, y, duration);
    char *sync = NULL;
    if (q && q->has_sync_hub) {
        sync = (char *)malloc(160);
        if (sync) snprintf(sync, 160, "{\"action\":\"tap\",\"nx\":%.4f,\"ny\":%.4f,\"duration\":%.3f}", nx, ny, duration);
    }
    enqueue_raw(q, "/tap", body, sync, false);
}

void input_queue_swipe(InputQueue *q, double x1, double y1, double x2, double y2,
                       double nx1, double ny1, double nx2, double ny2, double duration, int steps) {
    char *body = (char *)malloc(192);
    if (!body) return;
    snprintf(body, 192, "{\"x1\":%.1f,\"y1\":%.1f,\"x2\":%.1f,\"y2\":%.1f,\"duration\":%.3f,\"steps\":%d}",
             x1, y1, x2, y2, duration, steps);
    char *sync = NULL;
    if (q && q->has_sync_hub) {
        sync = (char *)malloc(224);
        if (sync) snprintf(sync, 224, "{\"action\":\"swipe\",\"nx1\":%.4f,\"ny1\":%.4f,\"nx2\":%.4f,\"ny2\":%.4f,\"duration\":%.3f,\"steps\":%d}",
                           nx1, ny1, nx2, ny2, duration, steps);
    }
    enqueue_raw(q, "/swipe", body, sync, false);
}

void input_queue_press(InputQueue *q, const char *hw_key) {
    if (!hw_key) return;
    char *esc = net_json_escape(hw_key);
    if (!esc) return;
    size_t cap = strlen(esc) + 48;
    char *body = (char *)malloc(cap);
    if (body) snprintf(body, cap, "{\"key\":\"%s\"}", esc);
    char *sync = NULL;
    if (q && q->has_sync_hub) {
        sync = (char *)malloc(cap + 24);
        if (sync) snprintf(sync, cap + 24, "{\"action\":\"press\",\"key\":\"%s\"}", esc);
    }
    free(esc);
    enqueue_raw(q, "/press", body, sync, false);
}

void input_queue_key(InputQueue *q, const char *key_name, const char *mod1, const char *mod2) {
    if (!key_name) return;
    char *esc = net_json_escape(key_name);
    if (!esc) return;
    size_t cap = strlen(esc) + 128;
    char *body = (char *)malloc(cap);
    char *sync = (q && q->has_sync_hub) ? (char *)malloc(cap + 32) : NULL;
    if (body) {
        if (mod1 && mod1[0] && mod2 && mod2[0]) {
            snprintf(body, cap, "{\"key\":\"%s\",\"modifiers\":[\"%s\",\"%s\"]}", esc, mod1, mod2);
            if (sync) snprintf(sync, cap + 32, "{\"action\":\"key\",\"key\":\"%s\",\"modifiers\":[\"%s\",\"%s\"]}", esc, mod1, mod2);
        } else if (mod1 && mod1[0]) {
            snprintf(body, cap, "{\"key\":\"%s\",\"modifiers\":[\"%s\"]}", esc, mod1);
            if (sync) snprintf(sync, cap + 32, "{\"action\":\"key\",\"key\":\"%s\",\"modifiers\":[\"%s\"]}", esc, mod1);
        } else {
            snprintf(body, cap, "{\"key\":\"%s\"}", esc);
            if (sync) snprintf(sync, cap + 32, "{\"action\":\"key\",\"key\":\"%s\"}", esc);
        }
    }
    free(esc);
    enqueue_raw(q, "/key", body, sync, false);
}

void input_queue_copy_from_device(InputQueue *q) {
    char *body = (char *)malloc(64);
    if (!body) return;
    snprintf(body, 64, "{\"key\":\"c\",\"modifiers\":[\"cmd\"]}");
    enqueue_raw(q, "/key", body, NULL, true);
}

void input_queue_wake(InputQueue *q) {
    char *body = (char *)malloc(8);
    if (!body) return;
    snprintf(body, 8, "{}");
    char *sync = NULL;
    if (q && q->has_sync_hub) {
        sync = (char *)malloc(32);
        if (sync) snprintf(sync, 32, "{\"action\":\"wake\"}");
    }
    enqueue_raw(q, "/wake", body, sync, false);
}

bool input_queue_live_touch_ready(InputQueue *q) {
    return q && q->touch_ready && !q->touch_unsupported;
}

static void enqueue_touch_line(InputQueue *q, char *line_owned) {
    if (!q || !line_owned) { free(line_owned); return; }
    InputJob *job = (InputJob *)calloc(1, sizeof(InputJob));
    if (!job) { free(line_owned); return; }
    job->touch_line = line_owned;
    SDL_LockMutex(q->mutex);
    if (q->tail) { q->tail->next = job; q->tail = job; }
    else { q->head = q->tail = job; }
    SDL_CondSignal(q->cond);
    SDL_UnlockMutex(q->mutex);
}

void input_queue_live_touch(InputQueue *q, const char *phase, double x, double y) {
    if (!q || !phase) return;
    char *line = (char *)malloc(96);
    if (!line) return;
    snprintf(line, 96, "{\"t\":\"%s\",\"x\":%.1f,\"y\":%.1f}\n", phase, x, y);
    enqueue_touch_line(q, line);
}

void input_queue_live_multitouch(InputQueue *q, const char *phase, double x1, double y1, double x2, double y2) {
    if (!q || !phase) return;
    char *line = (char *)malloc(160);
    if (!line) return;
    snprintf(line, 160, "{\"t\":\"%s\",\"f\":[[%.1f,%.1f],[%.1f,%.1f]]}\n", phase, x1, y1, x2, y2);
    enqueue_touch_line(q, line);
}

void input_queue_sync_only_gesture(InputQueue *q, double nx1, double ny1, double nx2, double ny2, double duration, bool moved) {
    if (!q || !q->has_sync_hub) return;
    char *sync = (char *)malloc(224);
    if (!sync) return;
    if (!moved) {
        snprintf(sync, 224, "{\"action\":\"tap\",\"nx\":%.4f,\"ny\":%.4f,\"duration\":%.3f}", nx1, ny1, duration);
    } else {
        snprintf(sync, 224, "{\"action\":\"swipe\",\"nx1\":%.4f,\"ny1\":%.4f,\"nx2\":%.4f,\"ny2\":%.4f,\"duration\":%.3f,\"steps\":14}",
                 nx1, ny1, nx2, ny2, duration);
    }
    InputJob *job = (InputJob *)calloc(1, sizeof(InputJob));
    if (!job) { free(sync); return; }
    job->sync_json = sync;
    SDL_LockMutex(q->mutex);
    if (q->tail) { q->tail->next = job; q->tail = job; }
    else { q->head = q->tail = job; }
    SDL_CondSignal(q->cond);
    SDL_UnlockMutex(q->mutex);
}

void input_queue_type(InputQueue *q, const char *utf8_text, const char *method) {
    if (!q || !utf8_text || !utf8_text[0]) return;
    bool is_auto = (!method || strcmp(method, "auto") == 0);
    if (is_auto) {
        SDL_LockMutex(q->mutex);
        if (q->tail && q->tail->is_auto_type && q->tail->raw_text) {
            size_t old_len = strlen(q->tail->raw_text);
            size_t add_len = strlen(utf8_text);
            if (old_len + add_len < 512) {
                char *merged = (char *)realloc(q->tail->raw_text, old_len + add_len + 1);
                if (merged) {
                    memcpy(merged + old_len, utf8_text, add_len + 1);
                    q->tail->raw_text = merged;
                    SDL_UnlockMutex(q->mutex);
                    return;
                }
            }
        }
        InputJob *job = (InputJob *)calloc(1, sizeof(InputJob));
        if (job) {
            snprintf(job->path, sizeof(job->path), "/type");
            job->is_auto_type = true;
            job->raw_text = (char *)malloc(strlen(utf8_text) + 1);
            if (job->raw_text) {
                strcpy(job->raw_text, utf8_text);
                if (q->tail) {
                    q->tail->next = job;
                    q->tail = job;
                } else {
                    q->head = q->tail = job;
                }
                SDL_CondSignal(q->cond);
            } else {
                free(job);
            }
        }
        SDL_UnlockMutex(q->mutex);
        return;
    }

    char *esc = net_json_escape(utf8_text);
    if (!esc) return;
    size_t cap = strlen(esc) + 96;
    char *body = (char *)malloc(cap);
    if (body) snprintf(body, cap, "{\"text\":\"%s\",\"method\":\"%s\"}", esc, method);
    char *sync = NULL;
    if (q->has_sync_hub) {
        sync = (char *)malloc(cap + 32);
        if (sync) snprintf(sync, cap + 32, "{\"action\":\"type\",\"text\":\"%s\",\"method\":\"%s\"}", esc, method);
    }
    free(esc);
    enqueue_raw(q, "/type", body, sync, false);
}
