#include "video.h"
#include "net.h"

#define SDL_MAIN_HANDLED
#include <SDL.h>
#include <libavcodec/avcodec.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

VideoFrame *video_frame_alloc(void) {
    return (VideoFrame *)calloc(1, sizeof(VideoFrame));
}

void video_frame_free(VideoFrame *f) {
    if (!f) return;
    free(f->plane0);
    free(f->plane1);
    free(f->plane2);
    free(f);
}

static bool copy_avframe_to_video_frame(const AVFrame *src, VideoFrame *dst) {
    if (!src || !dst || src->width <= 0 || src->height <= 0) return false;
    int w = src->width;
    int h = src->height;
    int uv_h = (h + 1) / 2;
    if (src->format == AV_PIX_FMT_NV12) {
        int s0 = src->linesize[0];
        int s1 = src->linesize[1];
        if (s0 <= 0 || s1 <= 0 || !src->data[0] || !src->data[1]) return false;
        size_t need0 = (size_t)s0 * (size_t)h;
        size_t need1 = (size_t)s1 * (size_t)uv_h;
        if (need0 > dst->cap0) {
            uint8_t *nb = (uint8_t *)realloc(dst->plane0, need0);
            if (!nb) return false;
            dst->plane0 = nb;
            dst->cap0 = need0;
        }
        if (need1 > dst->cap1) {
            uint8_t *nb = (uint8_t *)realloc(dst->plane1, need1);
            if (!nb) return false;
            dst->plane1 = nb;
            dst->cap1 = need1;
        }
        memcpy(dst->plane0, src->data[0], need0);
        memcpy(dst->plane1, src->data[1], need1);
        dst->format = VIDEO_FMT_NV12;
        dst->width = w;
        dst->height = h;
        dst->stride0 = s0;
        dst->stride1 = s1;
        dst->stride2 = 0;
        return true;
    }
    int s0 = src->linesize[0];
    int s1 = src->linesize[1];
    int s2 = src->linesize[2];
    if (s0 <= 0 || s1 <= 0 || s2 <= 0 || !src->data[0] || !src->data[1] || !src->data[2]) return false;
    size_t need0 = (size_t)s0 * (size_t)h;
    size_t need1 = (size_t)s1 * (size_t)uv_h;
    size_t need2 = (size_t)s2 * (size_t)uv_h;
    if (need0 > dst->cap0) {
        uint8_t *nb = (uint8_t *)realloc(dst->plane0, need0);
        if (!nb) return false;
        dst->plane0 = nb;
        dst->cap0 = need0;
    }
    if (need1 > dst->cap1) {
        uint8_t *nb = (uint8_t *)realloc(dst->plane1, need1);
        if (!nb) return false;
        dst->plane1 = nb;
        dst->cap1 = need1;
    }
    if (need2 > dst->cap2) {
        uint8_t *nb = (uint8_t *)realloc(dst->plane2, need2);
        if (!nb) return false;
        dst->plane2 = nb;
        dst->cap2 = need2;
    }
    memcpy(dst->plane0, src->data[0], need0);
    memcpy(dst->plane1, src->data[1], need1);
    memcpy(dst->plane2, src->data[2], need2);
    dst->format = VIDEO_FMT_IYUV;
    dst->width = w;
    dst->height = h;
    dst->stride0 = s0;
    dst->stride1 = s1;
    dst->stride2 = s2;
    return true;
}

bool video_decoder_self_test(const char **out_backend_name) {
    if (out_backend_name) *out_backend_name = "ffmpeg";
    return avcodec_find_decoder(AV_CODEC_ID_H264) != NULL;
}

bool video_usb_watch_supported(void) {
    return false;
}

VideoStream *video_stream_create_usb_watch(const char *preferred_device_name,
                                           uint32_t sdl_frame_event_type) {
    (void)preferred_device_name;
    (void)sdl_frame_event_type;
    return NULL;
}

struct VideoStream {
    char host[256];
    int port;
    char token[128];
    int target_fps;
    int max_width;
    int bitrate;
    uint32_t sdl_event_type;

    SDL_mutex *mutex;
    SDL_Thread *thread;
    volatile bool stop;
    net_sock_t sock;

    AVFrame *pending_frame;
    int pending_rot_deg;
    bool has_new_frame;
    FILE *rec_fp;
    bool rec_wait_keyframe;
    char rec_path[512];
    VideoStats stats;
};

typedef struct RxBuffer {
    uint8_t *data;
    size_t len;
    size_t pos;
    size_t cap;
} RxBuffer;

static void rx_init(RxBuffer *rb) {
    rb->cap = 131072;
    rb->data = (uint8_t *)malloc(rb->cap);
    rb->len = 0;
    rb->pos = 0;
}

static void rx_free(RxBuffer *rb) {
    free(rb->data);
    rb->data = NULL;
    rb->len = rb->pos = rb->cap = 0;
}

static bool rx_read_exact(VideoStream *vs, net_sock_t sock, RxBuffer *rb, uint8_t *dst, size_t need) {
    while ((rb->len - rb->pos) < need) {
        if (vs->stop) return false;
        if (rb->pos > 0) {
            size_t rem = rb->len - rb->pos;
            if (rem > 0) memmove(rb->data, rb->data + rb->pos, rem);
            rb->len = rem;
            rb->pos = 0;
        }
        if (rb->cap - rb->len < 65536) {
            size_t ncap = rb->cap * 2;
            if (ncap < rb->len + need) ncap = rb->len + need + 65536;
            uint8_t *nd = (uint8_t *)realloc(rb->data, ncap);
            if (!nd) return false;
            rb->data = nd;
            rb->cap = ncap;
        }
        int n = net_recv_chunk(sock, rb->data + rb->len, rb->cap - rb->len);
        if (n <= 0) return false;
        rb->len += (size_t)n;
    }
    memcpy(dst, rb->data + rb->pos, need);
    rb->pos += need;
    if (rb->pos > 65536 && rb->pos == rb->len) {
        rb->pos = rb->len = 0;
    }
    return true;
}

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void set_status_msg(VideoStream *vs, bool connected, int http_st, const char *msg) {
    SDL_LockMutex(vs->mutex);
    vs->stats.connected = connected;
    if (http_st >= 0) vs->stats.last_http_status = http_st;
    if (msg) snprintf(vs->stats.status_msg, sizeof(vs->stats.status_msg), "%s", msg);
    SDL_UnlockMutex(vs->mutex);
}

static void push_frame_event(VideoStream *vs) {
    if (vs->sdl_event_type != (uint32_t)-1) {
        SDL_Event ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = vs->sdl_event_type;
        SDL_PushEvent(&ev);
    }
}

static int video_thread_fn(void *userdata) {
    VideoStream *vs = (VideoStream *)userdata;

    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_H264);
    if (!codec) {
        set_status_msg(vs, false, 0, "FFmpeg H.264 decoder unavailable");
        return -1;
    }
    AVCodecContext *cctx = avcodec_alloc_context3(codec);
    if (!cctx) {
        set_status_msg(vs, false, 0, "avcodec_alloc_context3 failed");
        return -1;
    }
    // Zero-frame-buffering low-latency H.264 decode (slice threads never add frame delay).
    cctx->flags |= AV_CODEC_FLAG_LOW_DELAY;
    cctx->flags2 |= AV_CODEC_FLAG2_FAST;
    cctx->thread_count = 2;
    cctx->thread_type = FF_THREAD_SLICE;

    if (avcodec_open2(cctx, codec, NULL) < 0) {
        avcodec_free_context(&cctx);
        set_status_msg(vs, false, 0, "avcodec_open2 failed");
        return -1;
    }

    AVPacket *pkt = av_packet_alloc();
    AVFrame *dec = av_frame_alloc();
    RxBuffer rb;
    rx_init(&rb);

    uint8_t *payload_buf = NULL;
    size_t payload_cap = 0;
    uint32_t last_recovery_ticks = 0;
    bool ever_high_fps = false;

    while (!vs->stop) {
        rb.len = 0;
        rb.pos = 0;
        bool fatal_http = false;
        bool fast_reconnect = false;
        avcodec_flush_buffers(cctx);

        set_status_msg(vs, false, 0, "Connecting H.264 stream...");

        net_sock_t sock = net_connect_tcp(vs->host, vs->port, 6000, true);
        if (sock == NET_INVALID_SOCK) {
            set_status_msg(vs, false, 0, "Reconnecting (unlock iPhone / check Wi-Fi)...");
            for (int w = 0; w < 10 && !vs->stop; w++) SDL_Delay(100);
            continue;
        }

        SDL_LockMutex(vs->mutex);
        if (vs->stop) {
            SDL_UnlockMutex(vs->mutex);
            net_close_sock(sock);
            break;
        }
        vs->sock = sock;
        SDL_UnlockMutex(vs->mutex);

        const char *http_host = net_is_usbmux_host(vs->host) ? "127.0.0.1" : vs->host;
        bool use_tok = (vs->token[0] && !net_is_usbmux_host(vs->host));
        char req[1024];
        int rlen = snprintf(req, sizeof(req),
                            "GET /stream/h264?fps=%d&width=%d&bitrate=%d HTTP/1.1\r\n"
                            "Host: %s:%d\r\n"
                            "%s%s%s"
                            "Connection: close\r\n\r\n",
                            vs->target_fps, vs->max_width, vs->bitrate,
                            http_host, vs->port,
                            use_tok ? "X-Auth-Token: " : "",
                            use_tok ? vs->token : "",
                            use_tok ? "\r\n" : "");
        if (rlen <= 0 || !net_send_all(sock, req, (size_t)rlen)) {
            set_status_msg(vs, false, 0, "Failed sending stream request, retrying...");
            goto session_end;
        }

        // Read HTTP response header up to \r\n\r\n
        size_t hdr_end = 0;
        bool found_hdr = false;
        while (!vs->stop && rb.len < 8192) {
            for (size_t i = 0; i + 3 < rb.len; i++) {
                if (rb.data[i] == '\r' && rb.data[i + 1] == '\n' && rb.data[i + 2] == '\r' && rb.data[i + 3] == '\n') {
                    hdr_end = i;
                    found_hdr = true;
                    break;
                }
            }
            if (found_hdr) break;
            int n = net_recv_chunk(sock, rb.data + rb.len, rb.cap - rb.len);
            if (n <= 0) break;
            rb.len += (size_t)n;
        }

        if (!found_hdr) {
            set_status_msg(vs, false, 0, "Stream header closed, reconnecting...");
            goto session_end;
        }

        char hdr_copy[4096];
        size_t hcopy_len = hdr_end < sizeof(hdr_copy) - 1 ? hdr_end : sizeof(hdr_copy) - 1;
        memcpy(hdr_copy, rb.data, hcopy_len);
        hdr_copy[hcopy_len] = '\0';

        int http_st = 0;
        const char *sp = strchr(hdr_copy, ' ');
        if (sp) http_st = atoi(sp + 1);
        if (http_st != 200) {
            char msg[128];
            if (http_st == 401) {
                snprintf(msg, sizeof(msg), "Unauthorized (HTTP 401: invalid Wi-Fi token)");
                fatal_http = true;
            } else if (http_st == 404) {
                snprintf(msg, sizeof(msg), "H.264 stream not found (upgrade phone to mu_ios_agent v1.3.0)");
                fatal_http = true;
            } else {
                snprintf(msg, sizeof(msg), "H.264 stream HTTP error %d, retrying...", http_st);
            }
            set_status_msg(vs, false, http_st, msg);
            goto session_end;
        }

        char backend[32] = "render_server";
        const char *be = strstr(hdr_copy, "X-Capture-Backend:");
        if (!be) be = strstr(hdr_copy, "x-capture-backend:");
        if (be) {
            be += 18;
            while (*be == ' ' || *be == '\t') be++;
            size_t j = 0;
            while (be[j] && be[j] != '\r' && be[j] != '\n' && j + 1 < sizeof(backend)) {
                backend[j] = be[j];
                j++;
            }
            backend[j] = '\0';
        }

        rb.pos = hdr_end + 4;

        uint8_t shdr[12];
        if (!rx_read_exact(vs, sock, &rb, shdr, sizeof(shdr)) ||
            shdr[0] != 'I' || shdr[1] != 'R' || shdr[2] != 'H' || shdr[3] != '2') {
            set_status_msg(vs, false, 500, "Invalid IRH2 stream header, reconnecting...");
            goto session_end;
        }

        int stream_w = (int)read_be16(shdr + 4);
        int stream_h = (int)read_be16(shdr + 6);
        SDL_LockMutex(vs->mutex);
        vs->stats.connected = true;
        vs->stats.last_http_status = 200;
        vs->stats.width = stream_w;
        vs->stats.height = stream_h;
        snprintf(vs->stats.backend, sizeof(vs->stats.backend), "%s", backend);
        snprintf(vs->stats.status_msg, sizeof(vs->stats.status_msg), "Streaming");
        SDL_UnlockMutex(vs->mutex);

        uint64_t freq = SDL_GetPerformanceFrequency();
        uint64_t win_start = SDL_GetPerformanceCounter();
        int frames_in_win = 0;
        uint64_t bytes_in_win = 0;
        int low_fps_streak = 0;
        bool is_slow_fallback = (strcmp(backend, "ui_screen_image") == 0);

        while (!vs->stop) {
            uint8_t phdr[13];
            if (!rx_read_exact(vs, sock, &rb, phdr, sizeof(phdr))) break;
            bool is_key = (phdr[0] & 0x01) != 0;
            int rot_deg = (int)((phdr[0] >> 1) & 0x03) * 90;
            uint32_t plen = read_be32(phdr + 9);
            if (plen == 0 || plen > 8 * 1024 * 1024) break;

            if (plen + AV_INPUT_BUFFER_PADDING_SIZE > payload_cap) {
                size_t ncap = plen + AV_INPUT_BUFFER_PADDING_SIZE + 16384;
                uint8_t *nb = (uint8_t *)realloc(payload_buf, ncap);
                if (!nb) break;
                payload_buf = nb;
                payload_cap = ncap;
            }
            if (!rx_read_exact(vs, sock, &rb, payload_buf, plen)) break;
            memset(payload_buf + plen, 0, AV_INPUT_BUFFER_PADDING_SIZE);

            // Lossless stream tap: write raw Annex-B frames starting on a keyframe
            SDL_LockMutex(vs->mutex);
            if (vs->rec_fp) {
                if (!vs->rec_wait_keyframe || is_key) {
                    vs->rec_wait_keyframe = false;
                    fwrite(payload_buf, 1, plen, vs->rec_fp);
                }
            }
            SDL_UnlockMutex(vs->mutex);

            av_packet_unref(pkt);
            if (av_new_packet(pkt, (int)plen) < 0) break;
            memcpy(pkt->data, payload_buf, plen);

            if (avcodec_send_packet(cctx, pkt) == 0) {
                while (avcodec_receive_frame(cctx, dec) == 0) {
                    SDL_LockMutex(vs->mutex);
                    av_frame_unref(vs->pending_frame);
                    av_frame_move_ref(vs->pending_frame, dec);
                    vs->pending_rot_deg = rot_deg;
                    vs->has_new_frame = true;
                    vs->stats.width = vs->pending_frame->width;
                    vs->stats.height = vs->pending_frame->height;
                    vs->stats.rotation_deg = rot_deg;
                    SDL_UnlockMutex(vs->mutex);
                    push_frame_event(vs);
                    frames_in_win++;
                }
            }

            bytes_in_win += plen;
            uint64_t now = SDL_GetPerformanceCounter();
            double dt = (double)(now - win_start) / (double)(freq ? freq : 1);
            if (dt >= 1.0) {
                double cur_fps = (double)frames_in_win / dt;
                double cur_kbps = ((double)bytes_in_win * 8.0) / (dt * 1000.0);
                SDL_LockMutex(vs->mutex);
                vs->stats.fps = cur_fps;
                vs->stats.kbps = cur_kbps;
                SDL_UnlockMutex(vs->mutex);
                frames_in_win = 0;
                bytes_in_win = 0;
                win_start = now;

                if (cur_fps >= 24.0) {
                    ever_high_fps = true;
                    low_fps_streak = 0;
                } else if (vs->target_fps >= 30 && (ever_high_fps || is_slow_fallback) && cur_fps < 15.5) {
                    low_fps_streak++;
                    uint32_t ticks = SDL_GetTicks();
                    if (low_fps_streak >= 3 && (last_recovery_ticks == 0 || ticks - last_recovery_ticks >= 9000)) {
                        last_recovery_ticks = ticks;
                        fast_reconnect = true;
                        break;
                    }
                } else {
                    low_fps_streak = 0;
                }
            }
        }

    session_end:
        SDL_LockMutex(vs->mutex);
        if (vs->sock != NET_INVALID_SOCK) {
            net_close_sock(vs->sock);
            vs->sock = NET_INVALID_SOCK;
        }
        vs->stats.connected = false;
        vs->stats.fps = 0;
        SDL_UnlockMutex(vs->mutex);

        if (fatal_http || vs->stop) break;
        if (!fast_reconnect) {
            set_status_msg(vs, false, -1, "Disconnected, reconnecting...");
            for (int w = 0; w < 8 && !vs->stop; w++) SDL_Delay(100);
        } else {
            SDL_Delay(60);
        }
    }

    free(payload_buf);
    rx_free(&rb);
    av_frame_free(&dec);
    av_packet_free(&pkt);
    avcodec_free_context(&cctx);
    return 0;
}

VideoStream *video_stream_create(const char *host,
                                 int port,
                                 const char *token,
                                 int target_fps,
                                 int max_width,
                                 int bitrate,
                                 uint32_t sdl_frame_event_type) {
    VideoStream *vs = (VideoStream *)calloc(1, sizeof(VideoStream));
    if (!vs) return NULL;
    snprintf(vs->host, sizeof(vs->host), "%s", host ? host : "127.0.0.1");
    vs->port = port > 0 ? port : 8099;
    snprintf(vs->token, sizeof(vs->token), "%s", token ? token : "");
    vs->target_fps = target_fps > 0 ? target_fps : 60;
    vs->max_width = max_width > 0 ? max_width : 720;
    vs->bitrate = bitrate > 0 ? bitrate : 4500000;
    vs->sdl_event_type = sdl_frame_event_type;
    vs->sock = NET_INVALID_SOCK;
    vs->mutex = SDL_CreateMutex();
    vs->pending_frame = av_frame_alloc();
    vs->thread = SDL_CreateThread(video_thread_fn, "ios_scrcpy_video", vs);
    return vs;
}

void video_stream_destroy(VideoStream *vs) {
    if (!vs) return;
    video_stream_stop_recording(vs, NULL, 0);
    SDL_LockMutex(vs->mutex);
    vs->stop = true;
    net_sock_t s = vs->sock;
    SDL_UnlockMutex(vs->mutex);
    if (s != NET_INVALID_SOCK) {
        net_shutdown_sock(s);
    }
    if (vs->thread) SDL_WaitThread(vs->thread, NULL);
    av_frame_free(&vs->pending_frame);
    SDL_DestroyMutex(vs->mutex);
    free(vs);
}

bool video_stream_take_frame(VideoStream *vs, VideoFrame *dst, int *out_rotation_deg) {
    if (!vs || !dst) return false;
    SDL_LockMutex(vs->mutex);
    if (!vs->has_new_frame) {
        SDL_UnlockMutex(vs->mutex);
        return false;
    }
    bool ok = copy_avframe_to_video_frame(vs->pending_frame, dst);
    if (out_rotation_deg) *out_rotation_deg = vs->pending_rot_deg;
    vs->has_new_frame = false;
    SDL_UnlockMutex(vs->mutex);
    return ok;
}

void video_stream_get_stats(VideoStream *vs, VideoStats *out_stats) {
    if (!vs || !out_stats) return;
    SDL_LockMutex(vs->mutex);
    *out_stats = vs->stats;
    SDL_UnlockMutex(vs->mutex);
}

bool video_stream_start_recording(VideoStream *vs, const char *h264_path) {
    if (!vs || !h264_path || !h264_path[0]) return false;
    FILE *fp = fopen(h264_path, "wb");
    if (!fp) return false;
    SDL_LockMutex(vs->mutex);
    if (vs->rec_fp) fclose(vs->rec_fp);
    vs->rec_fp = fp;
    vs->rec_wait_keyframe = true;
    vs->stats.recording = true;
    snprintf(vs->rec_path, sizeof(vs->rec_path), "%s", h264_path);
    SDL_UnlockMutex(vs->mutex);
    return true;
}

bool video_stream_stop_recording(VideoStream *vs, char *out_path, size_t out_cap) {
    if (!vs) return false;
    bool was_rec = false;
    SDL_LockMutex(vs->mutex);
    if (vs->rec_fp) {
        fflush(vs->rec_fp);
        fclose(vs->rec_fp);
        vs->rec_fp = NULL;
        vs->stats.recording = false;
        was_rec = true;
        if (out_path && out_cap > 0) {
            snprintf(out_path, out_cap, "%s", vs->rec_path);
        }
    }
    SDL_UnlockMutex(vs->mutex);
    return was_rec;
}
