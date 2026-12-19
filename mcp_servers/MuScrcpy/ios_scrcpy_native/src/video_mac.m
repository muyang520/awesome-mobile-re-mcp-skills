// video_mac.m — macOS Zero-Dependency Apple VideoToolbox GPU H.264 Decoder +
// CoreMediaIO Unjailbroken USB 60 FPS Capture for unified `ios-scrcpy` (SDL2).
//
// Zero FFmpeg dependency on macOS:
// - H.264 Wi-Fi / USB stream: Apple hardware VTDecompressionSession (synchronous zero-buffer) -> NV12
// - Unjailbroken USB watch-only (`--usb-watch`): Apple CoreMediaIO + AVCaptureSession -> NV12
// Both paths deliver strictly latest-frame-wins NV12 buffers to SDL2's Metal renderer.

#import <AVFoundation/AVFoundation.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreMediaIO/CMIOHardware.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <VideoToolbox/VideoToolbox.h>

#define SDL_MAIN_HANDLED
#include <SDL.h>

#include "net.h"
#include "video.h"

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

static bool frame_ensure_nv12(VideoFrame *f, int w, int h, int s0, int s1) {
    if (!f || w <= 0 || h <= 0 || s0 <= 0 || s1 <= 0) return false;
    size_t need0 = (size_t)s0 * (size_t)h;
    size_t need1 = (size_t)s1 * (size_t)((h + 1) / 2);
    if (need0 > f->cap0) {
        uint8_t *nb = (uint8_t *)realloc(f->plane0, need0);
        if (!nb) return false;
        f->plane0 = nb;
        f->cap0 = need0;
    }
    if (need1 > f->cap1) {
        uint8_t *nb = (uint8_t *)realloc(f->plane1, need1);
        if (!nb) return false;
        f->plane1 = nb;
        f->cap1 = need1;
    }
    f->format = VIDEO_FMT_NV12;
    f->width = w;
    f->height = h;
    f->stride0 = s0;
    f->stride1 = s1;
    f->stride2 = 0;
    return true;
}

static bool copy_pixel_buffer_nv12(CVPixelBufferRef pb, VideoFrame *dst) {
    if (!pb || !dst) return false;
    OSType pixFmt = CVPixelBufferGetPixelFormatType(pb);
    if (pixFmt != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange &&
        pixFmt != kCVPixelFormatType_420YpCbCr8BiPlanarFullRange) {
        return false;
    }
    if (CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly) != kCVReturnSuccess) {
        return false;
    }
    int w = (int)CVPixelBufferGetWidth(pb);
    int h = (int)CVPixelBufferGetHeight(pb);
    const uint8_t *yBase = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 0);
    const uint8_t *uvBase = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(pb, 1);
    int yStride = (int)CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
    int uvStride = (int)CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
    bool ok = false;
    if (yBase && uvBase && frame_ensure_nv12(dst, w, h, yStride, uvStride)) {
        memcpy(dst->plane0, yBase, (size_t)yStride * (size_t)h);
        memcpy(dst->plane1, uvBase, (size_t)uvStride * (size_t)((h + 1) / 2));
        ok = true;
    }
    CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
    return ok;
}

static void swap_frames(VideoFrame *a, VideoFrame *b) {
    VideoFrame tmp = *a;
    *a = *b;
    *b = tmp;
}

bool video_decoder_self_test(const char **out_backend_name) {
    if (out_backend_name) *out_backend_name = "videotoolbox";
    return true;
}

bool video_usb_watch_supported(void) {
    return true;
}

@class UsbCaptureBridge;

struct VideoStream {
    bool is_usb_watch;
    char host[256];
    int port;
    char token[128];
    char preferred_device[128];
    int target_fps;
    int max_width;
    int bitrate;
    uint32_t sdl_event_type;

    SDL_mutex *mutex;
    SDL_Thread *thread;
    volatile bool stop;
    net_sock_t sock;

    VideoFrame *pending_frame;
    int pending_rot_deg;
    bool has_new_frame;
    FILE *rec_fp;
    bool rec_wait_keyframe;
    char rec_path[512];
    VideoStats stats;

    // VideoToolbox H.264 decoder state (decode thread only)
    uint8_t *sps;
    size_t sps_len;
    uint8_t *pps;
    size_t pps_len;
    CMVideoFormatDescriptionRef fmt_desc;
    VTDecompressionSessionRef vt_session;
    int current_rot_deg;
    int frames_in_win;

    // CoreMediaIO USB watch bridge (owned when is_usb_watch == true)
    void *usb_bridge;
};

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

static void deliver_pixel_buffer(VideoStream *vs, CVPixelBufferRef pb, int rot_deg) {
    if (!vs || !pb || vs->stop) return;
    SDL_LockMutex(vs->mutex);
    if (copy_pixel_buffer_nv12(pb, vs->pending_frame)) {
        vs->pending_rot_deg = rot_deg;
        vs->has_new_frame = true;
        vs->stats.width = vs->pending_frame->width;
        vs->stats.height = vs->pending_frame->height;
        vs->stats.rotation_deg = rot_deg;
    }
    SDL_UnlockMutex(vs->mutex);
    push_frame_event(vs);
}

// ---------------------------------------------------------------------------
// Path A: Hardware VideoToolbox H.264 Stream Decoder (Wi-Fi / USB usbmuxd)
// ---------------------------------------------------------------------------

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

static void vt_output_callback(void *decompressionOutputRefCon,
                               void *sourceFrameRefCon,
                               OSStatus status,
                               VTDecodeInfoFlags infoFlags,
                               CVImageBufferRef imageBuffer,
                               CMTime presentationTimeStamp,
                               CMTime presentationDuration) {
    (void)sourceFrameRefCon;
    (void)infoFlags;
    (void)presentationTimeStamp;
    (void)presentationDuration;
    VideoStream *vs = (VideoStream *)decompressionOutputRefCon;
    if (status == noErr && imageBuffer && vs && !vs->stop) {
        deliver_pixel_buffer(vs, (CVPixelBufferRef)imageBuffer, vs->current_rot_deg);
        vs->frames_in_win++;
    }
}

static void vt_destroy_decoder(VideoStream *vs) {
    if (vs->vt_session) {
        VTDecompressionSessionInvalidate(vs->vt_session);
        CFRelease(vs->vt_session);
        vs->vt_session = NULL;
    }
    if (vs->fmt_desc) {
        CFRelease(vs->fmt_desc);
        vs->fmt_desc = NULL;
    }
}

static bool vt_ensure_decoder(VideoStream *vs) {
    if (!vs->sps || !vs->sps_len || !vs->pps || !vs->pps_len) {
        return (vs->vt_session != NULL);
    }
    vt_destroy_decoder(vs);

    const uint8_t * const paramPtrs[2] = { vs->sps, vs->pps };
    const size_t paramSizes[2] = { vs->sps_len, vs->pps_len };
    OSStatus st = CMVideoFormatDescriptionCreateFromH264ParameterSets(
        kCFAllocatorDefault, 2, paramPtrs, paramSizes, 4, &vs->fmt_desc);
    if (st != noErr || !vs->fmt_desc) {
        return false;
    }

    NSDictionary *dstAttrs = @{
        (id)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
    };
    NSDictionary *decSpec = @{
        (id)kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: @YES,
    };
    VTDecompressionOutputCallbackRecord cb;
    cb.decompressionOutputCallback = vt_output_callback;
    cb.decompressionOutputRefCon = vs;

    st = VTDecompressionSessionCreate(
        kCFAllocatorDefault,
        vs->fmt_desc,
        (__bridge CFDictionaryRef)decSpec,
        (__bridge CFDictionaryRef)dstAttrs,
        &cb,
        &vs->vt_session);
    if (st != noErr || !vs->vt_session) {
        vt_destroy_decoder(vs);
        return false;
    }
    VTSessionSetProperty(vs->vt_session, kVTDecompressionPropertyKey_RealTime, kCFBooleanTrue);
    return true;
}

static void vt_decode_annexb(VideoStream *vs, const uint8_t *bytes, size_t len, int rot_deg,
                             uint8_t **avcc_buf, size_t *avcc_cap) {
    if (*avcc_cap < len + 32) {
        size_t ncap = len + 4096;
        uint8_t *nb = (uint8_t *)realloc(*avcc_buf, ncap);
        if (!nb) return;
        *avcc_buf = nb;
        *avcc_cap = ncap;
    }
    uint8_t *out = *avcc_buf;
    size_t out_len = 0;
    bool params_changed = false;

    size_t i = 0;
    while (i + 3 < len) {
        size_t sc = 0;
        if (bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 1) {
            sc = 3;
        } else if (i + 4 <= len && bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 0 && bytes[i + 3] == 1) {
            sc = 4;
        }
        if (sc == 0) {
            i++;
            continue;
        }
        size_t nalu_start = i + sc;
        size_t next_start = len;
        for (size_t j = nalu_start; j + 3 <= len; j++) {
            if (bytes[j] == 0 && bytes[j + 1] == 0 &&
                (bytes[j + 2] == 1 || (j + 3 < len && bytes[j + 2] == 0 && bytes[j + 3] == 1))) {
                next_start = j;
                break;
            }
        }
        if (next_start > nalu_start) {
            const uint8_t *nalu = bytes + nalu_start;
            size_t nlen = next_start - nalu_start;
            uint8_t ntype = nalu[0] & 0x1F;
            if (ntype == 7) {
                if (vs->sps_len != nlen || !vs->sps || memcmp(vs->sps, nalu, nlen) != 0) {
                    uint8_t *cp = (uint8_t *)realloc(vs->sps, nlen);
                    if (cp) {
                        memcpy(cp, nalu, nlen);
                        vs->sps = cp;
                        vs->sps_len = nlen;
                        params_changed = true;
                    }
                }
            } else if (ntype == 8) {
                if (vs->pps_len != nlen || !vs->pps || memcmp(vs->pps, nalu, nlen) != 0) {
                    uint8_t *cp = (uint8_t *)realloc(vs->pps, nlen);
                    if (cp) {
                        memcpy(cp, nalu, nlen);
                        vs->pps = cp;
                        vs->pps_len = nlen;
                        params_changed = true;
                    }
                }
            } else {
                uint32_t be = CFSwapInt32HostToBig((uint32_t)nlen);
                memcpy(out + out_len, &be, 4);
                out_len += 4;
                memcpy(out + out_len, nalu, nlen);
                out_len += nlen;
            }
        }
        i = next_start;
    }

    if (params_changed || !vs->vt_session) {
        if (!vt_ensure_decoder(vs)) return;
    }
    if (out_len == 0 || !vs->vt_session || !vs->fmt_desc) return;

    CMBlockBufferRef blockBuf = NULL;
    if (CMBlockBufferCreateWithMemoryBlock(kCFAllocatorDefault, NULL, out_len, kCFAllocatorDefault,
                                           NULL, 0, out_len, 0, &blockBuf) != kCMBlockBufferNoErr || !blockBuf) {
        return;
    }
    if (CMBlockBufferReplaceDataBytes(out, blockBuf, 0, out_len) != kCMBlockBufferNoErr) {
        CFRelease(blockBuf);
        return;
    }

    CMSampleBufferRef sampleBuf = NULL;
    size_t sampleSize = out_len;
    OSStatus st = CMSampleBufferCreateReady(kCFAllocatorDefault, blockBuf, vs->fmt_desc,
                                            1, 0, NULL, 1, &sampleSize, &sampleBuf);
    if (st == noErr && sampleBuf) {
        vs->current_rot_deg = rot_deg;
        VTDecodeInfoFlags flagsOut = 0;
        // flags=0 -> synchronous zero-frame-buffer decode! Callback delivers NV12 frame immediately.
        OSStatus dst = VTDecompressionSessionDecodeFrame(vs->vt_session, sampleBuf, 0, NULL, &flagsOut);
        if (dst != noErr) {
            vt_ensure_decoder(vs);
        }
        CFRelease(sampleBuf);
    }
    CFRelease(blockBuf);
}

static int video_thread_fn(void *userdata) {
    VideoStream *vs = (VideoStream *)userdata;
    @autoreleasepool {
        RxBuffer rb;
        rx_init(&rb);

        uint8_t *payload_buf = NULL;
        size_t payload_cap = 0;
        uint8_t *avcc_buf = NULL;
        size_t avcc_cap = 0;

        uint32_t last_recovery_ticks = 0;
        bool ever_high_fps = false;

        while (!vs->stop) {
            rb.len = 0;
            rb.pos = 0;
            bool fatal_http = false;
            bool fast_reconnect = false;

            set_status_msg(vs, false, 0, "正在连接 H.264 视频流...");

            net_sock_t sock = net_connect_tcp(vs->host, vs->port, 6000, true);
            if (sock == NET_INVALID_SOCK) {
                set_status_msg(vs, false, 0, "等待设备重连（请确认手机已解锁且在同一网络）...");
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
                set_status_msg(vs, false, 0, "发送流请求失败，正在重连...");
                goto session_end;
            }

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
                set_status_msg(vs, false, 0, "视频流响应中断，正在重连...");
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
                    snprintf(msg, sizeof(msg), "鉴权失败 (HTTP 401: Wi-Fi Token 不匹配)");
                    fatal_http = true;
                } else if (http_st == 404) {
                    snprintf(msg, sizeof(msg), "手机端插件版本过旧，请升级 mu_ios_agent v1.3.0");
                    fatal_http = true;
                } else {
                    snprintf(msg, sizeof(msg), "H.264 视频流 HTTP 错误 %d，正在重试...", http_st);
                }
                set_status_msg(vs, false, http_st, msg);
                goto session_end;
            }

            char backend[32] = "videotoolbox";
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
                set_status_msg(vs, false, 500, "无效的 IRH2 流头，正在重连...");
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
            vs->frames_in_win = 0;
            uint64_t bytes_in_win = 0;
            int low_fps_streak = 0;
            bool is_slow_fallback = (strcmp(backend, "ui_screen_image") == 0);

            while (!vs->stop) {
                @autoreleasepool {
                    uint8_t phdr[13];
                    if (!rx_read_exact(vs, sock, &rb, phdr, sizeof(phdr))) break;
                    bool is_key = (phdr[0] & 0x01) != 0;
                    int rot_deg = (int)((phdr[0] >> 1) & 0x03) * 90;
                    uint32_t plen = read_be32(phdr + 9);
                    if (plen == 0 || plen > 8 * 1024 * 1024) break;

                    if (plen + 64 > payload_cap) {
                        size_t ncap = plen + 16384;
                        uint8_t *nb = (uint8_t *)realloc(payload_buf, ncap);
                        if (!nb) break;
                        payload_buf = nb;
                        payload_cap = ncap;
                    }
                    if (!rx_read_exact(vs, sock, &rb, payload_buf, plen)) break;

                    SDL_LockMutex(vs->mutex);
                    if (vs->rec_fp) {
                        if (!vs->rec_wait_keyframe || is_key) {
                            vs->rec_wait_keyframe = false;
                            fwrite(payload_buf, 1, plen, vs->rec_fp);
                        }
                    }
                    SDL_UnlockMutex(vs->mutex);

                    vt_decode_annexb(vs, payload_buf, plen, rot_deg, &avcc_buf, &avcc_cap);

                    bytes_in_win += plen;
                    uint64_t now = SDL_GetPerformanceCounter();
                    double dt = (double)(now - win_start) / (double)(freq ? freq : 1);
                    if (dt >= 1.0) {
                        double cur_fps = (double)vs->frames_in_win / dt;
                        double cur_kbps = ((double)bytes_in_win * 8.0) / (dt * 1000.0);
                        SDL_LockMutex(vs->mutex);
                        vs->stats.fps = cur_fps;
                        vs->stats.kbps = cur_kbps;
                        SDL_UnlockMutex(vs->mutex);
                        vs->frames_in_win = 0;
                        bytes_in_win = 0;
                        win_start = now;

                        if (cur_fps >= 24.0) {
                            ever_high_fps = true;
                            low_fps_streak = 0;
                        } else if (vs->target_fps >= 30 && (ever_high_fps || is_slow_fallback) && cur_fps < 15.5) {
                            low_fps_streak++;
                            uint32_t ticks = SDL_GetTicks();
                            if (low_fps_streak >= 3 && (last_recovery_ticks == 0 || ticks - last_recovery_ticks >= 9000)) {
                                // Phone likely locked/unlocked and AVE encoder throttled; seamless reconnect restores 60 FPS.
                                last_recovery_ticks = ticks;
                                fast_reconnect = true;
                                break;
                            }
                        } else {
                            low_fps_streak = 0;
                        }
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

            vt_destroy_decoder(vs);
            free(vs->sps); vs->sps = NULL; vs->sps_len = 0;
            free(vs->pps); vs->pps = NULL; vs->pps_len = 0;

            if (fatal_http || vs->stop) break;
            if (!fast_reconnect) {
                set_status_msg(vs, false, -1, "已断开，正在自动重连...");
                for (int w = 0; w < 8 && !vs->stop; w++) SDL_Delay(100);
            } else {
                SDL_Delay(60);
            }
        }

        free(avcc_buf);
        free(payload_buf);
        rx_free(&rb);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Path B: macOS CoreMediaIO Unjailbroken USB 60 FPS Watch (`--usb-watch`)
// ---------------------------------------------------------------------------

@interface UsbCaptureBridge : NSObject <AVCaptureVideoDataOutputSampleBufferDelegate>
@property (nonatomic, assign) VideoStream *stream;
@property (nonatomic, copy) NSString *preferredName;
@property (nonatomic, strong, nullable) AVCaptureSession *session;
@property (nonatomic, strong, nullable) AVCaptureDevice *device;
@property (nonatomic, strong) dispatch_queue_t captureQueue;
@property (nonatomic, assign) uint64_t freq;
@property (nonatomic, assign) uint64_t winStart;
@property (nonatomic, assign) int framesInWin;
@property (nonatomic, strong, nullable) id connObserver;
@property (nonatomic, strong, nullable) id discObserver;
- (instancetype)initWithStream:(VideoStream *)vs preferredName:(NSString *)name;
- (void)start;
- (void)stop;
@end

@implementation UsbCaptureBridge

- (instancetype)initWithStream:(VideoStream *)vs preferredName:(NSString *)name {
    if ((self = [super init])) {
        _stream = vs;
        _preferredName = [name copy] ?: @"";
        _captureQueue = dispatch_queue_create("com.muyang.iosscrcpy.usbwatch", DISPATCH_QUEUE_SERIAL);
        _freq = SDL_GetPerformanceFrequency();
        _winStart = SDL_GetPerformanceCounter();
        _framesInWin = 0;
    }
    return self;
}

- (void)_enableCMIO {
    CMIOObjectPropertyAddress prop = {
        kCMIOHardwarePropertyAllowScreenCaptureDevices,
        kCMIOObjectPropertyScopeGlobal,
        kCMIOObjectPropertyElementMain
    };
    UInt32 allow = 1;
    CMIOObjectSetPropertyData(kCMIOObjectSystemObject, &prop, 0, NULL, sizeof(allow), &allow);
}

- (nullable AVCaptureDevice *)_findIOSDevice {
    NSMutableArray<AVCaptureDevice *> *all = [NSMutableArray array];
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 140000
    NSArray<AVCaptureDeviceType> *types = @[AVCaptureDeviceTypeExternal];
#else
    NSArray<AVCaptureDeviceType> *types = @[AVCaptureDeviceTypeExternalUnknown];
#endif
    AVCaptureDeviceDiscoverySession *mDisc = [AVCaptureDeviceDiscoverySession
        discoverySessionWithDeviceTypes:types mediaType:AVMediaTypeMuxed position:AVCaptureDevicePositionUnspecified];
    if (mDisc.devices.count) [all addObjectsFromArray:mDisc.devices];

    AVCaptureDeviceDiscoverySession *vDisc = [AVCaptureDeviceDiscoverySession
        discoverySessionWithDeviceTypes:types mediaType:AVMediaTypeVideo position:AVCaptureDevicePositionUnspecified];
    for (AVCaptureDevice *d in vDisc.devices) {
        if (![all containsObject:d]) [all addObject:d];
    }

    NSString *prefLow = self.preferredName.lowercaseString;
    AVCaptureDevice *fallbackIOS = nil;
    for (AVCaptureDevice *d in all) {
        NSString *nm = d.localizedName ?: @"";
        NSString *ml = d.modelID ?: @"";
        BOOL looksIOS = ([d hasMediaType:AVMediaTypeMuxed] ||
                         [nm.lowercaseString containsString:@"iphone"] ||
                         [nm.lowercaseString containsString:@"ipad"] ||
                         [ml.lowercaseString containsString:@"ios"] ||
                         [ml.lowercaseString containsString:@"iphone"] ||
                         [ml.lowercaseString containsString:@"ipad"]);
        if (!looksIOS) continue;
        if (prefLow.length > 0 && [nm.lowercaseString containsString:prefLow]) {
            return d;
        }
        if (!fallbackIOS) fallbackIOS = d;
    }
    return fallbackIOS;
}

- (void)_tryConnectAttempt:(int)attempt {
    if (!self.stream || self.stream->stop) return;
    AVCaptureDevice *dev = [self _findIOSDevice];
    if (!dev) {
        if (attempt < 14) {
            set_status_msg(self.stream, false, 0, "正在搜索 USB iPhone 画面（请解锁并信任此电脑）...");
            __weak typeof(self) weakSelf = self;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.45 * NSEC_PER_SEC)), self.captureQueue, ^{
                [weakSelf _tryConnectAttempt:(attempt + 1)];
            });
        } else {
            set_status_msg(self.stream, false, 0, "未找到 USB iPhone（请解锁手机点信任后按 ⌘R 重试）");
        }
        return;
    }

    NSError *err = nil;
    AVCaptureDeviceInput *input = [AVCaptureDeviceInput deviceInputWithDevice:dev error:&err];
    if (!input || err) {
        NSString *msg = [NSString stringWithFormat:@"无法打开 USB 画面: %@", err.localizedDescription ?: @"unknown"];
        set_status_msg(self.stream, false, 0, msg.UTF8String);
        return;
    }

    AVCaptureSession *sess = [[AVCaptureSession alloc] init];
    [sess beginConfiguration];
    if ([sess canAddInput:input]) {
        [sess addInput:input];
    }
    AVCaptureVideoDataOutput *output = [[AVCaptureVideoDataOutput alloc] init];
    output.alwaysDiscardsLateVideoFrames = YES;
    output.videoSettings = @{
        (id)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
    };
    [output setSampleBufferDelegate:self queue:self.captureQueue];
    if ([sess canAddOutput:output]) {
        [sess addOutput:output];
    }
    [sess commitConfiguration];

    self.device = dev;
    self.session = sess;
    [sess startRunning];

    SDL_LockMutex(self.stream->mutex);
    self.stream->stats.connected = true;
    snprintf(self.stream->stats.backend, sizeof(self.stream->stats.backend), "coremediaio");
    snprintf(self.stream->stats.status_msg, sizeof(self.stream->stats.status_msg), "USB 原生 60 FPS (仅观看)");
    SDL_UnlockMutex(self.stream->mutex);
}

- (void)start {
    [self _enableCMIO];
    set_status_msg(self.stream, false, 0, "正在初始化 macOS 原生 USB 采集...");

    __weak typeof(self) weakSelf = self;
    self.connObserver = [[NSNotificationCenter defaultCenter]
        addObserverForName:AVCaptureDeviceWasConnectedNotification
                    object:nil
                     queue:nil
                usingBlock:^(NSNotification * _Nonnull note) {
                    (void)note;
                    __strong typeof(weakSelf) s = weakSelf;
                    if (!s || !s.stream || s.stream->stop) return;
                    dispatch_async(s.captureQueue, ^{
                        if (!s.session) [s _tryConnectAttempt:0];
                    });
                }];
    self.discObserver = [[NSNotificationCenter defaultCenter]
        addObserverForName:AVCaptureDeviceWasDisconnectedNotification
                    object:nil
                     queue:nil
                usingBlock:^(NSNotification * _Nonnull note) {
                    __strong typeof(weakSelf) s = weakSelf;
                    if (!s || !s.stream || s.stream->stop) return;
                    AVCaptureDevice *gone = note.object;
                    dispatch_async(s.captureQueue, ^{
                        if (s.device && [gone.uniqueID isEqualToString:s.device.uniqueID]) {
                            [s.session stopRunning];
                            s.session = nil;
                            s.device = nil;
                            set_status_msg(s.stream, false, 0, "USB iPhone 已断开，重新插入将自动恢复");
                        }
                    });
                }];

    AVAuthorizationStatus st = [AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo];
    if (st == AVAuthorizationStatusAuthorized) {
        dispatch_async(self.captureQueue, ^{
            [weakSelf _tryConnectAttempt:0];
        });
    } else if (st == AVAuthorizationStatusNotDetermined) {
        set_status_msg(self.stream, false, 0, "请在弹窗中允许 MuScrcpy 访问相机（USB 画面必需）...");
        [AVCaptureDevice requestAccessForMediaType:AVMediaTypeVideo completionHandler:^(BOOL granted) {
            __strong typeof(weakSelf) s = weakSelf;
            if (!s || !s.stream || s.stream->stop) return;
            if (granted) {
                dispatch_async(s.captureQueue, ^{
                    [s _tryConnectAttempt:0];
                });
            } else {
                set_status_msg(s.stream, false, 0, "相机权限未允许：请在 系统设置 -> 隐私与安全性 -> 相机 勾选 MuScrcpy");
            }
        }];
    } else {
        set_status_msg(self.stream, false, 0, "相机权限未允许：请在 系统设置 -> 隐私与安全性 -> 相机 勾选 MuScrcpy");
    }
}

- (void)stop {
    if (self.connObserver) {
        [[NSNotificationCenter defaultCenter] removeObserver:self.connObserver];
        self.connObserver = nil;
    }
    if (self.discObserver) {
        [[NSNotificationCenter defaultCenter] removeObserver:self.discObserver];
        self.discObserver = nil;
    }
    dispatch_sync(self.captureQueue, ^{
        if (self.session) {
            [self.session stopRunning];
            self.session = nil;
        }
        self.device = nil;
    });
    self.stream = NULL;
}

- (void)captureOutput:(AVCaptureOutput *)output
didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer
       fromConnection:(AVCaptureConnection *)connection {
    (void)output;
    (void)connection;
    VideoStream *vs = self.stream;
    if (!vs || vs->stop) return;
    CVImageBufferRef img = CMSampleBufferGetImageBuffer(sampleBuffer);
    if (!img) return;
    deliver_pixel_buffer(vs, (CVPixelBufferRef)img, 0);

    self.framesInWin++;
    uint64_t now = SDL_GetPerformanceCounter();
    double dt = (double)(now - self.winStart) / (double)(self.freq ? self.freq : 1);
    if (dt >= 1.0) {
        SDL_LockMutex(vs->mutex);
        vs->stats.fps = (double)self.framesInWin / dt;
        vs->stats.connected = true;
        SDL_UnlockMutex(vs->mutex);
        self.framesInWin = 0;
        self.winStart = now;
    }
}

@end

// ---------------------------------------------------------------------------
// Public VideoStream API
// ---------------------------------------------------------------------------

VideoStream *video_stream_create(const char *host,
                                 int port,
                                 const char *token,
                                 int target_fps,
                                 int max_width,
                                 int bitrate,
                                 uint32_t sdl_frame_event_type) {
    VideoStream *vs = (VideoStream *)calloc(1, sizeof(VideoStream));
    if (!vs) return NULL;
    vs->is_usb_watch = false;
    snprintf(vs->host, sizeof(vs->host), "%s", host ? host : "127.0.0.1");
    vs->port = port > 0 ? port : 8099;
    snprintf(vs->token, sizeof(vs->token), "%s", token ? token : "");
    vs->target_fps = target_fps > 0 ? target_fps : 60;
    vs->max_width = max_width > 0 ? max_width : 3840;
    vs->bitrate = bitrate > 0 ? bitrate : 16000000;
    vs->sdl_event_type = sdl_frame_event_type;
    vs->sock = NET_INVALID_SOCK;
    vs->mutex = SDL_CreateMutex();
    vs->pending_frame = video_frame_alloc();
    vs->thread = SDL_CreateThread(video_thread_fn, "ios_scrcpy_vt", vs);
    return vs;
}

VideoStream *video_stream_create_usb_watch(const char *preferred_device_name,
                                           uint32_t sdl_frame_event_type) {
    VideoStream *vs = (VideoStream *)calloc(1, sizeof(VideoStream));
    if (!vs) return NULL;
    vs->is_usb_watch = true;
    vs->stats.usb_watch = true;
    snprintf(vs->preferred_device, sizeof(vs->preferred_device), "%s", preferred_device_name ? preferred_device_name : "");
    vs->sdl_event_type = sdl_frame_event_type;
    vs->sock = NET_INVALID_SOCK;
    vs->mutex = SDL_CreateMutex();
    vs->pending_frame = video_frame_alloc();
    @autoreleasepool {
        NSString *pref = preferred_device_name ? [NSString stringWithUTF8String:preferred_device_name] : @"";
        UsbCaptureBridge *bridge = [[UsbCaptureBridge alloc] initWithStream:vs preferredName:pref];
        vs->usb_bridge = (void *)CFBridgingRetain(bridge);
        [bridge start];
    }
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
    if (vs->usb_bridge) {
        @autoreleasepool {
            UsbCaptureBridge *bridge = (UsbCaptureBridge *)CFBridgingRelease(vs->usb_bridge);
            vs->usb_bridge = NULL;
            [bridge stop];
        }
    }
    video_frame_free(vs->pending_frame);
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
    swap_frames(dst, vs->pending_frame);
    if (out_rotation_deg) *out_rotation_deg = vs->pending_rot_deg;
    vs->has_new_frame = false;
    SDL_UnlockMutex(vs->mutex);
    return true;
}

void video_stream_get_stats(VideoStream *vs, VideoStats *out_stats) {
    if (!vs || !out_stats) return;
    SDL_LockMutex(vs->mutex);
    *out_stats = vs->stats;
    SDL_UnlockMutex(vs->mutex);
}

bool video_stream_start_recording(VideoStream *vs, const char *h264_path) {
    if (!vs || vs->is_usb_watch || !h264_path || !h264_path[0]) return false;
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
