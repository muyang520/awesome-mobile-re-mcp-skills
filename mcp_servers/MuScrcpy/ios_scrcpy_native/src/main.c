// ios-scrcpy — Cross-platform Native C11 + SDL2 + FFmpeg 60 FPS iOS Mirror & Controller
// Works identically on Windows, Linux, and macOS over direct zero-iproxy usbmuxd USB OR Wi-Fi!

#include "input_queue.h"
#include "net.h"
#include "video.h"

#define SDL_MAIN_HANDLED
#include <SDL.h>

#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct FitRect {
    double x, y, w, h;
} FitRect;

typedef struct MappedPoint {
    double x, y;
    double nx, ny;
    bool inside;
} MappedPoint;

static FitRect compute_aspect_fit(double container_w, double container_h, double content_w, double content_h) {
    FitRect out = {0, 0, 0, 0};
    if (container_w <= 0 || container_h <= 0) return out;
    double ca = (content_w > 0 && content_h > 0) ? (content_w / content_h) : (390.0 / 844.0);
    double wa = container_w / container_h;
    if (wa > ca) {
        out.h = container_h;
        out.w = out.h * ca;
        out.x = (container_w - out.w) * 0.5;
        out.y = 0.0;
    } else {
        out.w = container_w;
        out.h = out.w / ca;
        out.x = 0.0;
        out.y = (container_h - out.h) * 0.5;
    }
    return out;
}

// Maps SDL window coordinates (top-left origin) into physical portrait iOS logical coordinates,
// accounting for 0/90/180/270 deg clockwise display rotation of the portrait framebuffer.
static MappedPoint map_window_to_ios_rot(double wx, double wy,
                                         double win_w, double win_h,
                                         double raw_vid_w, double raw_vid_h,
                                         int rotation_deg,
                                         double portrait_w, double portrait_h) {
    MappedPoint out = {0, 0, 0, 0, false};
    int rot = ((rotation_deg % 360) + 360) % 360;
    bool swapped = (rot == 90 || rot == 270);
    double disp_w = swapped ? raw_vid_h : raw_vid_w;
    double disp_h = swapped ? raw_vid_w : raw_vid_h;

    FitRect fit = compute_aspect_fit(win_w, win_h, disp_w, disp_h);
    if (fit.w <= 1.0 || fit.h <= 1.0) return out;

    bool inside = (wx >= fit.x - 1.0 && wx <= fit.x + fit.w + 1.0 &&
                   wy >= fit.y - 1.0 && wy <= fit.y + fit.h + 1.0);
    double nx = (wx - fit.x) / fit.w;
    double ny = (wy - fit.y) / fit.h;
    if (nx < 0.0) nx = 0.0;
    if (nx > 1.0) nx = 1.0;
    if (ny < 0.0) ny = 0.0;
    if (ny > 1.0) ny = 1.0;

    // Inverse-rotate normalized screen coords back into physical portrait framebuffer coords (u, v)
    double u = nx, v = ny;
    if (rot == 90) {
        u = ny;
        v = 1.0 - nx;
    } else if (rot == 180) {
        u = 1.0 - nx;
        v = 1.0 - ny;
    } else if (rot == 270) {
        u = 1.0 - ny;
        v = nx;
    }

    double short_side = portrait_w < portrait_h ? portrait_w : portrait_h;
    double long_side = portrait_w > portrait_h ? portrait_w : portrait_h;
    if (short_side <= 0 || long_side <= 0) {
        short_side = 390.0;
        long_side = 844.0;
    }
    bool raw_land = (raw_vid_w > raw_vid_h && !swapped);
    double tw = raw_land ? long_side : short_side;
    double th = raw_land ? short_side : long_side;
    out.nx = u;
    out.ny = v;
    out.x = floor(u * tw + 0.5);
    out.y = floor(v * th + 0.5);
    out.inside = inside;
    return out;
}

static void draw_circle_outline(SDL_Renderer *ren, int cx, int cy, int r) {
    if (r <= 1) return;
    int segs = 32;
    SDL_Point pts[33];
    for (int i = 0; i <= segs; i++) {
        double ang = (2.0 * 3.14159265358979323846 * i) / segs;
        pts[i].x = cx + (int)llround(cos(ang) * r);
        pts[i].y = cy + (int)llround(sin(ang) * r);
    }
    SDL_RenderDrawLines(ren, pts, segs + 1);
}

// ---------------------------------------------------------------------------
// Top Quick-Action Toolbar (zero extra font deps, crisp Retina vector icons)
// ---------------------------------------------------------------------------
#define TOP_BAR_HEIGHT 34

typedef enum ToolbarAction {
    TB_NONE = 0,
    TB_BACK,
    TB_HOME,
    TB_RECENTS,
    TB_VOL_UP,
    TB_VOL_DOWN,
    TB_SHOT,
    TB_REC,
    TB_LOCK,
    TB_TOP,
    TB_RECONNECT
} ToolbarAction;

typedef struct ToolbarBtn {
    ToolbarAction action;
    const char *tooltip;
} ToolbarBtn;

#ifdef __APPLE__
#define MOD_SYM "⌘"
#else
#define MOD_SYM "Alt+"
#endif

static const ToolbarBtn kFullToolbarBtns[] = {
    {TB_BACK,      "返回上一页 (" MOD_SYM "B)"},
    {TB_HOME,      "回到桌面 (" MOD_SYM "H · 右键)"},
    {TB_RECENTS,   "多任务后台 (" MOD_SYM "M)"},
    {TB_VOL_UP,    "音量 + (" MOD_SYM "=)"},
    {TB_VOL_DOWN,  "音量 - (" MOD_SYM "-)"},
    {TB_SHOT,      "高清截图存桌面 (" MOD_SYM "S)"},
    {TB_REC,       "开始/停止 MP4 录屏 (" MOD_SYM "E)"},
    {TB_LOCK,      "锁屏 (" MOD_SYM "L · Shift+点亮屏 " MOD_SYM "U)"},
    {TB_TOP,       "窗口置顶 (" MOD_SYM "T)"},
    {TB_RECONNECT, "重连视频流 (" MOD_SYM "R · " MOD_SYM "/ 隐藏顶栏)"},
};

static const ToolbarBtn kWatchToolbarBtns[] = {
    {TB_TOP,       "窗口置顶 (" MOD_SYM "T)"},
    {TB_RECONNECT, "重新连接 USB 画面 (" MOD_SYM "R · " MOD_SYM "/ 隐藏顶栏)"},
};

static void draw_thick_line(SDL_Renderer *ren, int x1, int y1, int x2, int y2, int t) {
    if (t <= 1) {
        SDL_RenderDrawLine(ren, x1, y1, x2, y2);
        return;
    }
    int half = t / 2;
    for (int dx = -half; dx <= half; dx++) {
        for (int dy = -half; dy <= half; dy++) {
            if (dx * dx + dy * dy <= half * half + 1) {
                SDL_RenderDrawLine(ren, x1 + dx, y1 + dy, x2 + dx, y2 + dy);
            }
        }
    }
}

static void draw_filled_circle(SDL_Renderer *ren, int cx, int cy, int r) {
    for (int dy = -r; dy <= r; dy++) {
        int dx = (int)floor(sqrt((double)(r * r - dy * dy)));
        SDL_RenderDrawLine(ren, cx - dx, cy + dy, cx + dx, cy + dy);
    }
}

static void draw_rect_outline(SDL_Renderer *ren, int x, int y, int w, int h, int t) {
    draw_thick_line(ren, x, y, x + w, y, t);
    draw_thick_line(ren, x + w, y, x + w, y + h, t);
    draw_thick_line(ren, x + w, y + h, x, y + h, t);
    draw_thick_line(ren, x, y + h, x, y, t);
}

static int toolbar_hit_test(int mx, int my, int ww, bool usb_watch, bool show_bar,
                            const ToolbarBtn **out_btn) {
    if (!show_bar || my < 0 || my >= TOP_BAR_HEIGHT) {
        if (out_btn) *out_btn = NULL;
        return -1;
    }
    const ToolbarBtn *btns = usb_watch ? kWatchToolbarBtns : kFullToolbarBtns;
    int count = usb_watch ? (int)(sizeof(kWatchToolbarBtns) / sizeof(kWatchToolbarBtns[0]))
                          : (int)(sizeof(kFullToolbarBtns) / sizeof(kFullToolbarBtns[0]));
    int pad = 6;
    int usable_w = ww - pad * 2;
    if (usable_w < count * 20) usable_w = count * 20;
    int btn_w = usable_w / count;
    if (btn_w > 38) btn_w = 38;
    int total_w = btn_w * count;
    int start_x = (ww - total_w) / 2;
    if (mx < start_x || mx >= start_x + total_w) {
        if (out_btn) *out_btn = NULL;
        return -1;
    }
    int idx = (mx - start_x) / btn_w;
    if (idx < 0 || idx >= count) {
        if (out_btn) *out_btn = NULL;
        return -1;
    }
    if (out_btn) *out_btn = &btns[idx];
    return idx;
}

static void draw_toolbar_icon(SDL_Renderer *ren, ToolbarAction act, int cx, int cy, double s) {
    int t = (s >= 1.5) ? 2 : 1;
    int u = (int)llround(6.0 * s);
    switch (act) {
        case TB_BACK: {
            // Left arrow: <─
            draw_thick_line(ren, cx - u, cy, cx + u, cy, t);
            draw_thick_line(ren, cx - u, cy, cx - u / 4, cy - u * 4 / 5, t);
            draw_thick_line(ren, cx - u, cy, cx - u / 4, cy + u * 4 / 5, t);
            break;
        }
        case TB_HOME: {
            // House outline
            int r = u;
            draw_thick_line(ren, cx, cy - r, cx - r, cy - r / 6, t);
            draw_thick_line(ren, cx, cy - r, cx + r, cy - r / 6, t);
            int bw = r * 13 / 10;
            int bx = cx - bw / 2;
            int by = cy - r / 8;
            int bh = r * 10 / 9;
            draw_thick_line(ren, bx, by, bx, by + bh, t);
            draw_thick_line(ren, bx + bw, by, bx + bw, by + bh, t);
            draw_thick_line(ren, bx, by + bh, bx + bw, by + bh, t);
            break;
        }
        case TB_RECENTS: {
            // Two overlapping cards
            int w = u * 11 / 10;
            int h = u * 13 / 10;
            draw_rect_outline(ren, cx - u + (int)llround(1 * s), cy - h / 2 - (int)llround(1 * s), w, h, t);
            draw_rect_outline(ren, cx - u / 3, cy - h / 2 + (int)llround(2 * s), w, h, t);
            break;
        }
        case TB_VOL_UP:
        case TB_VOL_DOWN: {
            // Speaker + (+/-)
            int sx0 = cx - u;
            SDL_Rect body = {sx0, cy - u / 2, u / 2 + 1, u};
            SDL_RenderFillRect(ren, &body);
            draw_thick_line(ren, sx0 + u / 2, cy - u / 2, sx0 + u, cy - u, t);
            draw_thick_line(ren, sx0 + u / 2, cy + u / 2, sx0 + u, cy + u, t);
            draw_thick_line(ren, sx0 + u, cy - u, sx0 + u, cy + u, t);
            int px = cx + u / 2 + (int)llround(1 * s);
            int arm = u / 2;
            draw_thick_line(ren, px - arm, cy, px + arm, cy, t);
            if (act == TB_VOL_UP) {
                draw_thick_line(ren, px, cy - arm, px, cy + arm, t);
            }
            break;
        }
        case TB_SHOT: {
            // Camera icon
            int w = u * 2;
            int h = u * 13 / 10;
            draw_rect_outline(ren, cx - w / 2, cy - h / 2 + (int)llround(1 * s), w, h, t);
            draw_thick_line(ren, cx - u / 2, cy - h / 2 + (int)llround(1 * s), cx - u / 3, cy - h / 2 - (int)llround(2 * s), t);
            draw_thick_line(ren, cx - u / 3, cy - h / 2 - (int)llround(2 * s), cx + u / 3, cy - h / 2 - (int)llround(2 * s), t);
            draw_thick_line(ren, cx + u / 3, cy - h / 2 - (int)llround(2 * s), cx + u / 2, cy - h / 2 + (int)llround(1 * s), t);
            draw_circle_outline(ren, cx, cy + (int)llround(1 * s), u / 2);
            break;
        }
        case TB_REC: {
            // Record circle + dot
            draw_circle_outline(ren, cx, cy, u);
            draw_filled_circle(ren, cx, cy, u / 2);
            break;
        }
        case TB_LOCK: {
            // Padlock
            int bw = u * 15 / 10;
            int bh = u * 11 / 10;
            int bx = cx - bw / 2;
            int by = cy - (int)llround(1 * s);
            draw_rect_outline(ren, bx, by, bw, bh, t);
            int sw = u * 9 / 10;
            int sh = u * 8 / 10;
            draw_thick_line(ren, cx - sw / 2, by, cx - sw / 2, by - sh, t);
            draw_thick_line(ren, cx + sw / 2, by, cx + sw / 2, by - sh, t);
            draw_thick_line(ren, cx - sw / 2, by - sh, cx + sw / 2, by - sh, t);
            break;
        }
        case TB_TOP: {
            // Pin / always-on-top bar + up arrow
            draw_thick_line(ren, cx - u, cy - u, cx + u, cy - u, t);
            draw_thick_line(ren, cx, cy - u / 2, cx, cy + u, t);
            draw_thick_line(ren, cx, cy - u / 2, cx - u * 2 / 3, cy + u / 5, t);
            draw_thick_line(ren, cx, cy - u / 2, cx + u * 2 / 3, cy + u / 5, t);
            break;
        }
        case TB_RECONNECT: {
            // Circular refresh arrow
            int r = u;
            int segs = 18;
            for (int i = 0; i < segs; i++) {
                double a1 = 0.5 + (4.9 * i) / segs;
                double a2 = 0.5 + (4.9 * (i + 1)) / segs;
                draw_thick_line(ren,
                                cx + (int)llround(cos(a1) * r), cy + (int)llround(sin(a1) * r),
                                cx + (int)llround(cos(a2) * r), cy + (int)llround(sin(a2) * r), t);
            }
            int ax = cx + (int)llround(cos(5.4) * r);
            int ay = cy + (int)llround(sin(5.4) * r);
            draw_thick_line(ren, ax, ay, ax - u / 2, ay - u / 5, t);
            draw_thick_line(ren, ax, ay, ax + u / 5, ay - u * 3 / 5, t);
            break;
        }
        default:
            break;
    }
}

static void render_top_toolbar(SDL_Renderer *ren, int ww, double sx, double sy,
                               bool usb_watch, bool show_bar, int hover_idx,
                               bool is_recording, bool always_on_top) {
    if (!show_bar) return;
    int bar_px = (int)llround(TOP_BAR_HEIGHT * sy);
    int rw = (int)llround(ww * sx);
    SDL_Rect bg = {0, 0, rw, bar_px};
    SDL_SetRenderDrawColor(ren, 24, 26, 32, 255);
    SDL_RenderFillRect(ren, &bg);

    // Subtle Apple 1px bottom hairline
    SDL_SetRenderDrawColor(ren, 52, 56, 66, 255);
    SDL_RenderDrawLine(ren, 0, bar_px - 1, rw, bar_px - 1);

    const ToolbarBtn *btns = usb_watch ? kWatchToolbarBtns : kFullToolbarBtns;
    int count = usb_watch ? (int)(sizeof(kWatchToolbarBtns) / sizeof(kWatchToolbarBtns[0]))
                          : (int)(sizeof(kFullToolbarBtns) / sizeof(kFullToolbarBtns[0]));
    int pad = 6;
    int usable_w = ww - pad * 2;
    if (usable_w < count * 20) usable_w = count * 20;
    int btn_w = usable_w / count;
    if (btn_w > 38) btn_w = 38;
    int total_w = btn_w * count;
    int start_x = (ww - total_w) / 2;

    for (int i = 0; i < count; i++) {
        int bx = start_x + i * btn_w;
        int rx = (int)llround((bx + 2) * sx);
        int ry = (int)llround(4 * sy);
        int bw = (int)llround((btn_w - 4) * sx);
        int bh = (int)llround((TOP_BAR_HEIGHT - 8) * sy);
        bool active_rec = (btns[i].action == TB_REC && is_recording);
        bool active_top = (btns[i].action == TB_TOP && always_on_top);

        if (active_rec) {
            SDL_Rect pill = {rx, ry, bw, bh};
            SDL_SetRenderDrawColor(ren, 255, 69, 58, 72);
            SDL_RenderFillRect(ren, &pill);
        } else if (active_top) {
            SDL_Rect pill = {rx, ry, bw, bh};
            SDL_SetRenderDrawColor(ren, 10, 132, 255, 84);
            SDL_RenderFillRect(ren, &pill);
        } else if (i == hover_idx) {
            SDL_Rect pill = {rx, ry, bw, bh};
            SDL_SetRenderDrawColor(ren, 255, 255, 255, 34);
            SDL_RenderFillRect(ren, &pill);
        }

        if (active_rec) {
            SDL_SetRenderDrawColor(ren, 255, 69, 58, 255);
        } else if (active_top) {
            SDL_SetRenderDrawColor(ren, 74, 168, 255, 255);
        } else if (i == hover_idx) {
            SDL_SetRenderDrawColor(ren, 255, 255, 255, 255);
        } else {
            SDL_SetRenderDrawColor(ren, 205, 210, 222, 235);
        }
        int cx = (int)llround((bx + btn_w * 0.5) * sx);
        int cy = (int)llround((TOP_BAR_HEIGHT * 0.5) * sy);
        draw_toolbar_icon(ren, btns[i].action, cx, cy, sx);
    }
}

static void build_desktop_path(const char *prefix, const char *ext, char *out, size_t cap) {
    time_t now = time(NULL);
    struct tm tmv;
#ifdef _WIN32
    localtime_s(&tmv, &now);
#else
    localtime_r(&now, &tmv);
#endif
    char stamp[32];
    strftime(stamp, sizeof(stamp), "%Y%m%d_%H%M%S", &tmv);
    const char *home = getenv("HOME");
#ifdef _WIN32
    if (!home || !home[0]) home = getenv("USERPROFILE");
    if (home && home[0]) snprintf(out, cap, "%s\\Desktop\\%s_%s.%s", home, prefix, stamp, ext);
    else snprintf(out, cap, "%s_%s.%s", prefix, stamp, ext);
#else
    if (home && home[0]) snprintf(out, cap, "%s/Desktop/%s_%s.%s", home, prefix, stamp, ext);
    else snprintf(out, cap, "%s_%s.%s", prefix, stamp, ext);
#endif
}

static bool save_screenshot_png(const char *host, int port, const char *token, char *out_name, size_t cap) {
    int st = 0;
    uint8_t *body = NULL;
    size_t len = 0;
    if (!net_http_request(host, port, token, "GET", "/screenshot", NULL, 6000, &st, &body, &len) || st != 200 || len < 64) {
        free(body);
        return false;
    }
    char full_path[1024];
    build_desktop_path("ios_scrcpy", "png", full_path, sizeof(full_path));
    FILE *fp = fopen(full_path, "wb");
    if (!fp) {
        snprintf(full_path, sizeof(full_path), "ios_scrcpy_shot.png");
        fp = fopen(full_path, "wb");
    }
    bool ok = false;
    if (fp) {
        ok = (fwrite(body, 1, len, fp) == len);
        fclose(fp);
    }
    free(body);
    if (ok && out_name) snprintf(out_name, cap, "%s", full_path);
    return ok;
}

#ifdef _WIN32
#include <windows.h>
static int run_hidden_cmd(const char *cmdline, bool wait_done) {
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    ZeroMemory(&pi, sizeof(pi));
    char buf[2400];
    snprintf(buf, sizeof(buf), "%s", cmdline);
    if (!CreateProcessA(NULL, buf, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        return -1;
    }
    int rc = 0;
    if (wait_done) {
        WaitForSingleObject(pi.hProcess, 120000);
        DWORD exit_code = 1;
        if (GetExitCodeProcess(pi.hProcess, &exit_code)) rc = (int)exit_code;
        else rc = -1;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return rc;
}
#endif

static bool remux_h264_to_mp4(const char *h264_path, char *out_mp4, size_t cap) {
    size_t len = strlen(h264_path);
    if (len < 6 || cap < len + 4) return false;
    snprintf(out_mp4, cap, "%.*s.mp4", (int)(len - 5), h264_path);
    char cmd[2200];
#ifdef _WIN32
    snprintf(cmd, sizeof(cmd), "ffmpeg -y -hide_banner -loglevel error -f h264 -r 60 -i \"%s\" -c:v copy -movflags +faststart \"%s\"", h264_path, out_mp4);
    if (run_hidden_cmd(cmd, true) == 0) {
        remove(h264_path);
        return true;
    }
#else
    snprintf(cmd, sizeof(cmd), "ffmpeg -y -hide_banner -loglevel error -f h264 -r 60 -i \"%s\" -c:v copy -movflags +faststart \"%s\" >/dev/null 2>&1", h264_path, out_mp4);
    if (system(cmd) == 0) {
        remove(h264_path);
        return true;
    }
#endif
    snprintf(out_mp4, cap, "%s", h264_path);
    return false;
}

typedef struct HealthState {
    bool agent_ok;
    double screen_w;
    double screen_h;
    char version[32];
    char transport[32];
    char device_name[64];
    char frontmost[128];
} HealthState;

static void query_health_and_frontmost(const char *host, int port, const char *token, HealthState *hs) {
    int st = 0;
    uint8_t *body = NULL;
    size_t len = 0;
    if (net_http_request(host, port, token, "GET", "/health", NULL, 2500, &st, &body, &len) && st == 200 && body) {
        bool ok = false;
        net_json_get_bool((const char *)body, "ok", &ok);
        hs->agent_ok = ok;
        net_json_get_string((const char *)body, "version", hs->version, sizeof(hs->version));
        net_json_get_string((const char *)body, "transport", hs->transport, sizeof(hs->transport));
        net_json_get_string((const char *)body, "device_name", hs->device_name, sizeof(hs->device_name));
        double sw = 0, sh = 0;
        if (net_json_get_double((const char *)body, "width", &sw) &&
            net_json_get_double((const char *)body, "height", &sh) && sw > 100 && sh > 100) {
            hs->screen_w = sw < sh ? sw : sh;
            hs->screen_h = sw > sh ? sw : sh;
        }
    } else {
        hs->agent_ok = false;
    }
    free(body);

    body = NULL;
    if (net_http_request(host, port, token, "GET", "/frontmost", NULL, 2500, &st, &body, &len) && st == 200 && body) {
        net_json_get_string((const char *)body, "frontmost_bundle_id", hs->frontmost, sizeof(hs->frontmost));
    }
    free(body);
}

typedef struct FrontmostPoller {
    char host[256];
    int port;
    char token[128];
    SDL_mutex *mutex;
    SDL_Thread *thread;
    volatile bool stop;
    char frontmost[128];
} FrontmostPoller;

static int frontmost_poller_fn(void *userdata) {
    FrontmostPoller *fp = (FrontmostPoller *)userdata;
    uint32_t waited = 4000;
    while (!fp->stop) {
        if (waited >= 4000) {
            waited = 0;
            int st = 0;
            uint8_t *body = NULL;
            if (net_http_request(fp->host, fp->port, fp->token, "GET", "/frontmost", NULL, 1500, &st, &body, NULL) && st == 200 && body) {
                char bid[128] = "";
                net_json_get_string((const char *)body, "frontmost_bundle_id", bid, sizeof(bid));
                SDL_LockMutex(fp->mutex);
                snprintf(fp->frontmost, sizeof(fp->frontmost), "%s", bid);
                SDL_UnlockMutex(fp->mutex);
            }
            free(body);
        }
        SDL_Delay(200);
        waited += 200;
    }
    return 0;
}

static int run_self_test(const char *host, int port, const char *token) {
    // 1. Portrait coordinate math (0 deg)
    MappedPoint p1 = map_window_to_ios_rot(0, 0, 390, 844, 720, 1558, 0, 390, 844);
    if (!p1.inside || fabs(p1.x - 0) > 1 || fabs(p1.y - 0) > 1) {
        fprintf(stderr, "FAIL portrait top-left\n");
        return 11;
    }
    MappedPoint p2 = map_window_to_ios_rot(390, 844, 390, 844, 720, 1558, 0, 390, 844);
    if (!p2.inside || fabs(p2.x - 390) > 1 || fabs(p2.y - 844) > 1) {
        fprintf(stderr, "FAIL portrait bottom-right\n");
        return 12;
    }
    // 2. Pillarbox wide window
    MappedPoint p3 = map_window_to_ios_rot(20, 422, 800, 844, 720, 1558, 0, 390, 844);
    if (p3.inside) {
        fprintf(stderr, "FAIL pillarbox outside\n");
        return 13;
    }
    MappedPoint p4 = map_window_to_ios_rot(400, 422, 800, 844, 720, 1558, 0, 390, 844);
    if (!p4.inside || fabs(p4.x - 195) > 1 || fabs(p4.y - 422) > 1) {
        fprintf(stderr, "FAIL pillarbox center\n");
        return 14;
    }
    // 3. Auto-rotation inverse mapping (90 deg CW: rotated top-left (0,0) -> portrait bottom-left (0,844))
    MappedPoint p5 = map_window_to_ios_rot(0, 0, 844, 390, 720, 1558, 90, 390, 844);
    if (!p5.inside || fabs(p5.x - 0) > 1 || fabs(p5.y - 844) > 1) {
        fprintf(stderr, "FAIL rot90 top-left: (%.1f, %.1f)\n", p5.x, p5.y);
        return 15;
    }
    // 270 deg CW: rotated top-left (0,0) -> portrait top-right (390,0)
    MappedPoint p6 = map_window_to_ios_rot(0, 0, 844, 390, 720, 1558, 270, 390, 844);
    if (!p6.inside || fabs(p6.x - 390) > 1 || fabs(p6.y - 0) > 1) {
        fprintf(stderr, "FAIL rot270 top-left: (%.1f, %.1f)\n", p6.x, p6.y);
        return 18;
    }
    // 4. UTF-8 JSON escaping
    char *esc = net_json_escape("a\"b\\c\n中文");
    bool esc_ok = (esc && strcmp(esc, "a\\\"b\\\\c\\n中文") == 0);
    free(esc);
    if (!esc_ok) {
        fprintf(stderr, "FAIL json escape\n");
        return 16;
    }
    // 5. H.264 decoder check (Apple VideoToolbox on macOS, FFmpeg libavcodec on Win/Linux)
    const char *dec_backend = "ffmpeg";
    if (!video_decoder_self_test(&dec_backend)) {
        fprintf(stderr, "FAIL h264 decoder missing (%s)\n", dec_backend);
        return 17;
    }
    // 6. Optional live agent health check
    HealthState hs;
    memset(&hs, 0, sizeof(hs));
    hs.screen_w = 390;
    hs.screen_h = 844;
    if (host && host[0]) {
        query_health_and_frontmost(host, port, token, &hs);
    }

    SDL_version sv;
    SDL_GetVersion(&sv);
    printf("{\"ok\":true,\"engine\":\"sdl2_%s\",\"h264_decoder\":\"%s\",\"sdl_version\":\"%u.%u.%u\","
           "\"ffmpeg_h264\":true,\"usb_watch_supported\":%s,\"usbmux_direct\":true,\"rotation_math\":\"pass\","
           "\"coord_math\":\"pass\",\"json_escape\":\"pass\","
           "\"keyboard_ime\":\"SDL_StartTextInput\",\"agent_ok\":%s,\"agent_version\":\"%s\",\"transport\":\"%s\"}\n",
           dec_backend,
           dec_backend,
           sv.major, sv.minor, sv.patch,
           video_usb_watch_supported() ? "true" : "false",
           hs.agent_ok ? "true" : "false",
           hs.version,
           hs.transport);
    return 0;
}

static void print_usage(const char *prog) {
    printf("ios-scrcpy — Cross-platform Native 60 FPS iOS Mirror & Controller (SDL2 + FFmpeg + Direct usbmuxd)\n"
           "Usage:\n"
           "  %s [--wifi | --usb | --udid UDID | --agent-url URL] [--token TOKEN]\n"
           "     [--title NAME] [--pos-x X --pos-y Y] [--sync-hub http://127.0.0.1:PORT/event]\n"
           "     [--fps 60] [--width 720] [--bitrate 4500000] [--max-height 820]\n"
           "     [--always-on-top] [--invert-scroll] [--self-test]\n\n"
           "Controls:\n"
           "  Click=Tap | Drag=Swipe | Wheel=Scroll | RightClick=Home | Drop .ipa=Install\n"
           "  Type directly (English / Chinese IME) | Ctrl/Cmd+V=Paste | Ctrl/Cmd+C=Copy from iPhone\n"
#ifdef __APPLE__
           "  Cmd+B Back | Cmd+H Home | Cmd+M Recents | Cmd+N Notif | Cmd+K ControlCenter | Cmd+=/Cmd+- Vol\n"
           "  Cmd+L Lock | Cmd+U Wake | Cmd+S Shot | Cmd+E Record MP4 | Cmd+T Top | Cmd+1 1:1 | Cmd+2/3/4/5 Quality | Cmd+/ Bar | Cmd+R Reconnect | Cmd+Q Quit\n",
#else
           "  Alt+B Back | Alt+H Home | Alt+M Recents | Alt+N Notif | Alt+K ControlCenter | Alt+=/Alt+- Vol\n"
           "  Alt+L Lock | Alt+U Wake | Alt+S Shot | Alt+E Record MP4 | Alt+T Top | Alt+1 1:1 | Alt+2/3/4/5 Quality | Alt+/ Bar | Alt+R Reconnect | Alt+Q Quit\n",
#endif
           prog);
}

int main(int argc, char **argv) {
    if (!net_init()) {
        fprintf(stderr, "[ERROR] Network initialization failed\n");
        return 1;
    }

    char agent_url[512] = "";
    char token[128] = "";
    char sync_hub[256] = "";
    char custom_title[128] = "";
    char device_name[128] = "";
    char usb_udid[128] = "";
    bool prefer_wifi = false;
    bool prefer_usb = false;
    bool usb_watch = false;
    bool always_on_top = false;
    bool invert_scroll = false;
    bool self_test = false;
    int target_fps = 60;
    int stream_width = 3840;
    int bitrate = 16000000;
    int max_height = 820;
    int pos_x = SDL_WINDOWPOS_CENTERED;
    int pos_y = SDL_WINDOWPOS_CENTERED;

    const char *env_tok = getenv("IOS_RE_AGENT_TOKEN");
    if (env_tok && env_tok[0]) snprintf(token, sizeof(token), "%s", env_tok);

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            net_cleanup();
            return 0;
        } else if (strcmp(argv[i], "--agent-url") == 0 && i + 1 < argc) {
            snprintf(agent_url, sizeof(agent_url), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            snprintf(token, sizeof(token), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--udid") == 0 && i + 1 < argc) {
            snprintf(usb_udid, sizeof(usb_udid), "%s", argv[++i]);
            prefer_usb = true;
        } else if (strcmp(argv[i], "--usb") == 0) {
            prefer_usb = true;
        } else if (strcmp(argv[i], "--usb-watch") == 0) {
            usb_watch = true;
        } else if (strcmp(argv[i], "--device-name") == 0 && i + 1 < argc) {
            snprintf(device_name, sizeof(device_name), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--wifi") == 0) {
            prefer_wifi = true;
        } else if (strcmp(argv[i], "--title") == 0 && i + 1 < argc) {
            snprintf(custom_title, sizeof(custom_title), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--sync-hub") == 0 && i + 1 < argc) {
            snprintf(sync_hub, sizeof(sync_hub), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--pos-x") == 0 && i + 1 < argc) {
            pos_x = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--pos-y") == 0 && i + 1 < argc) {
            pos_y = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--fps") == 0 && i + 1 < argc) {
            target_fps = atoi(argv[++i]);
            if (target_fps < 5) target_fps = 5;
            if (target_fps > 60) target_fps = 60;
        } else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) {
            stream_width = atoi(argv[++i]);
            if (stream_width < 240) stream_width = 240;
            if (stream_width > 3840) stream_width = 3840;
        } else if (strcmp(argv[i], "--bitrate") == 0 && i + 1 < argc) {
            bitrate = atoi(argv[++i]);
            if (bitrate < 400000) bitrate = 400000;
            if (bitrate > 20000000) bitrate = 20000000;
        } else if (strcmp(argv[i], "--max-height") == 0 && i + 1 < argc) {
            max_height = atoi(argv[++i]);
            if (max_height < 420) max_height = 420;
        } else if (strcmp(argv[i], "--always-on-top") == 0) {
            always_on_top = true;
        } else if (strcmp(argv[i], "--invert-scroll") == 0) {
            invert_scroll = true;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
        }
    }

    if (!usb_watch && !agent_url[0]) {
        if (prefer_usb) {
            snprintf(agent_url, sizeof(agent_url), "usbmux://%s", usb_udid[0] ? usb_udid : "auto");
        } else if (prefer_wifi) {
            if (!net_load_saved_wifi_profile(agent_url, sizeof(agent_url), token, sizeof(token))) {
                fprintf(stderr, "[ERROR] No saved Wi-Fi profile (~/.ios_re_wifi.json).\n");
                net_cleanup();
                return 2;
            }
        } else {
            // Zero-iproxy auto-discovery: direct usbmuxd USB -> saved Wi-Fi -> localhost:8099
            net_sock_t test_usb = net_connect_usbmux("auto", 8099, 800);
            if (test_usb != NET_INVALID_SOCK) {
                net_close_sock(test_usb);
                snprintf(agent_url, sizeof(agent_url), "usbmux://auto");
            } else if (!net_load_saved_wifi_profile(agent_url, sizeof(agent_url), token, sizeof(token))) {
                snprintf(agent_url, sizeof(agent_url), "http://127.0.0.1:8099");
            }
        }
    }

    char host[256] = "127.0.0.1";
    int port = 8099;
    if (agent_url[0]) {
        net_parse_url(agent_url, host, sizeof(host), &port);
    }

    if (self_test) {
        int rc = run_self_test(host, port, token);
        net_cleanup();
        return rc;
    }

    if (usb_watch && !video_usb_watch_supported()) {
        fprintf(stderr, "[ERROR] --usb-watch (unjailbroken CoreMediaIO) is only supported on macOS.\n");
        net_cleanup();
        return 2;
    }

    SDL_SetMainReady();
    SDL_SetHint(SDL_HINT_RENDER_SCALE_QUALITY, "best");
#ifdef SDL_HINT_IME_SHOW_UI
    SDL_SetHint(SDL_HINT_IME_SHOW_UI, "1");
#endif
    if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_EVENTS) != 0) {
        fprintf(stderr, "[ERROR] SDL_Init failed: %s\n", SDL_GetError());
        net_cleanup();
        return 1;
    }

    HealthState hs;
    memset(&hs, 0, sizeof(hs));
    hs.screen_w = 390.0;
    hs.screen_h = 844.0;
    if (!usb_watch) {
        query_health_and_frontmost(host, port, token, &hs);
    }

    SDL_Rect usable = {0, 0, 1280, 860};
    if (SDL_GetDisplayUsableBounds(0, &usable) == 0 && usable.h > 460) {
        if (max_height > usable.h - 60) max_height = usable.h - 60;
    }
    int init_h = max_height;
    int init_w = (int)llround((double)init_h * (hs.screen_w / hs.screen_h));
    if (init_w < 280) init_w = 280;
    bool show_toolbar = true;
    int init_win_h = init_h + TOP_BAR_HEIGHT;

    uint32_t win_flags = SDL_WINDOW_SHOWN | SDL_WINDOW_RESIZABLE | SDL_WINDOW_ALLOW_HIGHDPI;
    if (always_on_top) win_flags |= SDL_WINDOW_ALWAYS_ON_TOP;

    const char *base_label = custom_title[0] ? custom_title : (device_name[0] ? device_name : (hs.device_name[0] ? hs.device_name : "MuScrcpy"));
    SDL_Window *win = SDL_CreateWindow(base_label, pos_x, pos_y, init_w, init_win_h, win_flags);
    if (!win) {
        fprintf(stderr, "[ERROR] SDL_CreateWindow failed: %s\n", SDL_GetError());
        SDL_Quit();
        net_cleanup();
        return 1;
    }
    SDL_SetWindowMinimumSize(win, 260, 354);

    SDL_Renderer *ren = SDL_CreateRenderer(win, -1, SDL_RENDERER_ACCELERATED | SDL_RENDERER_PRESENTVSYNC);
    if (!ren) ren = SDL_CreateRenderer(win, -1, SDL_RENDERER_ACCELERATED);
    if (!ren) ren = SDL_CreateRenderer(win, -1, SDL_RENDERER_SOFTWARE);
    if (!ren) {
        SDL_DestroyWindow(win);
        SDL_Quit();
        net_cleanup();
        return 1;
    }
    SDL_SetRenderDrawBlendMode(ren, SDL_BLENDMODE_BLEND);

    if (!usb_watch) {
        SDL_StartTextInput();
        SDL_Rect ime_rect = {init_w / 2 - 40, init_h - 40, 80, 24};
        SDL_SetTextInputRect(&ime_rect);
    }

    uint32_t ev_new_frame = SDL_RegisterEvents(1);
    InputQueue *iq = usb_watch ? NULL : input_queue_create(host, port, token, sync_hub);
    VideoStream *vs = usb_watch
        ? video_stream_create_usb_watch(device_name, ev_new_frame)
        : video_stream_create(host, port, token, target_fps, stream_width, bitrate, ev_new_frame);

    FrontmostPoller fp;
    memset(&fp, 0, sizeof(fp));
    fp.mutex = SDL_CreateMutex();
    if (!usb_watch) {
        snprintf(fp.host, sizeof(fp.host), "%s", host);
        fp.port = port;
        snprintf(fp.token, sizeof(fp.token), "%s", token);
        snprintf(fp.frontmost, sizeof(fp.frontmost), "%s", hs.frontmost);
        fp.thread = SDL_CreateThread(frontmost_poller_fn, "ios_scrcpy_meta", &fp);
    }

    VideoFrame *frame = video_frame_alloc();
    SDL_Texture *tex = NULL;
    int tex_w = 0, tex_h = 0;
    int cur_rot_deg = 0;
    uint32_t tex_fmt = 0;
    bool snapped_aspect = false;
    bool is_recording = false;

    bool dragging = false;
    bool live_touch_active = false;
    bool pinch_active = false;
    double drag_start_wx = 0, drag_start_wy = 0, drag_cur_wx = 0, drag_cur_wy = 0;
    MappedPoint drag_start_ios = {0, 0, 0, 0, false};
    uint32_t drag_start_ticks = 0;
    uint32_t last_move_ticks = 0;
    double pinch_cx = 195.0, pinch_cy = 422.0, pinch_r = 80.0;
    uint32_t wheel_pinch_ticks = 0;

    bool has_ripple = false;
    double ripple_wx = 0, ripple_wy = 0;
    uint32_t ripple_start_ticks = 0;

    double hover_ix = 0, hover_iy = 0;
    bool hover_inside = false;

    double scroll_accum_x = 0, scroll_accum_y = 0;
    MappedPoint scroll_anchor = {0, 0, 0, 0, false};
    uint32_t scroll_last_ticks = 0;

    bool ime_composing = false;
    int toolbar_hover_idx = -1;
    const char *toolbar_hover_tip = NULL;
    uint32_t last_title_ticks = 0;
    char toast_title[320] = "";
    uint32_t toast_until = 0;

    bool running = true;
    while (running) {
        SDL_Event e;
        if (SDL_WaitEventTimeout(&e, 16)) {
            do {
                if (e.type == SDL_QUIT) {
                    running = false;
                } else if (e.type == ev_new_frame) {
                    int new_rot = cur_rot_deg;
                    if (video_stream_take_frame(vs, frame, &new_rot)) {
                        bool rot_changed = (new_rot != cur_rot_deg);
                        cur_rot_deg = new_rot;
                        uint32_t need_fmt = (frame->format == VIDEO_FMT_NV12) ? SDL_PIXELFORMAT_NV12 : SDL_PIXELFORMAT_IYUV;
                        if (!tex || tex_w != frame->width || tex_h != frame->height || tex_fmt != need_fmt) {
                            if (tex) SDL_DestroyTexture(tex);
                            tex = SDL_CreateTexture(ren, need_fmt, SDL_TEXTUREACCESS_STREAMING, frame->width, frame->height);
                            tex_w = frame->width;
                            tex_h = frame->height;
                            tex_fmt = need_fmt;
                        }
                        if ((!snapped_aspect || rot_changed) && tex_w > 0 && tex_h > 0) {
                            snapped_aspect = true;
                            int cur_tb = show_toolbar ? TOP_BAR_HEIGHT : 0;
                            bool swapped = (cur_rot_deg == 90 || cur_rot_deg == 270);
                            double dw = swapped ? (double)tex_h : (double)tex_w;
                            double dh = swapped ? (double)tex_w : (double)tex_h;
                            int cw = 0, ch = 0;
                            SDL_GetWindowSize(win, &cw, &ch);
                            int target_stage_h = swapped ? (int)llround((double)max_height * (dh / dw) * 0.85) : max_height;
                            if (target_stage_h < 340) target_stage_h = 340;
                            if (target_stage_h > usable.h - 60 - cur_tb) target_stage_h = usable.h - 60 - cur_tb;
                            int target_w = (int)llround((double)target_stage_h * (dw / dh));
                            if (target_w > usable.w - 60) {
                                target_w = usable.w - 60;
                                target_stage_h = (int)llround((double)target_w * (dh / dw));
                            }
                            int target_h = target_stage_h + cur_tb;
                            if (target_w >= 260 && target_h >= 260 && (cw != target_w || ch != target_h)) {
                                SDL_SetWindowSize(win, target_w, target_h);
                            }
                        }
                        if (tex) {
                            if (need_fmt == SDL_PIXELFORMAT_NV12) {
#if SDL_VERSION_ATLEAST(2, 0, 12)
                                SDL_UpdateNVTexture(tex, NULL, frame->plane0, frame->stride0,
                                                    frame->plane1, frame->stride1);
#else
                                void *pixels = NULL;
                                int pitch = 0;
                                if (SDL_LockTexture(tex, NULL, &pixels, &pitch) == 0 && pixels && pitch > 0) {
                                    uint8_t *dst_y = (uint8_t *)pixels;
                                    int h = frame->height;
                                    int w = frame->width;
                                    size_t y_bytes = (size_t)(w < pitch ? w : pitch);
                                    for (int r = 0; r < h; ++r) {
                                        memcpy(dst_y + (size_t)r * (size_t)pitch,
                                               frame->plane0 + (size_t)r * (size_t)frame->stride0,
                                               y_bytes);
                                    }
                                    uint8_t *dst_uv = dst_y + (size_t)h * (size_t)pitch;
                                    int uv_h = (h + 1) / 2;
                                    int uv_w = ((w + 1) / 2) * 2;
                                    size_t uv_bytes = (size_t)(uv_w < pitch ? uv_w : pitch);
                                    for (int r = 0; r < uv_h; ++r) {
                                        memcpy(dst_uv + (size_t)r * (size_t)pitch,
                                               frame->plane1 + (size_t)r * (size_t)frame->stride1,
                                               uv_bytes);
                                    }
                                    SDL_UnlockTexture(tex);
                                }
#endif
                            } else {
                                SDL_UpdateYUVTexture(tex, NULL,
                                                     frame->plane0, frame->stride0,
                                                     frame->plane1, frame->stride1,
                                                     frame->plane2, frame->stride2);
                            }
                        }
                    }
                } else if (e.type == SDL_DROPFILE) {
                    char *dropped = e.drop.file;
                    if (dropped && strstr(dropped, ".ipa")) {
                        snprintf(toast_title, sizeof(toast_title), "正在安装 %s ...", dropped);
                        toast_until = SDL_GetTicks() + 4000;
                        char icmd[1400];
#ifdef _WIN32
                        if (usb_udid[0]) {
                            snprintf(icmd, sizeof(icmd), "pymobiledevice3 apps install --udid \"%s\" \"%s\"", usb_udid, dropped);
                        } else {
                            snprintf(icmd, sizeof(icmd), "pymobiledevice3 apps install \"%s\"", dropped);
                        }
                        (void)run_hidden_cmd(icmd, false);
#else
                        if (usb_udid[0]) {
                            snprintf(icmd, sizeof(icmd), "pymobiledevice3 apps install --udid \"%s\" \"%s\" >/dev/null 2>&1 &", usb_udid, dropped);
                        } else {
                            snprintf(icmd, sizeof(icmd), "pymobiledevice3 apps install \"%s\" >/dev/null 2>&1 &", dropped);
                        }
                        (void)system(icmd);
#endif
                    }
                    SDL_free(dropped);
                } else if (e.type == SDL_WINDOWEVENT) {
                    if (e.window.event == SDL_WINDOWEVENT_SIZE_CHANGED) {
                        SDL_Rect r = {e.window.data1 / 2 - 40, e.window.data2 - 40, 80, 24};
                        SDL_SetTextInputRect(&r);
                    } else if (e.window.event == SDL_WINDOWEVENT_FOCUS_GAINED) {
                        if (!usb_watch) SDL_StartTextInput();
                    } else if (e.window.event == SDL_WINDOWEVENT_LEAVE) {
                        toolbar_hover_idx = -1;
                        toolbar_hover_tip = NULL;
                    }
                } else if (e.type == SDL_MOUSEMOTION) {
                    int ww = 0, wh = 0;
                    SDL_GetWindowSize(win, &ww, &wh);
                    int tb_h = show_toolbar ? TOP_BAR_HEIGHT : 0;
                    const ToolbarBtn *hbtn = NULL;
                    int hidx = toolbar_hit_test(e.motion.x, e.motion.y, ww, usb_watch, show_toolbar, &hbtn);
                    if (hidx != toolbar_hover_idx) {
                        toolbar_hover_idx = hidx;
                        toolbar_hover_tip = hbtn ? hbtn->tooltip : NULL;
                        last_title_ticks = 0; // Update window title immediately on button hover
                    }
                    if (!iq || (e.motion.y < tb_h && !dragging)) {
                        hover_inside = false;
                        continue;
                    }
                    int stage_h = wh - tb_h;
                    if (stage_h < 40) stage_h = 40;
                    MappedPoint mp = map_window_to_ios_rot(e.motion.x, e.motion.y - tb_h, ww, stage_h,
                                                           tex_w > 0 ? tex_w : hs.screen_w,
                                                           tex_h > 0 ? tex_h : hs.screen_h,
                                                           cur_rot_deg, hs.screen_w, hs.screen_h);
                    hover_ix = mp.x;
                    hover_iy = mp.y;
                    hover_inside = mp.inside;
                    if (dragging) {
                        drag_cur_wx = e.motion.x;
                        drag_cur_wy = e.motion.y;
                        uint32_t now_t = SDL_GetTicks();
                        if ((live_touch_active || pinch_active) && (now_t - last_move_ticks >= 14)) {
                            last_move_ticks = now_t;
                            if (pinch_active) {
                                double x2 = 2.0 * pinch_cx - mp.x;
                                double y2 = 2.0 * pinch_cy - mp.y;
                                if (x2 < 4.0) x2 = 4.0; else if (x2 > hs.screen_w - 4.0) x2 = hs.screen_w - 4.0;
                                if (y2 < 4.0) y2 = 4.0; else if (y2 > hs.screen_h - 4.0) y2 = hs.screen_h - 4.0;
                                input_queue_live_multitouch(iq, "m", mp.x, mp.y, x2, y2);
                            } else {
                                input_queue_live_touch(iq, "m", mp.x, mp.y);
                            }
                        }
                    }
                } else if (e.type == SDL_MOUSEBUTTONDOWN) {
                    int ww = 0, wh = 0;
                    SDL_GetWindowSize(win, &ww, &wh);
                    int tb_h = show_toolbar ? TOP_BAR_HEIGHT : 0;
                    if (e.button.button == SDL_BUTTON_LEFT && show_toolbar && e.button.y < tb_h) {
                        const ToolbarBtn *cbtn = NULL;
                        if (toolbar_hit_test(e.button.x, e.button.y, ww, usb_watch, show_toolbar, &cbtn) >= 0 && cbtn) {
                            bool shift_held = (SDL_GetModState() & KMOD_SHIFT) != 0;
                            switch (cbtn->action) {
                                case TB_BACK:
                                    if (iq) input_queue_swipe(iq, 6.0, hs.screen_h * 0.5, hs.screen_w * 0.68, hs.screen_h * 0.5,
                                                              6.0 / hs.screen_w, 0.5, 0.68, 0.5, 0.22, 10);
                                    break;
                                case TB_HOME:
                                    if (iq) input_queue_press(iq, "home");
                                    break;
                                case TB_RECENTS:
                                    if (iq) input_queue_swipe(iq, hs.screen_w * 0.5, hs.screen_h - 8.0, hs.screen_w * 0.5, hs.screen_h * 0.55,
                                                              0.5, 0.99, 0.5, 0.55, 0.42, 16);
                                    break;
                                case TB_VOL_UP:
                                    if (iq) input_queue_press(iq, "volume_up");
                                    break;
                                case TB_VOL_DOWN:
                                    if (iq) input_queue_press(iq, "volume_down");
                                    break;
                                case TB_SHOT:
                                    if (iq) {
                                        char saved[256] = "";
                                        if (save_screenshot_png(host, port, token, saved, sizeof(saved))) {
                                            snprintf(toast_title, sizeof(toast_title), "已保存截图 -> %s", saved);
                                            toast_until = SDL_GetTicks() + 2500;
                                            last_title_ticks = 0;
                                        }
                                    }
                                    break;
                                case TB_REC:
                                    if (iq) {
                                        if (!is_recording) {
                                            char rec_p[512];
                                            build_desktop_path("ios_scrcpy_rec", "h264", rec_p, sizeof(rec_p));
                                            if (video_stream_start_recording(vs, rec_p)) {
                                                is_recording = true;
                                                snprintf(toast_title, sizeof(toast_title), "● 开始无损录屏（再点红点停止保存 MP4）");
                                                toast_until = SDL_GetTicks() + 2500;
                                                last_title_ticks = 0;
                                            }
                                        } else {
                                            char raw_p[512] = "", final_p[512] = "";
                                            if (video_stream_stop_recording(vs, raw_p, sizeof(raw_p))) {
                                                is_recording = false;
                                                remux_h264_to_mp4(raw_p, final_p, sizeof(final_p));
                                                snprintf(toast_title, sizeof(toast_title), "已保存录屏 -> %s", final_p);
                                                toast_until = SDL_GetTicks() + 3000;
                                                last_title_ticks = 0;
                                            }
                                        }
                                    }
                                    break;
                                case TB_LOCK:
                                    if (iq) {
                                        if (shift_held) input_queue_wake(iq);
                                        else input_queue_press(iq, "lock");
                                    }
                                    break;
                                case TB_TOP:
                                    always_on_top = !always_on_top;
#if SDL_VERSION_ATLEAST(2, 0, 16)
                                    SDL_SetWindowAlwaysOnTop(win, always_on_top ? SDL_TRUE : SDL_FALSE);
#endif
                                    snprintf(toast_title, sizeof(toast_title), always_on_top ? "已开启窗口置顶" : "已取消窗口置顶");
                                    toast_until = SDL_GetTicks() + 1400;
                                    last_title_ticks = 0;
                                    break;
                                case TB_RECONNECT:
                                    video_stream_destroy(vs);
                                    is_recording = false;
                                    vs = usb_watch
                                        ? video_stream_create_usb_watch(device_name, ev_new_frame)
                                        : video_stream_create(host, port, token, target_fps, stream_width, bitrate, ev_new_frame);
                                    snprintf(toast_title, sizeof(toast_title), "正在重新连接视频流...");
                                    toast_until = SDL_GetTicks() + 1500;
                                    last_title_ticks = 0;
                                    break;
                                default:
                                    break;
                            }
                        }
                        continue;
                    }
                    if (!iq) continue;
                    if (e.button.button == SDL_BUTTON_RIGHT) {
                        input_queue_press(iq, "home");
                    } else if (e.button.button == SDL_BUTTON_X1) {
                        input_queue_swipe(iq, 6.0, hs.screen_h * 0.5, hs.screen_w * 0.68, hs.screen_h * 0.5,
                                          6.0 / hs.screen_w, 0.5, 0.68, 0.5, 0.22, 10);
                    } else if (e.button.button == SDL_BUTTON_LEFT) {
                        int stage_h = wh - tb_h;
                        if (stage_h < 40) stage_h = 40;
                        MappedPoint mp = map_window_to_ios_rot(e.button.x, e.button.y - tb_h, ww, stage_h,
                                                               tex_w > 0 ? tex_w : hs.screen_w,
                                                               tex_h > 0 ? tex_h : hs.screen_h,
                                                               cur_rot_deg, hs.screen_w, hs.screen_h);
                        if (mp.inside) {
                            dragging = true;
                            drag_start_wx = drag_cur_wx = e.button.x;
                            drag_start_wy = drag_cur_wy = e.button.y;
                            drag_start_ios = mp;
                            drag_start_ticks = SDL_GetTicks();
                            last_move_ticks = drag_start_ticks;
                            bool live_ok = input_queue_live_touch_ready(iq);
                            bool alt_held = (SDL_GetModState() & KMOD_ALT) != 0;
                            live_touch_active = live_ok && !alt_held;
                            pinch_active = live_ok && alt_held;
                            if (pinch_active) {
                                pinch_cx = hs.screen_w * 0.5;
                                pinch_cy = hs.screen_h * 0.5;
                                double x2 = 2.0 * pinch_cx - mp.x;
                                double y2 = 2.0 * pinch_cy - mp.y;
                                if (x2 < 4.0) x2 = 4.0; else if (x2 > hs.screen_w - 4.0) x2 = hs.screen_w - 4.0;
                                if (y2 < 4.0) y2 = 4.0; else if (y2 > hs.screen_h - 4.0) y2 = hs.screen_h - 4.0;
                                input_queue_live_multitouch(iq, "d", mp.x, mp.y, x2, y2);
                            } else if (live_touch_active) {
                                input_queue_live_touch(iq, "d", mp.x, mp.y);
                            }
                        }
                    }
                } else if (e.type == SDL_MOUSEBUTTONUP && e.button.button == SDL_BUTTON_LEFT && dragging && iq) {
                    dragging = false;
                    int ww = 0, wh = 0;
                    SDL_GetWindowSize(win, &ww, &wh);
                    int tb_h = show_toolbar ? TOP_BAR_HEIGHT : 0;
                    int stage_h = wh - tb_h;
                    if (stage_h < 40) stage_h = 40;
                    MappedPoint end_ios = map_window_to_ios_rot(e.button.x, e.button.y - tb_h, ww, stage_h,
                                                                tex_w > 0 ? tex_w : hs.screen_w,
                                                                tex_h > 0 ? tex_h : hs.screen_h,
                                                                cur_rot_deg, hs.screen_w, hs.screen_h);
                    double dist = hypot(e.button.x - drag_start_wx, e.button.y - drag_start_wy);
                    double dt = (double)(SDL_GetTicks() - drag_start_ticks) / 1000.0;
                    if (pinch_active) {
                        pinch_active = false;
                        double x2 = 2.0 * pinch_cx - end_ios.x;
                        double y2 = 2.0 * pinch_cy - end_ios.y;
                        if (x2 < 4.0) x2 = 4.0; else if (x2 > hs.screen_w - 4.0) x2 = hs.screen_w - 4.0;
                        if (y2 < 4.0) y2 = 4.0; else if (y2 > hs.screen_h - 4.0) y2 = hs.screen_h - 4.0;
                        input_queue_live_multitouch(iq, "u", end_ios.x, end_ios.y, x2, y2);
                    } else if (live_touch_active) {
                        live_touch_active = false;
                        input_queue_live_touch(iq, "u", end_ios.x, end_ios.y);
                        if (dist < 8.0) {
                            has_ripple = true;
                            ripple_wx = e.button.x;
                            ripple_wy = e.button.y;
                            ripple_start_ticks = SDL_GetTicks();
                        }
                        input_queue_sync_only_gesture(iq, drag_start_ios.nx, drag_start_ios.ny,
                                                      end_ios.nx, end_ios.ny, dt < 0.05 ? 0.05 : dt, dist >= 8.0);
                    } else if (dist < 8.0) {
                        has_ripple = true;
                        ripple_wx = drag_start_wx;
                        ripple_wy = drag_start_wy;
                        ripple_start_ticks = SDL_GetTicks();
                        double hold = dt < 0.05 ? 0.05 : (dt > 2.0 ? 2.0 : dt);
                        input_queue_tap(iq, drag_start_ios.x, drag_start_ios.y, drag_start_ios.nx, drag_start_ios.ny, hold);
                    } else {
                        if (dt < 0.14) dt = 0.14;
                        if (dt > 0.90) dt = 0.90;
                        input_queue_swipe(iq, drag_start_ios.x, drag_start_ios.y, end_ios.x, end_ios.y,
                                          drag_start_ios.nx, drag_start_ios.ny, end_ios.nx, end_ios.ny, dt, 14);
                    }
                } else if (e.type == SDL_MOUSEWHEEL && iq) {
                    int mx = 0, my = 0, ww = 0, wh = 0;
                    SDL_GetMouseState(&mx, &my);
                    SDL_GetWindowSize(win, &ww, &wh);
                    int tb_h = show_toolbar ? TOP_BAR_HEIGHT : 0;
                    if (my < tb_h) continue;
                    int stage_h = wh - tb_h;
                    if (stage_h < 40) stage_h = 40;
                    MappedPoint mp = map_window_to_ios_rot(mx, my - tb_h, ww, stage_h,
                                                           tex_w > 0 ? tex_w : hs.screen_w,
                                                           tex_h > 0 ? tex_h : hs.screen_h,
                                                           cur_rot_deg, hs.screen_w, hs.screen_h);
                    if (mp.inside) {
                        bool ctrl_held = (SDL_GetModState() & KMOD_CTRL) != 0;
                        if (ctrl_held && input_queue_live_touch_ready(iq)) {
                            if (wheel_pinch_ticks == 0) {
                                pinch_cx = mp.x; pinch_cy = mp.y; pinch_r = 80.0;
                                input_queue_live_multitouch(iq, "d", pinch_cx - 56.0, pinch_cy - 56.0, pinch_cx + 56.0, pinch_cy + 56.0);
                            }
                            pinch_r += (double)e.wheel.y * 14.0;
                            if (pinch_r < 22.0) pinch_r = 22.0;
                            if (pinch_r > 200.0) pinch_r = 200.0;
                            double d = pinch_r * 0.7;
                            input_queue_live_multitouch(iq, "m", pinch_cx - d, pinch_cy - d, pinch_cx + d, pinch_cy + d);
                            wheel_pinch_ticks = SDL_GetTicks();
                        } else {
                            double dir = invert_scroll ? -1.0 : 1.0;
                            scroll_accum_x += (double)e.wheel.x * 48.0 * dir;
                            scroll_accum_y += (double)e.wheel.y * 48.0 * dir;
                            scroll_anchor = mp;
                            scroll_last_ticks = SDL_GetTicks();
                        }
                    }
                } else if (e.type == SDL_TEXTEDITING) {
                    ime_composing = (e.edit.text[0] != '\0');
                } else if (e.type == SDL_TEXTINPUT && iq) {
                    ime_composing = false;
                    if (e.text.text[0] != '\0') {
                        input_queue_type(iq, e.text.text, "auto");
                    }
                } else if (e.type == SDL_KEYDOWN) {
                    if (ime_composing) continue;
                    SDL_Keycode sym = e.key.keysym.sym;
                    uint16_t mod = e.key.keysym.mod;
                    bool ctrl = (mod & KMOD_CTRL) != 0;
                    bool gui = (mod & KMOD_GUI) != 0;
                    bool alt = (mod & KMOD_ALT) != 0;
                    bool shift = (mod & KMOD_SHIFT) != 0;
#ifdef __APPLE__
                    bool app_mod = gui && !ctrl && !alt;
                    bool edit_mod = gui && !ctrl && !alt;
#else
                    bool app_mod = alt && !ctrl && !gui;
                    bool edit_mod = ctrl && !alt && !gui;
#endif
                    if (app_mod) {
                        if (sym == SDLK_q || sym == SDLK_w) {
                            running = false;
                            continue;
                        } else if (sym == SDLK_t) {
                            always_on_top = !always_on_top;
#if SDL_VERSION_ATLEAST(2, 0, 16)
                            SDL_SetWindowAlwaysOnTop(win, always_on_top ? SDL_TRUE : SDL_FALSE);
#endif
                            snprintf(toast_title, sizeof(toast_title), always_on_top ? "已开启窗口置顶" : "已取消窗口置顶");
                            toast_until = SDL_GetTicks() + 1400;
                            last_title_ticks = 0;
                            continue;
                        } else if (sym == SDLK_SLASH) {
                            show_toolbar = !show_toolbar;
                            toolbar_hover_idx = -1;
                            toolbar_hover_tip = NULL;
                            int cw = 0, ch = 0;
                            SDL_GetWindowSize(win, &cw, &ch);
                            int nh = ch + (show_toolbar ? TOP_BAR_HEIGHT : -TOP_BAR_HEIGHT);
                            if (nh < 320) nh = 320;
                            SDL_SetWindowSize(win, cw, nh);
                            snprintf(toast_title, sizeof(toast_title), show_toolbar ? "已显示顶部快捷栏" : "已隐藏顶部快捷栏（按 " MOD_SYM "/ 恢复）");
                            toast_until = SDL_GetTicks() + 1600;
                            last_title_ticks = 0;
                            continue;
                        } else if (sym == SDLK_1) {
                            snapped_aspect = false;
                            int cur_tb = show_toolbar ? TOP_BAR_HEIGHT : 0;
                            bool swapped = (cur_rot_deg == 90 || cur_rot_deg == 270);
                            double dw = swapped ? (tex_h > 0 ? (double)tex_h : hs.screen_h) : (tex_w > 0 ? (double)tex_w : hs.screen_w);
                            double dh = swapped ? (tex_w > 0 ? (double)tex_w : hs.screen_w) : (tex_h > 0 ? (double)tex_h : hs.screen_h);
                            int th = max_height;
                            int tw = (int)llround((double)th * (dw / dh));
                            if (tw < 280) tw = 280;
                            SDL_SetWindowSize(win, tw, th + cur_tb);
                            continue;
                        } else if (sym == SDLK_r) {
                            video_stream_destroy(vs);
                            is_recording = false;
                            vs = usb_watch
                                ? video_stream_create_usb_watch(device_name, ev_new_frame)
                                : video_stream_create(host, port, token, target_fps, stream_width, bitrate, ev_new_frame);
                            snprintf(toast_title, sizeof(toast_title), "正在重新连接视频流...");
                            toast_until = SDL_GetTicks() + 1500;
                            last_title_ticks = 0;
                            continue;
                        }
                        if (!iq) continue;
                        if (sym == SDLK_h) {
                            input_queue_press(iq, "home");
                            continue;
                        } else if (sym == SDLK_b) {
                            input_queue_swipe(iq, 6.0, hs.screen_h * 0.5, hs.screen_w * 0.68, hs.screen_h * 0.5,
                                              6.0 / hs.screen_w, 0.5, 0.68, 0.5, 0.22, 10);
                            continue;
                        } else if (sym == SDLK_m) {
                            input_queue_swipe(iq, hs.screen_w * 0.5, hs.screen_h - 8.0, hs.screen_w * 0.5, hs.screen_h * 0.55,
                                              0.5, 0.99, 0.5, 0.55, 0.42, 16);
                            continue;
                        } else if (sym == SDLK_n) {
                            input_queue_swipe(iq, hs.screen_w * 0.3, 6.0, hs.screen_w * 0.3, hs.screen_h * 0.72,
                                              0.3, 0.01, 0.3, 0.72, 0.24, 10);
                            continue;
                        } else if (sym == SDLK_k) {
                            input_queue_swipe(iq, hs.screen_w * 0.88, 6.0, hs.screen_w * 0.88, hs.screen_h * 0.52,
                                              0.88, 0.01, 0.88, 0.52, 0.24, 10);
                            continue;
                        } else if (sym == SDLK_EQUALS || sym == SDLK_KP_PLUS) {
                            input_queue_press(iq, "volume_up");
                            continue;
                        } else if (sym == SDLK_MINUS || sym == SDLK_KP_MINUS) {
                            input_queue_press(iq, "volume_down");
                            continue;
                        } else if (sym == SDLK_l) {
                            input_queue_press(iq, "lock");
                            continue;
                        } else if (sym == SDLK_u) {
                            input_queue_wake(iq);
                            continue;
                        } else if (sym == SDLK_e) {
                            if (!is_recording) {
                                char rec_p[512];
                                build_desktop_path("ios_scrcpy_rec", "h264", rec_p, sizeof(rec_p));
                                if (video_stream_start_recording(vs, rec_p)) {
                                    is_recording = true;
                                    snprintf(toast_title, sizeof(toast_title), "● 开始无损录屏（再按一次停止保存 MP4）");
                                    toast_until = SDL_GetTicks() + 2500;
                                    last_title_ticks = 0;
                                }
                            } else {
                                char raw_p[512] = "", final_p[512] = "";
                                if (video_stream_stop_recording(vs, raw_p, sizeof(raw_p))) {
                                    is_recording = false;
                                    remux_h264_to_mp4(raw_p, final_p, sizeof(final_p));
                                    snprintf(toast_title, sizeof(toast_title), "已保存录屏 -> %s", final_p);
                                    toast_until = SDL_GetTicks() + 3000;
                                    last_title_ticks = 0;
                                }
                            }
                            continue;
                        } else if (sym == SDLK_s) {
                            char saved[256] = "";
                            if (save_screenshot_png(host, port, token, saved, sizeof(saved))) {
                                snprintf(toast_title, sizeof(toast_title), "已保存截图 -> %s", saved);
                                toast_until = SDL_GetTicks() + 2500;
                                last_title_ticks = 0;
                            }
                            continue;
                        } else if (sym == SDLK_2 || sym == SDLK_3 || sym == SDLK_4 || sym == SDLK_5) {
                            const char *qname = "原画";
                            if (sym == SDLK_2) { stream_width = 540; bitrate = 3500000; qname = "540p"; }
                            else if (sym == SDLK_3) { stream_width = 720; bitrate = 4500000; qname = "720p"; }
                            else if (sym == SDLK_4) { stream_width = 900; bitrate = 6000000; qname = "900p"; }
                            else { stream_width = 3840; bitrate = 16000000; qname = "原画"; }
                            video_stream_destroy(vs);
                            is_recording = false;
                            vs = video_stream_create(host, port, token, target_fps, stream_width, bitrate, ev_new_frame);
                            snprintf(toast_title, sizeof(toast_title), "切换画质 -> %s", qname);
                            toast_until = SDL_GetTicks() + 1600;
                            last_title_ticks = 0;
                            continue;
                        }
                    }

                    if (!iq) continue;
                    if (edit_mod) {
                        if (sym == SDLK_v) {
                            char *clip = SDL_GetClipboardText();
                            if (clip && clip[0]) {
                                input_queue_type(iq, clip, "paste");
                            } else {
                                input_queue_key(iq, "v", "cmd", NULL);
                            }
                            SDL_free(clip);
                            continue;
                        } else if (sym == SDLK_c) {
                            // True bidirectional clipboard: send Cmd+C to iPhone and pull GET /clipboard into PC!
                            input_queue_copy_from_device(iq);
                            continue;
                        } else if (sym == SDLK_a || sym == SDLK_x || sym == SDLK_z) {
                            char ks[2] = {(char)sym, '\0'};
                            input_queue_key(iq, ks, "cmd", shift ? "shift" : NULL);
                            continue;
                        }
                    }

                    const char *special = NULL;
                    switch (sym) {
                        case SDLK_BACKSPACE: special = "backspace"; break;
                        case SDLK_DELETE:    special = "delete"; break;
                        case SDLK_RETURN:
                        case SDLK_KP_ENTER:  special = "enter"; break;
                        case SDLK_TAB:       special = "tab"; break;
                        case SDLK_ESCAPE:    special = "escape"; break;
                        case SDLK_UP:        special = "up"; break;
                        case SDLK_DOWN:      special = "down"; break;
                        case SDLK_LEFT:      special = "left"; break;
                        case SDLK_RIGHT:     special = "right"; break;
                        case SDLK_HOME:      special = "home_key"; break;
                        case SDLK_END:       special = "end"; break;
                        default: break;
                    }
                    if (special) {
                        input_queue_key(iq, special, shift ? "shift" : NULL, NULL);
                    }
                }
            } while (SDL_PollEvent(&e));
        }

        uint32_t now_ticks = SDL_GetTicks();

        if (wheel_pinch_ticks > 0 && (now_ticks - wheel_pinch_ticks) >= 180) {
            wheel_pinch_ticks = 0;
            double d = pinch_r * 0.7;
            input_queue_live_multitouch(iq, "u", pinch_cx - d, pinch_cy - d, pinch_cx + d, pinch_cy + d);
        }

        if (scroll_last_ticks > 0 && (now_ticks - scroll_last_ticks) >= 75) {
            scroll_last_ticks = 0;
            double dx = scroll_accum_x, dy = scroll_accum_y;
            scroll_accum_x = scroll_accum_y = 0;
            if (dx < -220) dx = -220;
            if (dx > 220) dx = 220;
            if (dy < -280) dy = -280;
            if (dy > 280) dy = 280;
            if (hypot(dx, dy) >= 12.0) {
                double max_w = hs.screen_w, max_h = hs.screen_h;
                double x1 = fmin(fmax(scroll_anchor.x, 30.0), max_w - 30.0);
                double y1 = fmin(fmax(scroll_anchor.y, 60.0), max_h - 60.0);
                double x2 = fmin(fmax(x1 + dx, 15.0), max_w - 15.0);
                double y2 = fmin(fmax(y1 + dy, 30.0), max_h - 30.0);
                input_queue_swipe(iq, floor(x1 + 0.5), floor(y1 + 0.5), floor(x2 + 0.5), floor(y2 + 0.5),
                                  x1 / max_w, y1 / max_h, x2 / max_w, y2 / max_h, 0.22, 10);
            }
        }

        if (now_ticks - last_title_ticks >= 240 || last_title_ticks == 0) {
            last_title_ticks = now_ticks;
            if (toolbar_hover_tip && toolbar_hover_tip[0]) {
                SDL_SetWindowTitle(win, toolbar_hover_tip);
            } else if (toast_until > now_ticks && toast_title[0]) {
                SDL_SetWindowTitle(win, toast_title);
            } else {
                VideoStats st;
                video_stream_get_stats(vs, &st);
                char cur_front[128] = "";
                SDL_LockMutex(fp.mutex);
                snprintf(cur_front, sizeof(cur_front), "%s", fp.frontmost);
                SDL_UnlockMutex(fp.mutex);
                char title[420];
                if (usb_watch) {
                    if (st.connected && st.fps > 0.5) {
                        snprintf(title, sizeof(title), "%s · USB 原生 %.0f FPS (仅观看)", base_label, st.fps);
                    } else {
                        snprintf(title, sizeof(title), "%s · %s", base_label, st.status_msg[0] ? st.status_msg : "等待 USB 画面...");
                    }
                } else {
                    const char *tr = net_is_usbmux_host(host) ? "USB直连" : ((strcmp(hs.transport, "wifi") == 0) ? "Wi-Fi" : "USB");
                    const char *rec_tag = st.recording ? " ●REC" : "";
                    if (st.connected && st.fps > 0.5) {
                        snprintf(title, sizeof(title),
                                 "%s%s · %s %.0f FPS · %.0f kbps%s%s",
                                 base_label, rec_tag, tr, st.fps, st.kbps,
                                 cur_front[0] ? " · " : "", cur_front);
                        if (hover_inside) {
                            size_t tl = strlen(title);
                            snprintf(title + tl, sizeof(title) - tl, " · (%.0f, %.0f)", hover_ix, hover_iy);
                        }
                    } else {
                        snprintf(title, sizeof(title), "%s · %s", base_label, st.status_msg[0] ? st.status_msg : "连接中...");
                    }
                }
                SDL_SetWindowTitle(win, title);
            }
        }

        int ww = 0, wh = 0, rw = 0, rh = 0;
        SDL_GetWindowSize(win, &ww, &wh);
        SDL_GetRendererOutputSize(ren, &rw, &rh);
        double sx = (ww > 0) ? ((double)rw / (double)ww) : 1.0;
        double sy = (wh > 0) ? ((double)rh / (double)wh) : 1.0;

        SDL_SetRenderDrawColor(ren, 12, 14, 18, 255);
        SDL_RenderClear(ren);

        int top_bar_px = show_toolbar ? (int)llround(TOP_BAR_HEIGHT * sy) : 0;
        if (tex && tex_w > 0 && tex_h > 0) {
            bool swapped = (cur_rot_deg == 90 || cur_rot_deg == 270);
            double disp_w = swapped ? (double)tex_h : (double)tex_w;
            double disp_h = swapped ? (double)tex_w : (double)tex_h;
            int stage_rh = rh - top_bar_px;
            if (stage_rh < 40) stage_rh = 40;
            FitRect fit = compute_aspect_fit((double)rw, (double)stage_rh, disp_w, disp_h);
            fit.y += (double)top_bar_px;
            // For SDL_RenderCopyEx rotated around center, dst rect has pre-rotation aspect centered on fit!
            double cx = fit.x + fit.w * 0.5;
            double cy = fit.y + fit.h * 0.5;
            double pre_w = swapped ? fit.h : fit.w;
            double pre_h = swapped ? fit.w : fit.h;
            SDL_Rect dst = {
                (int)llround(cx - pre_w * 0.5),
                (int)llround(cy - pre_h * 0.5),
                (int)llround(pre_w),
                (int)llround(pre_h),
            };
            SDL_RenderCopyEx(ren, tex, NULL, &dst, (double)cur_rot_deg, NULL, SDL_FLIP_NONE);
        }

        render_top_toolbar(ren, ww, sx, sy, usb_watch, show_toolbar, toolbar_hover_idx, is_recording, always_on_top);

        if (dragging) {
            if (live_touch_active || pinch_active) {
                SDL_SetRenderDrawColor(ren, 76, 141, 255, 220);
                draw_circle_outline(ren, (int)llround(drag_cur_wx * sx), (int)llround(drag_cur_wy * sy), (int)llround(11.0 * sx));
                if (pinch_active) {
                    double tb_h_d = show_toolbar ? (double)TOP_BAR_HEIGHT : 0.0;
                    int mx2 = (int)llround(((double)ww - drag_cur_wx) * sx);
                    int my2 = (int)llround(((double)wh + tb_h_d - drag_cur_wy) * sy);
                    draw_circle_outline(ren, mx2, my2, (int)llround(11.0 * sx));
                }
            } else if (hypot(drag_cur_wx - drag_start_wx, drag_cur_wy - drag_start_wy) >= 8.0) {
                SDL_SetRenderDrawColor(ren, 76, 141, 255, 230);
                SDL_RenderDrawLine(ren,
                                   (int)llround(drag_start_wx * sx), (int)llround(drag_start_wy * sy),
                                   (int)llround(drag_cur_wx * sx), (int)llround(drag_cur_wy * sy));
            }
        }

        if (has_ripple) {
            uint32_t age = now_ticks - ripple_start_ticks;
            if (age >= 360) {
                has_ripple = false;
            } else {
                double t = (double)age / 360.0;
                int r = (int)llround((10.0 + t * 24.0) * sx);
                uint8_t alpha = (uint8_t)llround((1.0 - t) * 235.0);
                SDL_SetRenderDrawColor(ren, 76, 141, 255, alpha);
                draw_circle_outline(ren, (int)llround(ripple_wx * sx), (int)llround(ripple_wy * sy), r);
            }
        }

        SDL_RenderPresent(ren);
    }

    SDL_StopTextInput();
    if (is_recording) {
        char raw_p[512] = "", final_p[512] = "";
        if (video_stream_stop_recording(vs, raw_p, sizeof(raw_p))) {
            remux_h264_to_mp4(raw_p, final_p, sizeof(final_p));
        }
    }
    fp.stop = true;
    if (fp.thread) SDL_WaitThread(fp.thread, NULL);
    SDL_DestroyMutex(fp.mutex);
    video_stream_destroy(vs);
    if (iq) input_queue_destroy(iq);
    if (tex) SDL_DestroyTexture(tex);
    video_frame_free(frame);
    SDL_DestroyRenderer(ren);
    SDL_DestroyWindow(win);
    SDL_Quit();
    net_cleanup();
    return 0;
}
