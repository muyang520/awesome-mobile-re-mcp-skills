#ifndef IOS_SCRCPY_VIDEO_H
#define IOS_SCRCPY_VIDEO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct VideoStream VideoStream;

typedef enum VideoPixelFormat {
    VIDEO_FMT_IYUV = 0,
    VIDEO_FMT_NV12 = 1
} VideoPixelFormat;

typedef struct VideoFrame {
    VideoPixelFormat format;
    int width;
    int height;
    uint8_t *plane0; // Y plane
    uint8_t *plane1; // U plane (IYUV) or interleaved UV plane (NV12)
    uint8_t *plane2; // V plane (IYUV) or NULL (NV12)
    int stride0;
    int stride1;
    int stride2;
    size_t cap0;
    size_t cap1;
    size_t cap2;
} VideoFrame;

typedef struct VideoStats {
    double fps;
    double kbps;
    int width;
    int height;
    int rotation_deg;
    bool connected;
    bool recording;
    bool usb_watch;
    int last_http_status;
    char backend[32];
    char status_msg[160];
} VideoStats;

VideoFrame *video_frame_alloc(void);
void video_frame_free(VideoFrame *f);

bool video_decoder_self_test(const char **out_backend_name);
bool video_usb_watch_supported(void);

VideoStream *video_stream_create(const char *host,
                                 int port,
                                 const char *token,
                                 int target_fps,
                                 int max_width,
                                 int bitrate,
                                 uint32_t sdl_frame_event_type);

// macOS CoreMediaIO native USB 60 FPS watch-only stream (no jailbreak / no .deb required).
VideoStream *video_stream_create_usb_watch(const char *preferred_device_name,
                                           uint32_t sdl_frame_event_type);

void video_stream_destroy(VideoStream *vs);

// Moves/copies the newest decoded frame into `dst` (reusing plane buffers) and returns its rotation_deg (0/90/180/270).
bool video_stream_take_frame(VideoStream *vs, VideoFrame *dst, int *out_rotation_deg);
void video_stream_get_stats(VideoStream *vs, VideoStats *out_stats);

// Lossless live H.264 recording tap (zero extra phone stream slot!).
bool video_stream_start_recording(VideoStream *vs, const char *h264_path);
bool video_stream_stop_recording(VideoStream *vs, char *out_path, size_t out_cap);

#endif // IOS_SCRCPY_VIDEO_H
