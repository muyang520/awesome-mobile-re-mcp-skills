#ifndef IOS_SCRCPY_VIDEO_H
#define IOS_SCRCPY_VIDEO_H

#include <stdbool.h>
#include <stdint.h>

#include <libavutil/frame.h>

typedef struct VideoStream VideoStream;

typedef struct VideoStats {
    double fps;
    double kbps;
    int width;
    int height;
    int rotation_deg;
    bool connected;
    bool recording;
    int last_http_status;
    char backend[32];
    char status_msg[160];
} VideoStats;

VideoStream *video_stream_create(const char *host,
                                 int port,
                                 const char *token,
                                 int target_fps,
                                 int max_width,
                                 int bitrate,
                                 uint32_t sdl_frame_event_type);
void video_stream_destroy(VideoStream *vs);

// Moves the newest decoded AVFrame into `dst` (zero-copy ref move) and returns its rotation_deg (0/90/180/270).
bool video_stream_take_frame(VideoStream *vs, AVFrame *dst, int *out_rotation_deg);
void video_stream_get_stats(VideoStream *vs, VideoStats *out_stats);

// Lossless live H.264 recording tap (zero extra phone stream slot!).
bool video_stream_start_recording(VideoStream *vs, const char *h264_path);
bool video_stream_stop_recording(VideoStream *vs, char *out_path, size_t out_cap);

#endif // IOS_SCRCPY_VIDEO_H
