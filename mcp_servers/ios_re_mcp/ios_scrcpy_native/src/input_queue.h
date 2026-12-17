#ifndef IOS_SCRCPY_INPUT_QUEUE_H
#define IOS_SCRCPY_INPUT_QUEUE_H

#include <stdbool.h>

typedef struct InputQueue InputQueue;

InputQueue *input_queue_create(const char *host, int port, const char *token, const char *sync_hub_url);
void input_queue_destroy(InputQueue *q);

void input_queue_tap(InputQueue *q, double x, double y, double nx, double ny, double duration);
void input_queue_swipe(InputQueue *q, double x1, double y1, double x2, double y2,
                       double nx1, double ny1, double nx2, double ny2, double duration, int steps);
void input_queue_press(InputQueue *q, const char *hw_key);
void input_queue_key(InputQueue *q, const char *key_name, const char *mod1, const char *mod2);
void input_queue_type(InputQueue *q, const char *utf8_text, const char *method);
void input_queue_wake(InputQueue *q);
void input_queue_copy_from_device(InputQueue *q);

bool input_queue_live_touch_ready(InputQueue *q);
void input_queue_live_touch(InputQueue *q, const char *phase, double x, double y);
void input_queue_live_multitouch(InputQueue *q, const char *phase, double x1, double y1, double x2, double y2);
void input_queue_sync_only_gesture(InputQueue *q, double nx1, double ny1, double nx2, double ny2, double duration, bool moved);

#endif // IOS_SCRCPY_INPUT_QUEUE_H
