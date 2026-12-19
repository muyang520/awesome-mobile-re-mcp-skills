#import "IosReVideoStreamer.h"
#import "IosReTouchEngine.h"

#import <CoreFoundation/CoreFoundation.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <IOSurface/IOSurfaceRef.h>
#import <UIKit/UIKit.h>
#import <VideoToolbox/VideoToolbox.h>
#import <dlfcn.h>
#import <mach/mach_time.h>
#import <netinet/in.h>
#import <netinet/tcp.h>
#import <stdatomic.h>
#import <sys/socket.h>
#import <unistd.h>

// Verified on iOS 16.5 arm64e: 5-arg signature returning BOOL (cset w0, ne).
typedef BOOL (*fn_CARenderServerRenderDisplay)(kern_return_t clientPort, CFStringRef displayName, IOSurfaceRef surface, int x, int y);
typedef CFTypeRef (*fn_UICreateScreenUIImage)(void);

static const int kMaxConcurrentStreams = 2;
enum { kEncPoolSize = 3 };
static _Atomic int gActiveStreams = 0;

static BOOL sendAllBytes(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n <= 0) return NO;
        sent += (size_t)n;
    }
    return YES;
}

static uint64_t monotonicMicros(void) {
    static mach_timebase_info_data_t tb = {0, 0};
    if (tb.denom == 0) mach_timebase_info(&tb);
    uint64_t ticks = mach_absolute_time();
    return (ticks / 1000ULL) * tb.numer / tb.denom;
}

typedef struct {
    int fd;
    BOOL rawAnnexB;
    _Atomic BOOL failed;
    _Atomic BOOL needsReset;
    _Atomic int inFlight;
    _Atomic uint8_t rotCode;
    uint64_t startMicros;
} H264StreamContext;

static void configureLowLatencySocket(int fd) {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    int sndBuf = 524288;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndBuf, sizeof(sndBuf));
    struct timeval tv = {3, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static void appendStartCode(NSMutableData *dst) {
    static const uint8_t sc[4] = {0x00, 0x00, 0x00, 0x01};
    [dst appendBytes:sc length:4];
}

static void vtOutputCallback(void *outputCallbackRefCon,
                             void *sourceFrameRefCon,
                             OSStatus status,
                             VTEncodeInfoFlags infoFlags,
                             CMSampleBufferRef sampleBuffer) {
    (void)sourceFrameRefCon;
    H264StreamContext *ctx = (H264StreamContext *)outputCallbackRefCon;
    if (!ctx) return;
    atomic_fetch_sub(&ctx->inFlight, 1);
    if (atomic_load(&ctx->failed)) return;
    if ((infoFlags & kVTEncodeInfo_FrameDropped) != 0) return;
    if (status != noErr) {
        // Screen lock / display sleep invalidates AppleAVE hardware session (-12903); signal clean rebuild.
        atomic_store(&ctx->needsReset, YES);
        return;
    }
    if (!sampleBuffer || !CMSampleBufferDataIsReady(sampleBuffer)) return;

    @autoreleasepool {
        BOOL isKeyframe = NO;
        CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, false);
        if (attachments && CFArrayGetCount(attachments) > 0) {
            CFDictionaryRef dict = (CFDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
            if (dict) {
                CFBooleanRef notSync = (CFBooleanRef)CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync);
                isKeyframe = (!notSync || !CFBooleanGetValue(notSync));
            }
        }

        // Single-buffer build: reserve 13-byte IRH2 packet header upfront so header + Annex-B go out in 1 send()!
        NSMutableData *pkt = [NSMutableData dataWithCapacity:32768];
        if (!ctx->rawAnnexB) {
            uint8_t zeroHdr[13] = {0};
            [pkt appendBytes:zeroHdr length:sizeof(zeroHdr)];
        }
        NSUInteger payloadStart = pkt.length;

        if (isKeyframe) {
            CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sampleBuffer);
            if (fmt) {
                const uint8_t *sps = NULL;
                size_t spsSize = 0;
                const uint8_t *pps = NULL;
                size_t ppsSize = 0;
                if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, 0, &sps, &spsSize, NULL, NULL) == noErr && sps && spsSize > 0) {
                    appendStartCode(pkt);
                    [pkt appendBytes:sps length:spsSize];
                }
                if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, 1, &pps, &ppsSize, NULL, NULL) == noErr && pps && ppsSize > 0) {
                    appendStartCode(pkt);
                    [pkt appendBytes:pps length:ppsSize];
                }
            }
        }

        CMBlockBufferRef dataBuf = CMSampleBufferGetDataBuffer(sampleBuffer);
        if (!dataBuf) return;
        size_t totalLen = 0;
        char *dataPtr = NULL;
        if (CMBlockBufferGetDataPointer(dataBuf, 0, NULL, &totalLen, &dataPtr) != kCMBlockBufferNoErr || !dataPtr || totalLen < 4) {
            return;
        }

        // Convert AVCC length-prefixed NALUs to Annex-B start-code NALUs.
        size_t offset = 0;
        while (offset + 4 <= totalLen) {
            uint32_t naluLenBE = 0;
            memcpy(&naluLenBE, dataPtr + offset, 4);
            uint32_t naluLen = CFSwapInt32BigToHost(naluLenBE);
            offset += 4;
            if (naluLen == 0 || offset + naluLen > totalLen) break;
            appendStartCode(pkt);
            [pkt appendBytes:(dataPtr + offset) length:naluLen];
            offset += naluLen;
        }

        NSUInteger payloadLen = pkt.length - payloadStart;
        if (payloadLen == 0) return;

        if (!ctx->rawAnnexB) {
            uint64_t tsUs = monotonicMicros() - ctx->startMicros;
            uint8_t *hdr = (uint8_t *)pkt.mutableBytes;
            uint8_t rot = atomic_load(&ctx->rotCode) & 0x03;
            // bit 0 = isKeyframe; bits 1..2 = rotation code (0=0°, 1=90° CW, 2=180°, 3=270° CW)
            hdr[0] = (uint8_t)((isKeyframe ? 1 : 0) | (rot << 1));
            uint64_t tsBE = CFSwapInt64HostToBig(tsUs);
            uint32_t lenBE = CFSwapInt32HostToBig((uint32_t)payloadLen);
            memcpy(hdr + 1, &tsBE, 8);
            memcpy(hdr + 9, &lenBE, 4);
        }

        if (!sendAllBytes(ctx->fd, pkt.bytes, pkt.length)) {
            atomic_store(&ctx->failed, YES);
        }
    }
}

@interface IosReVideoStreamer () {
    fn_CARenderServerRenderDisplay _renderDisplay;
    fn_UICreateScreenUIImage _createScreenImage;
}
@end

@implementation IosReVideoStreamer

+ (instancetype)sharedStreamer {
    static IosReVideoStreamer *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[IosReVideoStreamer alloc] init];
    });
    return inst;
}

- (instancetype)init {
    if ((self = [super init])) {
        dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore", RTLD_NOW);
        dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_NOW);
        _renderDisplay = (fn_CARenderServerRenderDisplay)dlsym(RTLD_DEFAULT, "CARenderServerRenderDisplay");
        _createScreenImage = (fn_UICreateScreenUIImage)dlsym(RTLD_DEFAULT, "_UICreateScreenUIImage");
    }
    return self;
}

- (BOOL)renderServerAvailable {
    return _renderDisplay != NULL;
}

- (BOOL)videoToolboxAvailable {
    return YES;
}

- (IOSurfaceRef)_createBGRAIOSurfaceWidth:(int)width height:(int)height {
    int bytesPerElement = 4;
    int bytesPerRow = ((width * bytesPerElement) + 63) & ~63; // 64-byte aligned for Apple GPU
    int allocSize = bytesPerRow * height;
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(width),
        (id)kIOSurfaceHeight: @(height),
        (id)kIOSurfaceBytesPerElement: @(bytesPerElement),
        (id)kIOSurfaceBytesPerRow: @(bytesPerRow),
        (id)kIOSurfaceAllocSize: @(allocSize),
        (id)kIOSurfacePixelFormat: @(kCVPixelFormatType_32BGRA),
    };
    return IOSurfaceCreate((__bridge CFDictionaryRef)props);
}

- (BOOL)_surfaceLooksNonBlack:(IOSurfaceRef)surface {
    if (!surface) return NO;
    IOSurfaceLock(surface, kIOSurfaceLockReadOnly, NULL);
    const uint32_t *base = (const uint32_t *)IOSurfaceGetBaseAddress(surface);
    size_t w = IOSurfaceGetWidth(surface);
    size_t h = IOSurfaceGetHeight(surface);
    size_t strideWords = IOSurfaceGetBytesPerRow(surface) / 4;
    BOOL nonZero = NO;
    if (base && w > 8 && h > 8) {
        for (size_t ry = 1; ry <= 7 && !nonZero; ry++) {
            size_t y = (h * ry) / 8;
            for (size_t rx = 1; rx <= 7; rx++) {
                size_t x = (w * rx) / 8;
                uint32_t px = base[y * strideWords + x];
                if ((px & 0x00FFFFFFu) != 0) {
                    nonZero = YES;
                    break;
                }
            }
        }
    }
    IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, NULL);
    return nonZero;
}

- (BOOL)_captureFallbackIntoPixelBuffer:(CVPixelBufferRef)pb width:(int)w height:(int)h {
    if (!_createScreenImage || !pb) return NO;
    __block UIImage *img = nil;
    if ([NSThread isMainThread]) {
        CFTypeRef raw = _createScreenImage();
        if (raw) img = (__bridge_transfer UIImage *)raw;
    } else {
        dispatch_sync(dispatch_get_main_queue(), ^{
            CFTypeRef raw = self->_createScreenImage();
            if (raw) img = (__bridge_transfer UIImage *)raw;
        });
    }
    if (!img || !img.CGImage) return NO;

    CVPixelBufferLockBaseAddress(pb, 0);
    void *base = CVPixelBufferGetBaseAddress(pb);
    size_t bpr = CVPixelBufferGetBytesPerRow(pb);
    CGColorSpaceRef cs = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    if (!cs) cs = CGColorSpaceCreateDeviceRGB();
    CGContextRef cg = CGBitmapContextCreate(base, (size_t)w, (size_t)h, 8, bpr, cs,
                                            kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little);
    if (cg) {
        CGContextSetInterpolationQuality(cg, kCGInterpolationLow);
        CGContextDrawImage(cg, CGRectMake(0, 0, w, h), img.CGImage);
        CGContextRelease(cg);
    }
    if (cs) CGColorSpaceRelease(cs);
    CVPixelBufferUnlockBaseAddress(pb, 0);
    return (cg != NULL);
}

- (VTCompressionSessionRef)_createVTCompressionSessionWidth:(int)encW
                                                     height:(int)encH
                                                        fps:(NSInteger)targetFPS
                                                    bitrate:(NSInteger)targetBitrate
                                                        ctx:(H264StreamContext *)ctx {
    VTCompressionSessionRef vtSession = NULL;
    OSStatus vtStatus = VTCompressionSessionCreate(
        kCFAllocatorDefault,
        encW,
        encH,
        kCMVideoCodecType_H264,
        NULL,
        NULL,
        NULL,
        vtOutputCallback,
        ctx,
        &vtSession);
    if (vtStatus != noErr || !vtSession) {
        return NULL;
    }
    VTSessionSetProperty(vtSession, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    if (VTSessionSetProperty(vtSession, kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_H264_Main_AutoLevel) != noErr) {
        VTSessionSetProperty(vtSession, kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_H264_Baseline_AutoLevel);
    }
    VTSessionSetProperty(vtSession, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    VTSessionSetProperty(vtSession, kVTCompressionPropertyKey_MaxFrameDelayCount, (__bridge CFTypeRef)@(1));
    VTSessionSetProperty(vtSession, kVTCompressionPropertyKey_ExpectedFrameRate, (__bridge CFTypeRef)@(targetFPS));
    VTSessionSetProperty(vtSession, kVTCompressionPropertyKey_MaxKeyFrameInterval, (__bridge CFTypeRef)@(targetFPS * 2));
    VTSessionSetProperty(vtSession, kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration, (__bridge CFTypeRef)@(2.0));
    VTSessionSetProperty(vtSession, kVTCompressionPropertyKey_AverageBitRate, (__bridge CFTypeRef)@(targetBitrate));
    NSArray *rateLimits = @[@((NSInteger)((targetBitrate / 8) * 1.35)), @(1.0)];
    VTSessionSetProperty(vtSession, kVTCompressionPropertyKey_DataRateLimits, (__bridge CFTypeRef)rateLimits);
    VTCompressionSessionPrepareToEncodeFrames(vtSession);
    return vtSession;
}

- (void)streamH264ToFd:(int)fd
                   fps:(NSInteger)fps
              maxWidth:(NSInteger)maxWidth
               bitrate:(NSInteger)bitrate
             rawAnnexB:(BOOL)rawAnnexB {
    int prev = atomic_fetch_add(&gActiveStreams, 1);
    if (prev >= kMaxConcurrentStreams) {
        atomic_fetch_sub(&gActiveStreams, 1);
        const char *busy = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"ok\":false,\"error\":\"too many active streams\"}";
        sendAllBytes(fd, (const uint8_t *)busy, strlen(busy));
        return;
    }

    // Configure low-latency Wi-Fi/USB TCP options (TCP_NODELAY + 512KB SNDBUF + 3s timeout).
    configureLowLatencySocket(fd);

    NSInteger targetFPS = MIN(MAX(fps, 5), 60);
    NSInteger targetBitrate = MIN(MAX(bitrate, 400000), 20000000);

    // Determine portrait logical aspect & native screen pixel dimensions.
    NSDictionary *fm = [[IosReTouchEngine sharedEngine] frontmostInfo];
    NSDictionary *scr = fm[@"screen"];
    double logW = [scr[@"width"] doubleValue];
    double logH = [scr[@"height"] doubleValue];
    double scrScale = [scr[@"scale"] doubleValue];
    if (logW <= 0 || logH <= 0) { logW = 390.0; logH = 844.0; }
    if (scrScale <= 0) scrScale = 3.0;

    int nativeW = (int)llround(logW * scrScale);
    int nativeH = (int)llround(logH * scrScale);
    int encW = (maxWidth > 0) ? (int)MIN(MAX(maxWidth, 240), nativeW) : 540;
    int encH = (int)llround((double)encW * (logH / logW));
    // H.264 requires even dimensions (prefer multiple of 2).
    encW = (encW + 1) & ~1;
    encH = (encH + 1) & ~1;

    // Decide fast GPU capture path vs fallback path.
    // Capture full native display into nativeSurface so CARenderServerRenderDisplay never crops,
    // then hardware-downscale + BGRA->NV12 convert via VTPixelTransferSession into a 3-buffer ring pool
    // so capture, GPU transfer, AVE H.264 encode, and Wi-Fi transmit overlap cleanly at 60 FPS!
    BOOL useRenderServer = NO;
    IOSurfaceRef nativeSurface = NULL;
    CVPixelBufferRef nativePB = NULL;
    VTPixelTransferSessionRef transferSession = NULL;
    CVPixelBufferRef encPool[kEncPoolSize] = {NULL, NULL, NULL};

    if (_renderDisplay) {
        nativeSurface = [self _createBGRAIOSurfaceWidth:nativeW height:nativeH];
        if (nativeSurface) {
            BOOL rendered = _renderDisplay(0, CFSTR("LCD"), nativeSurface, 0, 0);
            if (!rendered) {
                rendered = _renderDisplay(0, NULL, nativeSurface, 0, 0);
            }
            if (rendered) {
                // Trust CARenderServerRenderDisplay whenever it returns YES — a black frame simply means
                // the iPhone is currently locked/dimmed; NEVER permanently downgrade to 15 FPS CPU fallback!
                useRenderServer = YES;
                CVPixelBufferCreateWithIOSurface(kCFAllocatorDefault, nativeSurface, NULL, &nativePB);
                if (nativePB && VTPixelTransferSessionCreate(kCFAllocatorDefault, &transferSession) == noErr && transferSession) {
                    VTSessionSetProperty(transferSession, kVTPixelTransferPropertyKey_ScalingMode, kVTScalingMode_Normal);
                } else {
                    if (transferSession) { VTPixelTransferSessionInvalidate(transferSession); CFRelease(transferSession); transferSession = NULL; }
                    encW = nativeW & ~1;
                    encH = nativeH & ~1;
                }
            } else {
                CFRelease(nativeSurface);
                nativeSurface = NULL;
            }
        }
    }

    // Hardware NV12 (420v) for VTPixelTransfer path (62% less bandwidth, zero hidden color conversion);
    // 32BGRA for CGBitmapContext fallback path.
    OSType poolFmt = (useRenderServer && transferSession)
        ? kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        : kCVPixelFormatType_32BGRA;
    NSDictionary *pbAttrs = @{(id)kCVPixelBufferIOSurfacePropertiesKey: @{}};
    int poolCount = 0;
    if (useRenderServer && !transferSession && nativePB) {
        encPool[0] = (CVPixelBufferRef)CFRetain(nativePB);
        poolCount = 1;
    } else {
        for (int i = 0; i < kEncPoolSize; i++) {
            if (CVPixelBufferCreate(kCFAllocatorDefault, (size_t)encW, (size_t)encH, poolFmt,
                                    (__bridge CFDictionaryRef)pbAttrs, &encPool[i]) == kCVReturnSuccess && encPool[i]) {
                poolCount++;
            } else {
                break;
            }
        }
    }

    if (poolCount == 0) {
        if (transferSession) { VTPixelTransferSessionInvalidate(transferSession); CFRelease(transferSession); }
        if (nativePB) CFRelease(nativePB);
        if (nativeSurface) CFRelease(nativeSurface);
        atomic_fetch_sub(&gActiveStreams, 1);
        const char *fail = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"ok\":false,\"error\":\"CVPixelBufferCreate failed\"}";
        sendAllBytes(fd, (const uint8_t *)fail, strlen(fail));
        return;
    }

    // If falling back to _UICreateScreenUIImage, cap FPS conservatively so SpringBoard main thread never lags.
    if (!useRenderServer && targetFPS > 15) {
        targetFPS = 15;
    }

    H264StreamContext ctx;
    ctx.fd = fd;
    ctx.rawAnnexB = rawAnnexB;
    atomic_init(&ctx.failed, NO);
    atomic_init(&ctx.needsReset, NO);
    atomic_init(&ctx.inFlight, 0);
    atomic_init(&ctx.rotCode, [[IosReTouchEngine sharedEngine] cachedRotationCode]);
    ctx.startMicros = monotonicMicros();

    VTCompressionSessionRef vtSession = [self _createVTCompressionSessionWidth:encW
                                                                        height:encH
                                                                           fps:targetFPS
                                                                       bitrate:targetBitrate
                                                                           ctx:&ctx];

    if (!vtSession) {
        if (transferSession) { VTPixelTransferSessionInvalidate(transferSession); CFRelease(transferSession); }
        if (nativePB) CFRelease(nativePB);
        if (nativeSurface) CFRelease(nativeSurface);
        for (int i = 0; i < poolCount; i++) {
            if (encPool[i]) CFRelease(encPool[i]);
        }
        atomic_fetch_sub(&gActiveStreams, 1);
        NSString *errResp = @"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"ok\":false,\"error\":\"VTCompressionSessionCreate failed\"}";
        NSData *ed = [errResp dataUsingEncoding:NSUTF8StringEncoding];
        sendAllBytes(fd, ed.bytes, ed.length);
        return;
    }

    // Send HTTP 200 streaming response headers
    NSString *httpHdr = [NSString stringWithFormat:
        @"HTTP/1.1 200 OK\r\n"
        @"Content-Type: %@\r\n"
        @"Cache-Control: no-store\r\n"
        @"X-Video-Width: %d\r\n"
        @"X-Video-Height: %d\r\n"
        @"X-Video-FPS: %ld\r\n"
        @"X-Capture-Backend: %@\r\n"
        @"Connection: close\r\n\r\n",
        rawAnnexB ? @"video/H264" : @"application/octet-stream",
        encW, encH, (long)targetFPS,
        useRenderServer ? @"render_server" : @"ui_screen_image"];
    NSData *hdrData = [httpHdr dataUsingEncoding:NSUTF8StringEncoding];
    if (!sendAllBytes(fd, hdrData.bytes, hdrData.length)) {
        atomic_store(&ctx.failed, YES);
    }

    if (!rawAnnexB && !atomic_load(&ctx.failed)) {
        // 12-byte stream header: "IRH2" + u16 width + u16 height + u16 fps + u16 flags (bit0 = render_server)
        uint8_t shdr[12];
        shdr[0] = 'I'; shdr[1] = 'R'; shdr[2] = 'H'; shdr[3] = '2';
        uint16_t wBE = CFSwapInt16HostToBig((uint16_t)encW);
        uint16_t hBE = CFSwapInt16HostToBig((uint16_t)encH);
        uint16_t fBE = CFSwapInt16HostToBig((uint16_t)targetFPS);
        uint16_t flBE = CFSwapInt16HostToBig(useRenderServer ? 1 : 0);
        memcpy(shdr + 4, &wBE, 2);
        memcpy(shdr + 6, &hBE, 2);
        memcpy(shdr + 8, &fBE, 2);
        memcpy(shdr + 10, &flBE, 2);
        if (!sendAllBytes(fd, shdr, sizeof(shdr))) {
            atomic_store(&ctx.failed, YES);
        }
    }

    uint64_t intervalUs = (uint64_t)(1000000ULL / (uint64_t)targetFPS);
    uint64_t nextDeadline = monotonicMicros();
    uint64_t lastFrameUs = nextDeadline;
    uint64_t stallStartUs = 0;
    int64_t frameIndex = 0;
    BOOL forceKeyNext = YES;
    BOOL wasBlackScreen = NO;

    while (!atomic_load(&ctx.failed)) {
        @autoreleasepool {
            uint64_t t0 = monotonicMicros();
            // Detect wake from screen lock / sleep (>1.2s gap) or invalidated AppleAVE hardware session
            if ((t0 > lastFrameUs && (t0 - lastFrameUs) > 1200000ULL) || atomic_load(&ctx.needsReset)) {
                atomic_store(&ctx.needsReset, NO);
                VTCompressionSessionInvalidate(vtSession);
                CFRelease(vtSession);
                atomic_store(&ctx.inFlight, 0);
                vtSession = [self _createVTCompressionSessionWidth:encW
                                                            height:encH
                                                               fps:targetFPS
                                                           bitrate:targetBitrate
                                                               ctx:&ctx];
                if (!vtSession) {
                    atomic_store(&ctx.failed, YES);
                    break;
                }
                ctx.startMicros = t0;
                nextDeadline = t0;
                lastFrameUs = t0;
                stallStartUs = 0;
                forceKeyNext = YES;
            }

            // Backpressure guard: if Wi-Fi stalls or a locked AVE drops a callback, recover cleanly after 1.2s
            if (atomic_load(&ctx.inFlight) >= (poolCount > 1 ? 2 : 1)) {
                if (stallStartUs == 0) {
                    stallStartUs = t0;
                } else if (t0 - stallStartUs > 1200000ULL) {
                    atomic_store(&ctx.needsReset, YES);
                    stallStartUs = 0;
                    continue;
                }
                usleep(2500);
                nextDeadline = monotonicMicros();
                continue;
            }
            stallStartUs = 0;

            if ((frameIndex % 24) == 0) {
                [[IosReTouchEngine sharedEngine] refreshOrientationAsync];
                atomic_store(&ctx.rotCode, [[IosReTouchEngine sharedEngine] cachedRotationCode]);
            }
            CVPixelBufferRef curPB = encPool[frameIndex % poolCount];
            BOOL captured = NO;
            if (useRenderServer && _renderDisplay && nativeSurface) {
                captured = _renderDisplay(0, CFSTR("LCD"), nativeSurface, 0, 0);
                if (!captured) captured = _renderDisplay(0, NULL, nativeSurface, 0, 0);
                // Sample screen lit/black state every 20 frames: when transitioning black(locked) -> lit(unlocked),
                // rebuild hardware VTCompressionSession so AVE exits low-power throttle immediately!
                if (captured && (frameIndex % 20) == 0) {
                    BOOL lit = [self _surfaceLooksNonBlack:nativeSurface];
                    if (wasBlackScreen && lit) {
                        wasBlackScreen = NO;
                        atomic_store(&ctx.needsReset, YES);
                        continue;
                    }
                    wasBlackScreen = !lit;
                }
                if (captured && transferSession && nativePB) {
                    captured = (VTPixelTransferSessionTransferImage(transferSession, nativePB, curPB) == noErr);
                }
            } else {
                captured = [self _captureFallbackIntoPixelBuffer:curPB width:encW height:encH];
            }

            if (captured) {
                lastFrameUs = t0;
                CMTime pts = CMTimeMake((int64_t)(t0 - ctx.startMicros), 1000000);
                CMTime dur = CMTimeMake((int64_t)intervalUs, 1000000);
                NSDictionary *frameProps = forceKeyNext
                    ? @{(id)kVTEncodeFrameOptionKey_ForceKeyFrame: @YES}
                    : nil;
                forceKeyNext = NO;
                atomic_fetch_add(&ctx.inFlight, 1);
                OSStatus encSt = VTCompressionSessionEncodeFrame(
                    vtSession,
                    curPB,
                    pts,
                    dur,
                    (__bridge CFDictionaryRef)frameProps,
                    NULL,
                    NULL);
                if (encSt != noErr) {
                    atomic_fetch_sub(&ctx.inFlight, 1);
                    atomic_store(&ctx.needsReset, YES);
                } else if (poolCount == 1) {
                    // Single-buffer fallback: wait before overwriting nativePB.
                    VTCompressionSessionCompleteFrames(vtSession, pts);
                }
                frameIndex++;
            }

            nextDeadline += intervalUs;
            uint64_t now = monotonicMicros();
            if (nextDeadline > now) {
                usleep((useconds_t)(nextDeadline - now));
            } else if (now - nextDeadline > intervalUs * 2) {
                nextDeadline = now;
            }
        }
    }

    VTCompressionSessionInvalidate(vtSession);
    CFRelease(vtSession);
    if (transferSession) { VTPixelTransferSessionInvalidate(transferSession); CFRelease(transferSession); }
    if (nativePB) CFRelease(nativePB);
    if (nativeSurface) CFRelease(nativeSurface);
    for (int i = 0; i < poolCount; i++) {
        if (encPool[i]) CFRelease(encPool[i]);
    }
    atomic_fetch_sub(&gActiveStreams, 1);
}

- (void)streamMJPEGToFd:(int)fd
                    fps:(NSInteger)fps
                  scale:(CGFloat)scale
                quality:(CGFloat)quality {
    int prev = atomic_fetch_add(&gActiveStreams, 1);
    if (prev >= kMaxConcurrentStreams) {
        atomic_fetch_sub(&gActiveStreams, 1);
        const char *busy = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"ok\":false,\"error\":\"too many active streams\"}";
        sendAllBytes(fd, (const uint8_t *)busy, strlen(busy));
        return;
    }

    configureLowLatencySocket(fd);

    NSInteger targetFPS = MIN(MAX(fps, 1), 20);
    CGFloat sc = (scale > 0.1 && scale <= 3.0) ? scale : 1.0;
    CGFloat q = MIN(MAX(quality, 0.2), 0.95);
    uint64_t intervalUs = (uint64_t)(1000000ULL / (uint64_t)targetFPS);

    const char *hdr =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: multipart/x-mixed-replace; boundary=frame\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n";
    BOOL alive = sendAllBytes(fd, (const uint8_t *)hdr, strlen(hdr));

    while (alive) {
        @autoreleasepool {
            uint64_t t0 = monotonicMicros();
            NSString *err = nil;
            NSData *jpg = [[IosReTouchEngine sharedEngine] captureScreenshotPNG:YES quality:q scale:sc error:&err];
            if (jpg.length > 0) {
                NSString *partHdr = [NSString stringWithFormat:
                    @"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: %lu\r\n\r\n",
                    (unsigned long)jpg.length];
                NSData *ph = [partHdr dataUsingEncoding:NSASCIIStringEncoding];
                alive = sendAllBytes(fd, ph.bytes, ph.length) &&
                        sendAllBytes(fd, jpg.bytes, jpg.length) &&
                        sendAllBytes(fd, (const uint8_t *)"\r\n", 2);
            }
            uint64_t elapsed = monotonicMicros() - t0;
            if (alive && elapsed < intervalUs) {
                usleep((useconds_t)(intervalUs - elapsed));
            }
        }
    }

    atomic_fetch_sub(&gActiveStreams, 1);
}

@end
