// IosScrcpy.m — Native macOS 60 FPS iOS mirror, touch & direct keyboard controller.
//
// Video path A (default when ios-re-agent v1.1.0+): Native Wi-Fi / USB 60 FPS H.264 stream
//                         decoded on Apple GPU via AVSampleBufferDisplayLayer (zero USB cable
//                         needed, zero macOS Camera TCC permission dialog!).
// Video path B (USB CoreMediaIO): Apple native USB 60 FPS via CoreMediaIO + AVFoundation.
// Video path C (fallback): Direct frame polling from ios-re-agent (/screenshot).
// Control path: Asynchronous HTTP calls to ios-re-agent (Wi-Fi en0 or USB 127.0.0.1:8099)
//               for /tap, /swipe, /press, /key, /type, /launch, /terminate, /health, /frontmost.

#import <AppKit/AppKit.h>
#import <AVFoundation/AVFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreImage/CoreImage.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreMediaIO/CMIOHardware.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <ImageIO/ImageIO.h>
#import <QuartzCore/QuartzCore.h>
#import <arpa/inet.h>
#import <math.h>
#import <netdb.h>
#import <netinet/in.h>
#import <netinet/tcp.h>
#import <stdatomic.h>
#import <sys/socket.h>
#import <unistd.h>

static const CGFloat kToolbarHeight = 38.0;
static const CGFloat kDragThresholdPts = 8.0;

#pragma mark - Coordinate Math (shared with --self-test)

typedef struct {
    CGFloat x;
    CGFloat y;
    BOOL inside;
} MappedPoint;

static CGRect ComputeAspectFitRect(CGSize containerSize, CGSize contentSize) {
    if (containerSize.width <= 0 || containerSize.height <= 0) {
        return CGRectZero;
    }
    CGFloat contentAspect = (contentSize.width > 0 && contentSize.height > 0)
        ? (contentSize.width / contentSize.height)
        : (390.0 / 844.0);
    CGFloat containerAspect = containerSize.width / containerSize.height;
    if (containerAspect > contentAspect) {
        CGFloat h = containerSize.height;
        CGFloat w = h * contentAspect;
        return CGRectMake((containerSize.width - w) * 0.5, 0.0, w, h);
    } else {
        CGFloat w = containerSize.width;
        CGFloat h = w / contentAspect;
        return CGRectMake(0.0, (containerSize.height - h) * 0.5, w, h);
    }
}

// AppKit coordinates have y=0 at bottom; iOS logical points have y=0 at top.
// rotCode: 0=0deg, 1=90deg CW, 2=180deg, 3=270deg CW (matches ios-re-agent IRH2 packet flags bits 1..2).
static MappedPoint MapViewPointToIOSRot(NSPoint viewPt, CGSize viewSize, CGSize videoSize, CGSize logicalPortraitSize, int rotCode) {
    MappedPoint out = {0, 0, NO};
    CGSize dispSize = (rotCode == 1 || rotCode == 3)
        ? CGSizeMake(videoSize.height, videoSize.width)
        : videoSize;
    CGRect fit = ComputeAspectFitRect(viewSize, dispSize);
    if (fit.size.width <= 1.0 || fit.size.height <= 1.0) return out;

    BOOL inside = (viewPt.x >= fit.origin.x - 1.0 && viewPt.x <= fit.origin.x + fit.size.width + 1.0 &&
                   viewPt.y >= fit.origin.y - 1.0 && viewPt.y <= fit.origin.y + fit.size.height + 1.0);

    CGFloat nx = (viewPt.x - fit.origin.x) / fit.size.width;
    CGFloat ny = 1.0 - ((viewPt.y - fit.origin.y) / fit.size.height);
    nx = fmin(fmax(nx, 0.0), 1.0);
    ny = fmin(fmax(ny, 0.0), 1.0);

    CGFloat u = nx, v = ny;
    if (rotCode == 1) {
        u = ny;
        v = 1.0 - nx;
    } else if (rotCode == 2) {
        u = 1.0 - nx;
        v = 1.0 - ny;
    } else if (rotCode == 3) {
        u = 1.0 - ny;
        v = nx;
    }

    CGFloat shortSide = fmin(logicalPortraitSize.width, logicalPortraitSize.height);
    CGFloat longSide  = fmax(logicalPortraitSize.width, logicalPortraitSize.height);
    if (shortSide <= 0 || longSide <= 0) {
        shortSide = 390.0;
        longSide = 844.0;
    }
    BOOL isLandscape = (rotCode == 0) && (videoSize.width > videoSize.height);
    CGFloat targetW = isLandscape ? longSide : shortSide;
    CGFloat targetH = isLandscape ? shortSide : longSide;

    out.x = round(u * targetW);
    out.y = round(v * targetH);
    out.inside = inside;
    return out;
}

static MappedPoint MapViewPointToIOS(NSPoint viewPt, CGSize viewSize, CGSize videoSize, CGSize logicalPortraitSize) {
    return MapViewPointToIOSRot(viewPt, viewSize, videoSize, logicalPortraitSize, 0);
}

#pragma mark - Agent HTTP Client

@interface AgentClient : NSObject
@property (nonatomic, copy) NSString *baseURL;
@property (nonatomic, copy, nullable) NSString *authToken;
@property (nonatomic, strong) NSURLSession *session;
- (instancetype)initWithBaseURL:(NSString *)baseURL authToken:(nullable NSString *)authToken;
- (void)getJSON:(NSString *)path timeout:(NSTimeInterval)timeout completion:(void (^)(NSDictionary * _Nullable json, NSError * _Nullable err))completion;
- (void)postJSON:(NSString *)path body:(NSDictionary *)body timeout:(NSTimeInterval)timeout completion:(void (^)(NSDictionary * _Nullable json, NSError * _Nullable err))completion;
- (void)getData:(NSString *)path timeout:(NSTimeInterval)timeout completion:(void (^)(NSData * _Nullable data, NSInteger statusCode, NSError * _Nullable err))completion;
@end

@implementation AgentClient

- (instancetype)initWithBaseURL:(NSString *)baseURL authToken:(nullable NSString *)authToken {
    if ((self = [super init])) {
        while ([baseURL hasSuffix:@"/"]) {
            baseURL = [baseURL substringToIndex:baseURL.length - 1];
        }
        _baseURL = [baseURL copy];
        _authToken = authToken.length ? [authToken copy] : nil;
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.HTTPMaximumConnectionsPerHost = 6;
        cfg.timeoutIntervalForRequest = 6.0;
        cfg.timeoutIntervalForResource = 10.0;
        cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
        _session = [NSURLSession sessionWithConfiguration:cfg];
    }
    return self;
}

- (void)_sendRequest:(NSURLRequest *)req retry:(BOOL)allowRetry completion:(void (^)(NSData * _Nullable data, NSInteger status, NSError * _Nullable err))completion {
    __weak typeof(self) weakSelf = self;
    NSURLSessionDataTask *task = [self.session dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (err && allowRetry) {
            // usbmuxd briefly drops sockets when CoreMediaIO switches USB config; retry once cleanly.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.18 * NSEC_PER_SEC)), dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0), ^{
                __strong typeof(weakSelf) strongSelf = weakSelf;
                if (strongSelf) {
                    [strongSelf _sendRequest:req retry:NO completion:completion];
                }
            });
            return;
        }
        NSInteger status = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
        if (completion) completion(data, status, err);
    }];
    [task resume];
}

- (void)getData:(NSString *)path timeout:(NSTimeInterval)timeout completion:(void (^)(NSData * _Nullable, NSInteger, NSError * _Nullable))completion {
    NSURL *url = [NSURL URLWithString:[self.baseURL stringByAppendingString:path]];
    if (!url) {
        if (completion) completion(nil, 0, [NSError errorWithDomain:@"AgentClient" code:-1 userInfo:@{NSLocalizedDescriptionKey: @"Invalid URL"}]);
        return;
    }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:timeout];
    req.HTTPMethod = @"GET";
    [req setValue:@"close" forHTTPHeaderField:@"Connection"];
    if (self.authToken.length > 0) {
        [req setValue:self.authToken forHTTPHeaderField:@"X-Auth-Token"];
    }
    [self _sendRequest:req retry:YES completion:completion];
}

- (void)getJSON:(NSString *)path timeout:(NSTimeInterval)timeout completion:(void (^)(NSDictionary * _Nullable, NSError * _Nullable))completion {
    [self getData:path timeout:timeout completion:^(NSData *data, NSInteger status, NSError *err) {
        if (err || !data) {
            if (completion) completion(nil, err);
            return;
        }
        NSError *jerr = nil;
        id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:&jerr];
        if ([obj isKindOfClass:[NSDictionary class]]) {
            if (completion) completion((NSDictionary *)obj, nil);
        } else {
            if (completion) completion(nil, jerr ?: [NSError errorWithDomain:@"AgentClient" code:status userInfo:@{NSLocalizedDescriptionKey: @"Invalid JSON"}]);
        }
    }];
}

- (void)postJSON:(NSString *)path body:(NSDictionary *)body timeout:(NSTimeInterval)timeout completion:(void (^)(NSDictionary * _Nullable, NSError * _Nullable))completion {
    NSURL *url = [NSURL URLWithString:[self.baseURL stringByAppendingString:path]];
    if (!url) {
        if (completion) completion(nil, [NSError errorWithDomain:@"AgentClient" code:-1 userInfo:@{NSLocalizedDescriptionKey: @"Invalid URL"}]);
        return;
    }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:timeout];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setValue:@"close" forHTTPHeaderField:@"Connection"];
    if (self.authToken.length > 0) {
        [req setValue:self.authToken forHTTPHeaderField:@"X-Auth-Token"];
    }
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:(body ?: @{}) options:0 error:nil];
    [self _sendRequest:req retry:YES completion:^(NSData *data, NSInteger status, NSError *err) {
        if (err || !data) {
            if (completion) completion(nil, err);
            return;
        }
        id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (completion) completion([obj isKindOfClass:[NSDictionary class]] ? obj : nil, nil);
    }];
}

@end

#pragma mark - Native Wi-Fi / USB 60 FPS H.264 Stream Client (IRH2 -> AVSampleBufferDisplayLayer)

@class H264StreamClient;
@protocol H264StreamClientDelegate <NSObject>
- (void)h264Client:(H264StreamClient *)client didReceiveSampleBuffer:(CMSampleBufferRef)sampleBuffer width:(int)width height:(int)height rotation:(int)rotCode;
- (void)h264Client:(H264StreamClient *)client didUpdateStatsFPS:(double)fps kbps:(double)kbps backend:(NSString *)backend;
- (void)h264Client:(H264StreamClient *)client didDisconnectWithStatus:(NSInteger)httpStatus reason:(NSString *)reason;
@end

@interface H264StreamClient : NSObject {
    _Atomic BOOL _stopped;
    int _sockFd;
    CMVideoFormatDescriptionRef _fmtDesc;
    FILE *_recFile;
    BOOL _recWaitingKey;
}
@property (nonatomic, weak) id<H264StreamClientDelegate> delegate;
@property (nonatomic, copy) NSString *baseURL;
@property (nonatomic, copy, nullable) NSString *authToken;
@property (nonatomic, assign) NSInteger targetFPS;
@property (nonatomic, assign) NSInteger streamWidth;
@property (nonatomic, assign) NSInteger bitrate;
@property (nonatomic, strong) dispatch_queue_t queue;
@property (nonatomic, strong) NSObject *sockLock;
@property (nonatomic, strong) NSObject *recLock;
@property (nonatomic, copy, nullable) NSString *recH264Path;
@property (nonatomic, copy, nullable) NSString *recMp4Path;
@property (nonatomic, readonly) BOOL isRecording;
@property (nonatomic, strong, nullable) NSData *spsData;
@property (nonatomic, strong, nullable) NSData *ppsData;
- (instancetype)initWithBaseURL:(NSString *)baseURL authToken:(nullable NSString *)authToken;
- (void)start;
- (void)stop;
- (BOOL)startRecordingToMp4Path:(NSString *)mp4Path;
- (void)stopRecordingWithCompletion:(void (^ _Nullable)(NSString * _Nullable finalPath, BOOL remuxed))completion;
@end

@implementation H264StreamClient

- (instancetype)initWithBaseURL:(NSString *)baseURL authToken:(nullable NSString *)authToken {
    if ((self = [super init])) {
        _baseURL = [baseURL copy];
        _authToken = authToken.length ? [authToken copy] : nil;
        _targetFPS = 60;
        _streamWidth = 3840;
        _bitrate = 16000000;
        _sockFd = -1;
        _fmtDesc = NULL;
        _recFile = NULL;
        _recWaitingKey = NO;
        atomic_init(&_stopped, YES);
        _queue = dispatch_queue_create("com.muyang.iosscrcpy.h264", DISPATCH_QUEUE_SERIAL);
        _sockLock = [[NSObject alloc] init];
        _recLock = [[NSObject alloc] init];
    }
    return self;
}

- (BOOL)isRecording {
    @synchronized (self.recLock) {
        return (_recFile != NULL);
    }
}

- (BOOL)startRecordingToMp4Path:(NSString *)mp4Path {
    if (!mp4Path.length) return NO;
    @synchronized (self.recLock) {
        if (_recFile) {
            fclose(_recFile);
            _recFile = NULL;
        }
        NSString *rawPath = [mp4Path stringByAppendingString:@".h264"];
        _recFile = fopen(rawPath.UTF8String, "wb");
        if (!_recFile) return NO;
        self.recH264Path = rawPath;
        self.recMp4Path = mp4Path;
        _recWaitingKey = YES;
        return YES;
    }
}

- (void)stopRecordingWithCompletion:(void (^ _Nullable)(NSString * _Nullable finalPath, BOOL remuxed))completion {
    NSString *rawPath = nil;
    NSString *mp4Path = nil;
    NSInteger fps = self.targetFPS > 0 ? self.targetFPS : 60;
    @synchronized (self.recLock) {
        if (!_recFile) {
            if (completion) completion(nil, NO);
            return;
        }
        fclose(_recFile);
        _recFile = NULL;
        _recWaitingKey = NO;
        rawPath = self.recH264Path;
        mp4Path = self.recMp4Path;
        self.recH264Path = nil;
        self.recMp4Path = nil;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *ffmpeg = nil;
        for (NSString *cand in @[@"/opt/homebrew/bin/ffmpeg", @"/usr/local/bin/ffmpeg", @"/usr/bin/ffmpeg"]) {
            if ([[NSFileManager defaultManager] isExecutableFileAtPath:cand]) {
                ffmpeg = cand;
                break;
            }
        }
        BOOL ok = NO;
        if (ffmpeg && rawPath.length && mp4Path.length) {
            NSTask *t = [[NSTask alloc] init];
            t.executableURL = [NSURL fileURLWithPath:ffmpeg];
            t.arguments = @[@"-y", @"-loglevel", @"error", @"-f", @"h264", @"-r", [NSString stringWithFormat:@"%ld", (long)fps],
                            @"-i", rawPath, @"-c:v", @"copy", @"-movflags", @"+faststart", mp4Path];
            t.standardOutput = [NSFileHandle fileHandleWithNullDevice];
            t.standardError = [NSFileHandle fileHandleWithNullDevice];
            NSError *err = nil;
            if ([t launchAndReturnError:&err]) {
                [t waitUntilExit];
                if (t.terminationStatus == 0 && [[NSFileManager defaultManager] fileExistsAtPath:mp4Path]) {
                    ok = YES;
                    [[NSFileManager defaultManager] removeItemAtPath:rawPath error:nil];
                }
            }
        }
        if (completion) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(ok ? mp4Path : rawPath, ok);
            });
        }
    });
}

- (void)dealloc {
    [self stopRecordingWithCompletion:nil];
    [self stop];
    if (_fmtDesc) {
        CFRelease(_fmtDesc);
        _fmtDesc = NULL;
    }
}

- (void)stop {
    atomic_store(&_stopped, YES);
    @synchronized (self.sockLock) {
        if (_sockFd >= 0) {
            shutdown(_sockFd, SHUT_RDWR);
            close(_sockFd);
            _sockFd = -1;
        }
    }
}

- (void)start {
    [self stop];
    atomic_store(&_stopped, NO);
    __weak typeof(self) weakSelf = self;
    dispatch_async(self.queue, ^{
        __strong typeof(weakSelf) s = weakSelf;
        if (s) [s _runLoop];
    });
}

- (BOOL)_sendAll:(int)fd bytes:(const uint8_t *)buf length:(size_t)len {
    size_t sent = 0;
    while (sent < len && !atomic_load(&_stopped)) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n <= 0) return NO;
        sent += (size_t)n;
    }
    return sent == len;
}

- (BOOL)_readExact:(int)fd into:(uint8_t *)dst length:(size_t)need rxBuf:(NSMutableData *)rxBuf rxPos:(NSUInteger *)rxPos {
    uint8_t tmp[65536];
    while ((rxBuf.length - *rxPos) < need) {
        if (atomic_load(&_stopped)) return NO;
        if (*rxPos > 0) {
            [rxBuf replaceBytesInRange:NSMakeRange(0, *rxPos) withBytes:NULL length:0];
            *rxPos = 0;
        }
        ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) return NO;
        [rxBuf appendBytes:tmp length:(NSUInteger)n];
    }
    memcpy(dst, (const uint8_t *)rxBuf.bytes + *rxPos, need);
    *rxPos += need;
    if (*rxPos > 32768) {
        [rxBuf replaceBytesInRange:NSMakeRange(0, *rxPos) withBytes:NULL length:0];
        *rxPos = 0;
    }
    return YES;
}

- (BOOL)_updateFormatDescriptionIfNeeded {
    if (!self.spsData.length || !self.ppsData.length) return (_fmtDesc != NULL);
    const uint8_t * const paramPtrs[2] = { (const uint8_t *)self.spsData.bytes, (const uint8_t *)self.ppsData.bytes };
    const size_t paramSizes[2] = { self.spsData.length, self.ppsData.length };
    CMVideoFormatDescriptionRef newFmt = NULL;
    OSStatus st = CMVideoFormatDescriptionCreateFromH264ParameterSets(
        kCFAllocatorDefault, 2, paramPtrs, paramSizes, 4, &newFmt);
    if (st == noErr && newFmt) {
        if (_fmtDesc) CFRelease(_fmtDesc);
        _fmtDesc = newFmt;
        return YES;
    }
    return (_fmtDesc != NULL);
}

- (void)_processAnnexB:(const uint8_t *)bytes length:(size_t)len tsMicros:(uint64_t)tsUs width:(int)w height:(int)h rotation:(int)rotCode {
    NSMutableData *avcc = [NSMutableData dataWithCapacity:len + 16];
    BOOL paramsChanged = NO;

    // Locate Annex-B start codes (00 00 00 01 or 00 00 01) and extract SPS/PPS + AVCC slices.
    size_t i = 0;
    while (i + 3 < len) {
        size_t scLen = 0;
        if (bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 1) {
            scLen = 3;
        } else if (i + 4 <= len && bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 0 && bytes[i + 3] == 1) {
            scLen = 4;
        }
        if (scLen == 0) {
            i++;
            continue;
        }
        size_t naluStart = i + scLen;
        size_t nextStart = len;
        for (size_t j = naluStart; j + 3 <= len; j++) {
            if (bytes[j] == 0 && bytes[j + 1] == 0 &&
                (bytes[j + 2] == 1 || (j + 3 < len && bytes[j + 2] == 0 && bytes[j + 3] == 1))) {
                nextStart = j;
                break;
            }
        }
        if (nextStart > naluStart) {
            const uint8_t *nalu = bytes + naluStart;
            size_t naluLen = nextStart - naluStart;
            uint8_t nalType = nalu[0] & 0x1F;
            if (nalType == 7) {
                NSData *sps = [NSData dataWithBytes:nalu length:naluLen];
                if (!self.spsData || ![self.spsData isEqualToData:sps]) {
                    self.spsData = sps;
                    paramsChanged = YES;
                }
            } else if (nalType == 8) {
                NSData *pps = [NSData dataWithBytes:nalu length:naluLen];
                if (!self.ppsData || ![self.ppsData isEqualToData:pps]) {
                    self.ppsData = pps;
                    paramsChanged = YES;
                }
            } else {
                uint32_t lenBE = CFSwapInt32HostToBig((uint32_t)naluLen);
                [avcc appendBytes:&lenBE length:4];
                [avcc appendBytes:nalu length:naluLen];
            }
        }
        i = nextStart;
    }

    if (paramsChanged || !_fmtDesc) {
        if (![self _updateFormatDescriptionIfNeeded]) return;
    }
    if (avcc.length == 0 || !_fmtDesc) return;

    CMBlockBufferRef blockBuf = NULL;
    if (CMBlockBufferCreateWithMemoryBlock(kCFAllocatorDefault, NULL, avcc.length, kCFAllocatorDefault, NULL, 0, avcc.length, 0, &blockBuf) != kCMBlockBufferNoErr || !blockBuf) {
        return;
    }
    if (CMBlockBufferReplaceDataBytes(avcc.bytes, blockBuf, 0, avcc.length) != kCMBlockBufferNoErr) {
        CFRelease(blockBuf);
        return;
    }

    CMSampleTimingInfo timing;
    timing.duration = kCMTimeInvalid;
    timing.presentationTimeStamp = CMTimeMake((int64_t)tsUs, 1000000);
    timing.decodeTimeStamp = kCMTimeInvalid;
    size_t sampleSize = avcc.length;
    CMSampleBufferRef sampleBuf = NULL;
    OSStatus st = CMSampleBufferCreateReady(kCFAllocatorDefault, blockBuf, _fmtDesc, 1, 1, &timing, 1, &sampleSize, &sampleBuf);
    if (st == noErr && sampleBuf) {
        CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuf, true);
        if (attachments && CFArrayGetCount(attachments) > 0) {
            CFMutableDictionaryRef dict = (CFMutableDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
            CFDictionarySetValue(dict, kCMSampleAttachmentKey_DisplayImmediately, kCFBooleanTrue);
        }
        [self.delegate h264Client:self didReceiveSampleBuffer:sampleBuf width:w height:h rotation:rotCode];
        CFRelease(sampleBuf);
    }
    CFRelease(blockBuf);
}

- (void)_runLoop {
    NSURLComponents *comp = [NSURLComponents componentsWithString:self.baseURL];
    NSString *host = comp.host.length ? comp.host : @"127.0.0.1";
    int port = comp.port ? comp.port.intValue : 8099;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    NSString *portStr = [NSString stringWithFormat:@"%d", port];
    if (getaddrinfo(host.UTF8String, portStr.UTF8String, &hints, &res) != 0 || !res) {
        if (!atomic_load(&_stopped)) {
            [self.delegate h264Client:self didDisconnectWithStatus:0 reason:@"无法解析设备地址"];
        }
        return;
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        freeaddrinfo(res);
        if (!atomic_load(&_stopped)) {
            [self.delegate h264Client:self didDisconnectWithStatus:0 reason:@"创建 Socket 失败"];
        }
        return;
    }

    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    int rcvBuf = 524288;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvBuf, sizeof(rcvBuf));
    struct timeval tv = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    @synchronized (self.sockLock) {
        if (atomic_load(&_stopped)) {
            close(fd);
            freeaddrinfo(res);
            return;
        }
        _sockFd = fd;
    }

    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        freeaddrinfo(res);
        [self stop];
        [self.delegate h264Client:self didDisconnectWithStatus:0 reason:@"连接设备失败（请确认手机与 Mac 在同一 Wi-Fi 且未锁屏）"];
        return;
    }
    freeaddrinfo(res);

    NSString *authLine = self.authToken.length ? [NSString stringWithFormat:@"X-Auth-Token: %@\r\n", self.authToken] : @"";
    NSString *req = [NSString stringWithFormat:
        @"GET /stream/h264?fps=%ld&width=%ld&bitrate=%ld HTTP/1.1\r\n"
        @"Host: %@:%d\r\n"
        @"%@"
        @"Connection: close\r\n\r\n",
        (long)self.targetFPS, (long)self.streamWidth, (long)self.bitrate, host, port, authLine];
    NSData *reqData = [req dataUsingEncoding:NSASCIIStringEncoding];
    if (![self _sendAll:fd bytes:reqData.bytes length:reqData.length]) {
        if (!atomic_load(&_stopped)) {
            [self.delegate h264Client:self didDisconnectWithStatus:0 reason:@"发送流请求失败"];
        }
        [self stop];
        return;
    }

    // Read HTTP response headers
    NSMutableData *rxBuf = [NSMutableData dataWithCapacity:65536];
    NSData *sep = [@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];
    NSRange sepRange = NSMakeRange(NSNotFound, 0);
    uint8_t tmp[4096];
    while (sepRange.location == NSNotFound && rxBuf.length < 8192 && !atomic_load(&_stopped)) {
        ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) break;
        [rxBuf appendBytes:tmp length:(NSUInteger)n];
        sepRange = [rxBuf rangeOfData:sep options:0 range:NSMakeRange(0, rxBuf.length)];
    }

    if (sepRange.location == NSNotFound) {
        if (!atomic_load(&_stopped)) {
            [self.delegate h264Client:self didDisconnectWithStatus:0 reason:@"视频流响应中断"];
        }
        [self stop];
        return;
    }

    NSString *hdrStr = [[NSString alloc] initWithBytes:rxBuf.bytes length:sepRange.location encoding:NSUTF8StringEncoding];
    NSArray<NSString *> *lines = [hdrStr componentsSeparatedByString:@"\r\n"];
    NSArray<NSString *> *stParts = [[lines firstObject] componentsSeparatedByString:@" "];
    NSInteger httpStatus = (stParts.count >= 2) ? [stParts[1] integerValue] : 500;
    NSString *backend = @"render_server";
    for (NSUInteger li = 1; li < lines.count; li++) {
        NSString *ln = lines[li];
        if ([[ln lowercaseString] hasPrefix:@"x-capture-backend:"]) {
            backend = [[ln substringFromIndex:18] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        }
    }

    if (httpStatus != 200) {
        if (!atomic_load(&_stopped)) {
            NSString *msg = (httpStatus == 401)
                ? @"Wi-Fi Token 校验失败（401）"
                : ((httpStatus == 404) ? @"手机端仍是旧版 .deb（需 v1.2.0 支持 H.264 流）" : [NSString stringWithFormat:@"H.264 流错误 HTTP %ld", (long)httpStatus]);
            [self.delegate h264Client:self didDisconnectWithStatus:httpStatus reason:msg];
        }
        [self stop];
        return;
    }

    NSUInteger rxPos = sepRange.location + sepRange.length;
    uint8_t shdr[12];
    if (![self _readExact:fd into:shdr length:sizeof(shdr) rxBuf:rxBuf rxPos:&rxPos] ||
        shdr[0] != 'I' || shdr[1] != 'R' || shdr[2] != 'H' || shdr[3] != '2') {
        if (!atomic_load(&_stopped)) {
            [self.delegate h264Client:self didDisconnectWithStatus:500 reason:@"无效的 IRH2 流头"];
        }
        [self stop];
        return;
    }

    uint16_t wBE = 0, hBE = 0;
    memcpy(&wBE, shdr + 4, 2);
    memcpy(&hBE, shdr + 6, 2);
    int vidW = (int)CFSwapInt16BigToHost(wBE);
    int vidH = (int)CFSwapInt16BigToHost(hBE);

    NSMutableData *pktBuf = [NSMutableData dataWithCapacity:131072];
    NSInteger framesInWin = 0;
    uint64_t bytesInWin = 0;
    double winStart = CFAbsoluteTimeGetCurrent();

    while (!atomic_load(&_stopped)) {
        @autoreleasepool {
            uint8_t phdr[13];
            if (![self _readExact:fd into:phdr length:sizeof(phdr) rxBuf:rxBuf rxPos:&rxPos]) break;
            uint64_t tsBE = 0;
            uint32_t lenBE = 0;
            memcpy(&tsBE, phdr + 1, 8);
            memcpy(&lenBE, phdr + 9, 4);
            uint64_t tsUs = CFSwapInt64BigToHost(tsBE);
            uint32_t plen = CFSwapInt32BigToHost(lenBE);
            if (plen == 0 || plen > 8 * 1024 * 1024) break;

            pktBuf.length = plen;
            if (![self _readExact:fd into:(uint8_t *)pktBuf.mutableBytes length:plen rxBuf:rxBuf rxPos:&rxPos]) break;

            int isKey = (phdr[0] & 0x01) ? 1 : 0;
            int rotCode = (phdr[0] >> 1) & 0x03;

            @synchronized (self.recLock) {
                if (_recFile) {
                    if (!_recWaitingKey || isKey) {
                        _recWaitingKey = NO;
                        fwrite(pktBuf.bytes, 1, plen, _recFile);
                    }
                }
            }

            [self _processAnnexB:(const uint8_t *)pktBuf.bytes length:plen tsMicros:tsUs width:vidW height:vidH rotation:rotCode];

            framesInWin++;
            bytesInWin += plen;
            double now = CFAbsoluteTimeGetCurrent();
            if (now - winStart >= 1.0) {
                double fps = framesInWin / (now - winStart);
                double kbps = (bytesInWin * 8.0) / ((now - winStart) * 1000.0);
                [self.delegate h264Client:self didUpdateStatsFPS:fps kbps:kbps backend:backend];
                framesInWin = 0;
                bytesInWin = 0;
                winStart = now;
            }
        }
    }

    BOOL wasStopped = atomic_load(&_stopped);
    [self stop];
    if (!wasStopped) {
        [self.delegate h264Client:self didDisconnectWithStatus:0 reason:@"H.264 视频流已断开（按 ⌘R 重连）"];
    }
}

@end

#pragma mark - Persistent Real-Time Multi-Touch Stream Client (/stream/touch)

@interface TouchStreamClient : NSObject {
    _Atomic BOOL _stopped;
    _Atomic BOOL _connected;
    _Atomic BOOL _unsupported;
    int _fd;
}
@property (nonatomic, copy) NSString *baseURL;
@property (nonatomic, copy, nullable) NSString *authToken;
@property (nonatomic, strong) dispatch_queue_t queue;
@property (nonatomic, strong, nullable) dispatch_source_t pingTimer;
- (instancetype)initWithBaseURL:(NSString *)baseURL authToken:(nullable NSString *)authToken;
- (void)start;
- (void)stop;
- (BOOL)isReady;
- (void)sendPhase:(NSString *)phase point:(CGPoint)pt;
- (void)sendPhase:(NSString *)phase p1:(CGPoint)p1 p2:(CGPoint)p2;
@end

@implementation TouchStreamClient

- (instancetype)initWithBaseURL:(NSString *)baseURL authToken:(nullable NSString *)authToken {
    if ((self = [super init])) {
        _baseURL = [baseURL copy];
        _authToken = authToken.length ? [authToken copy] : nil;
        _fd = -1;
        atomic_init(&_stopped, YES);
        atomic_init(&_connected, NO);
        atomic_init(&_unsupported, NO);
        _queue = dispatch_queue_create("com.muyang.iosscrcpy.touch", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

- (void)dealloc {
    [self stop];
}

- (BOOL)isReady {
    return atomic_load(&_connected) && !atomic_load(&_unsupported);
}

- (void)_closeFdLocked {
    if (_fd >= 0) {
        shutdown(_fd, SHUT_RDWR);
        close(_fd);
        _fd = -1;
    }
    atomic_store(&_connected, NO);
}

- (void)stop {
    atomic_store(&_stopped, YES);
    dispatch_async(self.queue, ^{
        if (self.pingTimer) {
            dispatch_source_cancel(self.pingTimer);
            self.pingTimer = nil;
        }
        [self _closeFdLocked];
    });
}

- (void)start {
    atomic_store(&_stopped, NO);
    atomic_store(&_unsupported, NO);
    __weak typeof(self) weakSelf = self;
    dispatch_async(self.queue, ^{
        __strong typeof(weakSelf) s = weakSelf;
        if (!s) return;
        [s _connectLocked];
        if (!s.pingTimer) {
            s.pingTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, s.queue);
            dispatch_source_set_timer(s.pingTimer, dispatch_time(DISPATCH_TIME_NOW, 18 * NSEC_PER_SEC), 18 * NSEC_PER_SEC, 2 * NSEC_PER_SEC);
            dispatch_source_set_event_handler(s.pingTimer, ^{
                __strong typeof(weakSelf) st = weakSelf;
                if (!st || atomic_load(&st->_stopped) || atomic_load(&st->_unsupported)) return;
                if (st->_fd >= 0) {
                    [st _writeLineLocked:"{\"t\":\"p\"}\n"];
                } else {
                    [st _connectLocked];
                }
            });
            dispatch_resume(s.pingTimer);
        }
    });
}

- (BOOL)_connectLocked {
    if (atomic_load(&_stopped) || atomic_load(&_unsupported)) return NO;
    [self _closeFdLocked];
    NSURLComponents *comp = [NSURLComponents componentsWithString:self.baseURL];
    NSString *host = comp.host.length ? comp.host : @"127.0.0.1";
    int port = comp.port ? comp.port.intValue : 8099;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    NSString *portStr = [NSString stringWithFormat:@"%d", port];
    if (getaddrinfo(host.UTF8String, portStr.UTF8String, &hints, &res) != 0 || !res) return NO;

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return NO; }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    struct timeval tv = {3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        freeaddrinfo(res);
        close(fd);
        return NO;
    }
    freeaddrinfo(res);

    NSString *authLine = self.authToken.length ? [NSString stringWithFormat:@"X-Auth-Token: %@\r\n", self.authToken] : @"";
    NSString *req = [NSString stringWithFormat:
        @"GET /stream/touch HTTP/1.1\r\n"
        @"Host: %@:%d\r\n"
        @"%@"
        @"Connection: close\r\n\r\n", host, port, authLine];
    NSData *reqData = [req dataUsingEncoding:NSASCIIStringEncoding];
    if (send(fd, reqData.bytes, reqData.length, 0) != (ssize_t)reqData.length) {
        close(fd);
        return NO;
    }

    char hdrBuf[1024];
    size_t got = 0;
    while (got + 1 < sizeof(hdrBuf)) {
        ssize_t n = recv(fd, hdrBuf + got, sizeof(hdrBuf) - 1 - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
        hdrBuf[got] = '\0';
        if (strstr(hdrBuf, "\r\n\r\n")) break;
    }
    int status = 0;
    if (got > 12) sscanf(hdrBuf, "HTTP/%*s %d", &status);
    if (status == 404) {
        atomic_store(&_unsupported, YES);
        close(fd);
        return NO;
    }
    if (status != 200) {
        close(fd);
        return NO;
    }

    _fd = fd;
    atomic_store(&_connected, YES);
    return YES;
}

- (void)_writeLineLocked:(const char *)line {
    if (!line || atomic_load(&_stopped) || atomic_load(&_unsupported)) return;
    if (_fd < 0 && ![self _connectLocked]) return;
    size_t len = strlen(line);
    ssize_t n = send(_fd, line, len, 0);
    if (n != (ssize_t)len) {
        [self _closeFdLocked];
        if ([self _connectLocked]) {
            send(_fd, line, len, 0);
        }
    }
}

- (void)sendPhase:(NSString *)phase point:(CGPoint)pt {
    NSString *line = [NSString stringWithFormat:@"{\"t\":\"%@\",\"x\":%.1f,\"y\":%.1f}\n", phase, pt.x, pt.y];
    dispatch_async(self.queue, ^{
        [self _writeLineLocked:line.UTF8String];
    });
}

- (void)sendPhase:(NSString *)phase p1:(CGPoint)p1 p2:(CGPoint)p2 {
    NSString *line = [NSString stringWithFormat:@"{\"t\":\"%@\",\"f\":[[%.1f,%.1f],[%.1f,%.1f]]}\n",
                      phase, p1.x, p1.y, p2.x, p2.y];
    dispatch_async(self.queue, ^{
        [self _writeLineLocked:line.UTF8String];
    });
}

@end

@protocol StageViewDelegate <NSObject>
- (BOOL)stageIsLiveTouchReady;
- (void)stageDidLiveTouchPhase:(NSString *)phase atIOSPoint:(CGPoint)pt;
- (void)stageDidLiveMultiTouchPhase:(NSString *)phase p1:(CGPoint)p1 p2:(CGPoint)p2;
- (void)stageDidTapAtIOSPoint:(CGPoint)pt duration:(NSTimeInterval)duration;
- (void)stageDidSwipeFromIOSPoint:(CGPoint)fromPt toIOSPoint:(CGPoint)toPt duration:(NSTimeInterval)duration;
- (void)stageDidSyncGestureStart:(CGPoint)startPt end:(CGPoint)endPt duration:(NSTimeInterval)duration moved:(BOOL)moved;
- (void)stageDidRightClick;
- (void)stageDidHoverIOSPoint:(CGPoint)pt inside:(BOOL)inside;
- (void)stageDidTypeText:(NSString *)text method:(NSString *)method;
- (void)stageDidPressKey:(NSString *)keyName modifiers:(nullable NSArray<NSString *> *)modifiers;
- (void)stageDidCopyFromDevice;
- (void)stageDidDropFilePath:(NSString *)filePath;
@end

@interface StageView : NSView <NSTextInputClient, NSDraggingDestination>
@property (nonatomic, weak) id<StageViewDelegate> delegate;
@property (nonatomic, assign) CGSize videoSize;
@property (nonatomic, assign) CGSize logicalPortraitSize;
@property (nonatomic, assign) int rotationCode;
@property (nonatomic, strong, nullable) AVCaptureVideoPreviewLayer *previewLayer;
@property (nonatomic, strong) AVSampleBufferDisplayLayer *h264Layer;
@property (nonatomic, strong) NSImageView *fallbackImageView;
@property (nonatomic, strong) CALayer *overlayLayer;
@property (nonatomic, strong) CAShapeLayer *dragLineLayer;
@property (nonatomic, strong) CAShapeLayer *fingerDot1;
@property (nonatomic, strong) CAShapeLayer *fingerDot2;
@property (nonatomic, assign) BOOL dragging;
@property (nonatomic, assign) BOOL liveGestureActive;
@property (nonatomic, assign) BOOL pinchGestureActive;
@property (nonatomic, assign) BOOL invertScroll;
@property (nonatomic, assign) NSPoint dragStartViewPt;
@property (nonatomic, assign) MappedPoint dragStartIOSPt;
@property (nonatomic, assign) NSTimeInterval dragStartTime;
@property (nonatomic, assign) NSTimeInterval lastMoveSentTime;
@property (nonatomic, assign) CGPoint pinchCenterIOS;
@property (nonatomic, assign) CGFloat pinchRadius;
@property (nonatomic, assign) BOOL scrollTouchDown;
@property (nonatomic, assign) CGPoint scrollTouchCurIOS;
@property (nonatomic, assign) CGFloat scrollAccumX;
@property (nonatomic, assign) CGFloat scrollAccumY;
@property (nonatomic, assign) MappedPoint scrollAnchorIOS;
@property (nonatomic, strong, nullable) NSTimer *scrollTimer;
@property (nonatomic, strong, nullable) NSTimer *wheelPinchTimer;
@property (nonatomic, copy) NSString *markedTextBuf;
@property (nonatomic, strong) NSTextField *imePreviewPill;
- (void)attachPreviewLayer:(nullable AVCaptureVideoPreviewLayer *)layer;
- (void)setUsingFallbackImage:(BOOL)useFallback;
- (void)setUsingH264Layer:(BOOL)useH264;
- (void)enqueueH264SampleBuffer:(CMSampleBufferRef)sampleBuffer;
- (void)showTapRippleAtViewPoint:(NSPoint)pt;
- (void)applyH264LayerTransform;
@end

@implementation StageView

- (instancetype)initWithFrame:(NSRect)frameRect {
    if ((self = [super initWithFrame:frameRect])) {
        self.wantsLayer = YES;
        self.layer.backgroundColor = [NSColor blackColor].CGColor;
        _videoSize = CGSizeMake(390, 844);
        _logicalPortraitSize = CGSizeMake(390, 844);

        _fallbackImageView = [[NSImageView alloc] initWithFrame:self.bounds];
        _fallbackImageView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        _fallbackImageView.imageScaling = NSImageScaleProportionallyUpOrDown;
        _fallbackImageView.hidden = YES;
        [self addSubview:_fallbackImageView];

        _overlayLayer = [CALayer layer];
        _overlayLayer.frame = self.bounds;
        _overlayLayer.zPosition = 50;
        [self.layer addSublayer:_overlayLayer];

        _h264Layer = [[AVSampleBufferDisplayLayer alloc] init];
        _h264Layer.frame = self.bounds;
        _h264Layer.videoGravity = AVLayerVideoGravityResizeAspect;
        _h264Layer.backgroundColor = [NSColor blackColor].CGColor;
        _h264Layer.zPosition = 12;
        _h264Layer.hidden = YES;
        [self.layer insertSublayer:_h264Layer below:_overlayLayer];

        _dragLineLayer = [CAShapeLayer layer];
        _dragLineLayer.strokeColor = [NSColor colorWithRed:0.30 green:0.56 blue:1.0 alpha:0.95].CGColor;
        _dragLineLayer.fillColor = nil;
        _dragLineLayer.lineWidth = 3.0;
        _dragLineLayer.lineCap = kCALineCapRound;
        _dragLineLayer.lineDashPattern = @[@6, @4];
        [_overlayLayer addSublayer:_dragLineLayer];

        for (int fi = 0; fi < 2; fi++) {
            CAShapeLayer *dot = [CAShapeLayer layer];
            dot.bounds = CGRectMake(0, 0, 22.0, 22.0);
            CGPathRef dp = CGPathCreateWithEllipseInRect(dot.bounds, NULL);
            dot.path = dp;
            CGPathRelease(dp);
            dot.fillColor = [NSColor colorWithRed:0.30 green:0.58 blue:1.0 alpha:0.32].CGColor;
            dot.strokeColor = [NSColor colorWithRed:0.55 green:0.78 blue:1.0 alpha:0.92].CGColor;
            dot.lineWidth = 2.0;
            dot.hidden = YES;
            [_overlayLayer addSublayer:dot];
            if (fi == 0) _fingerDot1 = dot; else _fingerDot2 = dot;
        }

        _markedTextBuf = @"";
        _imePreviewPill = [NSTextField labelWithString:@""];
        _imePreviewPill.wantsLayer = YES;
        _imePreviewPill.font = [NSFont systemFontOfSize:13 weight:NSFontWeightMedium];
        _imePreviewPill.textColor = [NSColor whiteColor];
        _imePreviewPill.backgroundColor = [NSColor colorWithRed:0.12 green:0.15 blue:0.22 alpha:0.92];
        _imePreviewPill.drawsBackground = YES;
        _imePreviewPill.layer.cornerRadius = 6.0;
        _imePreviewPill.hidden = YES;
        [self addSubview:_imePreviewPill];

        NSTrackingArea *ta = [[NSTrackingArea alloc] initWithRect:NSZeroRect
                                                          options:(NSTrackingInVisibleRect | NSTrackingActiveAlways | NSTrackingMouseMoved)
                                                            owner:self
                                                         userInfo:nil];
        [self addTrackingArea:ta];
        [self registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
    }
    return self;
}

- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    NSArray<NSURL *> *urls = [[sender draggingPasteboard] readObjectsForClasses:@[[NSURL class]] options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
    for (NSURL *u in urls) {
        if ([[u.pathExtension lowercaseString] isEqualToString:@"ipa"]) {
            return NSDragOperationCopy;
        }
    }
    return NSDragOperationNone;
}

- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
    NSArray<NSURL *> *urls = [[sender draggingPasteboard] readObjectsForClasses:@[[NSURL class]] options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
    for (NSURL *u in urls) {
        if ([[u.pathExtension lowercaseString] isEqualToString:@"ipa"]) {
            [self.delegate stageDidDropFilePath:u.path];
            return YES;
        }
    }
    return NO;
}

- (BOOL)isFlipped {
    return NO; // Keep standard AppKit bottom-left so AVCaptureVideoPreviewLayer stays right-side up.
}

- (BOOL)acceptsFirstMouse:(NSEvent *)event {
    (void)event;
    return YES;
}

- (BOOL)acceptsFirstResponder {
    return YES;
}

- (void)_updateIMEPill {
    if (self.markedTextBuf.length == 0) {
        self.imePreviewPill.hidden = YES;
        return;
    }
    self.imePreviewPill.stringValue = [NSString stringWithFormat:@" %@ ", self.markedTextBuf];
    [self.imePreviewPill sizeToFit];
    NSSize sz = self.imePreviewPill.frame.size;
    CGFloat w = fmin(sz.width + 12.0, self.bounds.size.width - 24.0);
    CGFloat x = round((self.bounds.size.width - w) * 0.5);
    self.imePreviewPill.frame = NSMakeRect(x, 14.0, w, sz.height + 6.0);
    self.imePreviewPill.hidden = NO;
}

- (void)applyH264LayerTransform {
    CGSize bs = self.bounds.size;
    int r = self.rotationCode & 3;
    CGFloat angle = 0.0;
    if (r == 1) angle = -M_PI_2;
    else if (r == 2) angle = M_PI;
    else if (r == 3) angle = M_PI_2;

    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    self.h264Layer.transform = CATransform3DIdentity;
    if (r == 1 || r == 3) {
        self.h264Layer.bounds = CGRectMake(0, 0, bs.height, bs.width);
    } else {
        self.h264Layer.bounds = CGRectMake(0, 0, bs.width, bs.height);
    }
    self.h264Layer.position = CGPointMake(bs.width * 0.5, bs.height * 0.5);
    self.h264Layer.transform = CATransform3DMakeRotation(angle, 0.0, 0.0, 1.0);
    [CATransaction commit];
}

- (void)layout {
    [super layout];
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    self.previewLayer.frame = self.bounds;
    self.overlayLayer.frame = self.bounds;
    [CATransaction commit];
    [self applyH264LayerTransform];
}

- (void)attachPreviewLayer:(nullable AVCaptureVideoPreviewLayer *)layer {
    if (self.previewLayer) {
        [self.previewLayer removeFromSuperlayer];
    }
    self.previewLayer = layer;
    if (layer) {
        layer.frame = self.bounds;
        layer.videoGravity = AVLayerVideoGravityResizeAspect;
        layer.zPosition = 10;
        [self.layer insertSublayer:layer below:self.overlayLayer];
    }
}

- (void)setUsingFallbackImage:(BOOL)useFallback {
    self.fallbackImageView.hidden = !useFallback;
    if (useFallback) {
        self.previewLayer.hidden = YES;
        self.h264Layer.hidden = YES;
    } else {
        self.previewLayer.hidden = NO;
    }
}

- (void)setUsingH264Layer:(BOOL)useH264 {
    self.h264Layer.hidden = !useH264;
    if (useH264) {
        self.fallbackImageView.hidden = YES;
        self.previewLayer.hidden = YES;
    }
}

- (void)enqueueH264SampleBuffer:(CMSampleBufferRef)sampleBuffer {
    if (!sampleBuffer) return;
    if (self.h264Layer.status == AVQueuedSampleBufferRenderingStatusFailed) {
        [self.h264Layer flush];
    }
    [self.h264Layer enqueueSampleBuffer:sampleBuffer];
}

- (void)showTapRippleAtViewPoint:(NSPoint)pt {
    CAShapeLayer *circle = [CAShapeLayer layer];
    CGFloat r = 12.0;
    circle.bounds = CGRectMake(0, 0, r * 2, r * 2);
    circle.position = CGPointMake(pt.x, pt.y);
    CGPathRef circlePath = CGPathCreateWithEllipseInRect(circle.bounds, NULL);
    circle.path = circlePath;
    CGPathRelease(circlePath);
    circle.fillColor = [NSColor colorWithRed:0.30 green:0.56 blue:1.0 alpha:0.28].CGColor;
    circle.strokeColor = [NSColor colorWithRed:0.30 green:0.56 blue:1.0 alpha:0.95].CGColor;
    circle.lineWidth = 2.0;
    [self.overlayLayer addSublayer:circle];

    CABasicAnimation *scale = [CABasicAnimation animationWithKeyPath:@"transform.scale"];
    scale.fromValue = @0.45;
    scale.toValue = @2.1;

    CABasicAnimation *fade = [CABasicAnimation animationWithKeyPath:@"opacity"];
    fade.fromValue = @1.0;
    fade.toValue = @0.0;

    CAAnimationGroup *grp = [CAAnimationGroup animation];
    grp.animations = @[scale, fade];
    grp.duration = 0.36;
    grp.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseOut];
    grp.removedOnCompletion = NO;
    grp.fillMode = kCAFillModeForwards;
    [circle addAnimation:grp forKey:@"ripple"];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.40 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [circle removeFromSuperlayer];
    });
}

- (void)_updateDragLineFrom:(NSPoint)p1 to:(NSPoint)p2 {
    CGMutablePathRef path = CGPathCreateMutable();
    CGPathMoveToPoint(path, NULL, p1.x, p1.y);
    CGPathAddLineToPoint(path, NULL, p2.x, p2.y);
    self.dragLineLayer.path = path;
    CGPathRelease(path);
}

- (void)_showFingerDot:(CAShapeLayer *)dot atViewPoint:(NSPoint)pt {
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    dot.position = CGPointMake(pt.x, pt.y);
    dot.hidden = NO;
    [CATransaction commit];
}

- (void)_hideFingerDots {
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    self.fingerDot1.hidden = YES;
    self.fingerDot2.hidden = YES;
    [CATransaction commit];
}

- (CGSize)_currentIOSLogicalBounds {
    CGFloat shortSide = fmin(self.logicalPortraitSize.width, self.logicalPortraitSize.height);
    CGFloat longSide  = fmax(self.logicalPortraitSize.width, self.logicalPortraitSize.height);
    if (shortSide <= 0 || longSide <= 0) { shortSide = 390.0; longSide = 844.0; }
    BOOL isLand = (self.rotationCode == 0) && (self.videoSize.width > self.videoSize.height);
    return isLand ? CGSizeMake(longSide, shortSide) : CGSizeMake(shortSide, longSide);
}

- (CGPoint)_mirrorIOSPoint:(CGPoint)p aroundCenter:(CGPoint)c {
    CGSize lim = [self _currentIOSLogicalBounds];
    CGFloat mx = fmin(fmax(2.0 * c.x - p.x, 4.0), lim.width - 4.0);
    CGFloat my = fmin(fmax(2.0 * c.y - p.y, 4.0), lim.height - 4.0);
    return CGPointMake(round(mx), round(my));
}

- (NSPoint)_mirrorViewPoint:(NSPoint)p {
    CGRect fit = ComputeAspectFitRect(self.bounds.size, (self.rotationCode == 1 || self.rotationCode == 3)
                                      ? CGSizeMake(self.videoSize.height, self.videoSize.width)
                                      : self.videoSize);
    CGFloat cx = fit.origin.x + fit.size.width * 0.5;
    CGFloat cy = fit.origin.y + fit.size.height * 0.5;
    return NSMakePoint(2.0 * cx - p.x, 2.0 * cy - p.y);
}

- (void)mouseMoved:(NSEvent *)event {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    MappedPoint mp = MapViewPointToIOSRot(pt, self.bounds.size, self.videoSize, self.logicalPortraitSize, self.rotationCode);
    [self.delegate stageDidHoverIOSPoint:CGPointMake(mp.x, mp.y) inside:mp.inside];
}

- (void)mouseDown:(NSEvent *)event {
    [self.window makeFirstResponder:self];
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    MappedPoint mp = MapViewPointToIOSRot(pt, self.bounds.size, self.videoSize, self.logicalPortraitSize, self.rotationCode);
    if (!mp.inside) return;

    self.dragging = YES;
    self.dragStartViewPt = pt;
    self.dragStartIOSPt = mp;
    self.dragStartTime = CFAbsoluteTimeGetCurrent();
    self.lastMoveSentTime = self.dragStartTime;
    self.dragLineLayer.path = NULL;

    BOOL liveReady = [self.delegate stageIsLiveTouchReady];
    BOOL altPinch = ((event.modifierFlags & NSEventModifierFlagOption) != 0);
    self.liveGestureActive = liveReady;
    self.pinchGestureActive = (liveReady && altPinch);

    if (self.pinchGestureActive) {
        CGSize lim = [self _currentIOSLogicalBounds];
        self.pinchCenterIOS = CGPointMake(lim.width * 0.5, lim.height * 0.5);
        CGPoint p1 = CGPointMake(mp.x, mp.y);
        CGPoint p2 = [self _mirrorIOSPoint:p1 aroundCenter:self.pinchCenterIOS];
        [self _showFingerDot:self.fingerDot1 atViewPoint:pt];
        [self _showFingerDot:self.fingerDot2 atViewPoint:[self _mirrorViewPoint:pt]];
        [self.delegate stageDidLiveMultiTouchPhase:@"d" p1:p1 p2:p2];
    } else if (self.liveGestureActive) {
        [self _showFingerDot:self.fingerDot1 atViewPoint:pt];
        [self.delegate stageDidLiveTouchPhase:@"d" atIOSPoint:CGPointMake(mp.x, mp.y)];
    } else {
        [self _showFingerDot:self.fingerDot1 atViewPoint:pt];
    }
}

- (void)mouseDragged:(NSEvent *)event {
    if (!self.dragging) return;
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    MappedPoint mp = MapViewPointToIOSRot(pt, self.bounds.size, self.videoSize, self.logicalPortraitSize, self.rotationCode);
    [self.delegate stageDidHoverIOSPoint:CGPointMake(mp.x, mp.y) inside:mp.inside];

    NSTimeInterval now = CFAbsoluteTimeGetCurrent();
    if (self.pinchGestureActive) {
        [self _showFingerDot:self.fingerDot1 atViewPoint:pt];
        [self _showFingerDot:self.fingerDot2 atViewPoint:[self _mirrorViewPoint:pt]];
        if (now - self.lastMoveSentTime >= 0.014) {
            self.lastMoveSentTime = now;
            CGPoint p1 = CGPointMake(mp.x, mp.y);
            CGPoint p2 = [self _mirrorIOSPoint:p1 aroundCenter:self.pinchCenterIOS];
            [self.delegate stageDidLiveMultiTouchPhase:@"m" p1:p1 p2:p2];
        }
        return;
    }

    if (self.liveGestureActive) {
        [self _showFingerDot:self.fingerDot1 atViewPoint:pt];
        if (now - self.lastMoveSentTime >= 0.014) {
            self.lastMoveSentTime = now;
            [self.delegate stageDidLiveTouchPhase:@"m" atIOSPoint:CGPointMake(mp.x, mp.y)];
        }
        return;
    }

    CGFloat dist = hypot(pt.x - self.dragStartViewPt.x, pt.y - self.dragStartViewPt.y);
    if (dist >= kDragThresholdPts) {
        [self _updateDragLineFrom:self.dragStartViewPt to:pt];
    }
}

- (void)mouseUp:(NSEvent *)event {
    if (!self.dragging) return;
    self.dragging = NO;
    self.dragLineLayer.path = NULL;
    [self _hideFingerDots];

    NSPoint endViewPt = [self convertPoint:event.locationInWindow fromView:nil];
    MappedPoint endIOS = MapViewPointToIOSRot(endViewPt, self.bounds.size, self.videoSize, self.logicalPortraitSize, self.rotationCode);
    CGFloat dist = hypot(endViewPt.x - self.dragStartViewPt.x, endViewPt.y - self.dragStartViewPt.y);
    NSTimeInterval dt = CFAbsoluteTimeGetCurrent() - self.dragStartTime;

    if (self.pinchGestureActive) {
        self.pinchGestureActive = NO;
        CGPoint p1 = CGPointMake(endIOS.x, endIOS.y);
        CGPoint p2 = [self _mirrorIOSPoint:p1 aroundCenter:self.pinchCenterIOS];
        [self.delegate stageDidLiveMultiTouchPhase:@"u" p1:p1 p2:p2];
        return;
    }

    if (self.liveGestureActive) {
        self.liveGestureActive = NO;
        [self.delegate stageDidLiveTouchPhase:@"u" atIOSPoint:CGPointMake(endIOS.x, endIOS.y)];
        if (dist < kDragThresholdPts) {
            [self showTapRippleAtViewPoint:endViewPt];
        }
        [self.delegate stageDidSyncGestureStart:CGPointMake(self.dragStartIOSPt.x, self.dragStartIOSPt.y)
                                            end:CGPointMake(endIOS.x, endIOS.y)
                                       duration:fmin(fmax(dt, 0.05), 4.0)
                                          moved:(dist >= kDragThresholdPts)];
        return;
    }

    if (dist < kDragThresholdPts) {
        [self showTapRippleAtViewPoint:self.dragStartViewPt];
        // Pass actual hold duration so long-press works even on older v1.2.0 agent!
        NSTimeInterval holdDur = fmin(fmax(dt, 0.05), 2.0);
        [self.delegate stageDidTapAtIOSPoint:CGPointMake(self.dragStartIOSPt.x, self.dragStartIOSPt.y) duration:holdDur];
    } else {
        NSTimeInterval dur = fmin(fmax(dt, 0.14), 0.90);
        [self.delegate stageDidSwipeFromIOSPoint:CGPointMake(self.dragStartIOSPt.x, self.dragStartIOSPt.y)
                                      toIOSPoint:CGPointMake(endIOS.x, endIOS.y)
                                        duration:dur];
    }
}

- (void)magnifyWithEvent:(NSEvent *)event {
    if (![self.delegate stageIsLiveTouchReady]) return;
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    MappedPoint mp = MapViewPointToIOSRot(pt, self.bounds.size, self.videoSize, self.logicalPortraitSize, self.rotationCode);
    CGSize lim = [self _currentIOSLogicalBounds];

    if (event.phase == NSEventPhaseBegan) {
        self.pinchCenterIOS = mp.inside ? CGPointMake(mp.x, mp.y) : CGPointMake(lim.width * 0.5, lim.height * 0.5);
        self.pinchRadius = 75.0;
        CGPoint p1 = CGPointMake(fmax(10.0, self.pinchCenterIOS.x - self.pinchRadius * 0.7), fmax(10.0, self.pinchCenterIOS.y - self.pinchRadius * 0.7));
        CGPoint p2 = CGPointMake(fmin(lim.width - 10.0, self.pinchCenterIOS.x + self.pinchRadius * 0.7), fmin(lim.height - 10.0, self.pinchCenterIOS.y + self.pinchRadius * 0.7));
        [self.delegate stageDidLiveMultiTouchPhase:@"d" p1:p1 p2:p2];
    } else if (event.phase == NSEventPhaseChanged) {
        self.pinchRadius = fmin(fmax(self.pinchRadius * (1.0 + event.magnification), 20.0), 220.0);
        CGPoint p1 = CGPointMake(fmax(10.0, self.pinchCenterIOS.x - self.pinchRadius * 0.7), fmax(10.0, self.pinchCenterIOS.y - self.pinchRadius * 0.7));
        CGPoint p2 = CGPointMake(fmin(lim.width - 10.0, self.pinchCenterIOS.x + self.pinchRadius * 0.7), fmin(lim.height - 10.0, self.pinchCenterIOS.y + self.pinchRadius * 0.7));
        [self.delegate stageDidLiveMultiTouchPhase:@"m" p1:p1 p2:p2];
    } else if (event.phase == NSEventPhaseEnded || event.phase == NSEventPhaseCancelled) {
        CGPoint p1 = CGPointMake(fmax(10.0, self.pinchCenterIOS.x - self.pinchRadius * 0.7), fmax(10.0, self.pinchCenterIOS.y - self.pinchRadius * 0.7));
        CGPoint p2 = CGPointMake(fmin(lim.width - 10.0, self.pinchCenterIOS.x + self.pinchRadius * 0.7), fmin(lim.height - 10.0, self.pinchCenterIOS.y + self.pinchRadius * 0.7));
        [self.delegate stageDidLiveMultiTouchPhase:@"u" p1:p1 p2:p2];
    }
}

- (void)rightMouseDown:(NSEvent *)event {
    (void)event;
    [self.delegate stageDidRightClick];
}

- (void)scrollWheel:(NSEvent *)event {
    NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
    MappedPoint mp = MapViewPointToIOSRot(pt, self.bounds.size, self.videoSize, self.logicalPortraitSize, self.rotationCode);
    if (!mp.inside) return;

    BOOL liveReady = [self.delegate stageIsLiveTouchReady];
    CGSize lim = [self _currentIOSLogicalBounds];

    // Ctrl + ScrollWheel => smooth 2-finger pinch zoom for mouse users!
    if (liveReady && ((event.modifierFlags & NSEventModifierFlagControl) != 0)) {
        if (!self.wheelPinchTimer) {
            self.pinchCenterIOS = CGPointMake(mp.x, mp.y);
            self.pinchRadius = 80.0;
            CGPoint p1 = CGPointMake(fmax(10.0, self.pinchCenterIOS.x - self.pinchRadius * 0.7), fmax(10.0, self.pinchCenterIOS.y - self.pinchRadius * 0.7));
            CGPoint p2 = CGPointMake(fmin(lim.width - 10.0, self.pinchCenterIOS.x + self.pinchRadius * 0.7), fmin(lim.height - 10.0, self.pinchCenterIOS.y + self.pinchRadius * 0.7));
            [self.delegate stageDidLiveMultiTouchPhase:@"d" p1:p1 p2:p2];
        }
        CGFloat step = (event.hasPreciseScrollingDeltas ? event.scrollingDeltaY * 0.8 : event.scrollingDeltaY * 9.0);
        self.pinchRadius = fmin(fmax(self.pinchRadius + step, 22.0), 220.0);
        CGPoint p1 = CGPointMake(fmax(10.0, self.pinchCenterIOS.x - self.pinchRadius * 0.7), fmax(10.0, self.pinchCenterIOS.y - self.pinchRadius * 0.7));
        CGPoint p2 = CGPointMake(fmin(lim.width - 10.0, self.pinchCenterIOS.x + self.pinchRadius * 0.7), fmin(lim.height - 10.0, self.pinchCenterIOS.y + self.pinchRadius * 0.7));
        [self.delegate stageDidLiveMultiTouchPhase:@"m" p1:p1 p2:p2];
        [self.wheelPinchTimer invalidate];
        __weak typeof(self) weakSelf = self;
        self.wheelPinchTimer = [NSTimer scheduledTimerWithTimeInterval:0.18 repeats:NO block:^(NSTimer * _Nonnull timer) {
            (void)timer;
            __strong typeof(weakSelf) s = weakSelf;
            if (!s) return;
            s.wheelPinchTimer = nil;
            CGSize lm = [s _currentIOSLogicalBounds];
            CGPoint q1 = CGPointMake(fmax(10.0, s.pinchCenterIOS.x - s.pinchRadius * 0.7), fmax(10.0, s.pinchCenterIOS.y - s.pinchRadius * 0.7));
            CGPoint q2 = CGPointMake(fmin(lm.width - 10.0, s.pinchCenterIOS.x + s.pinchRadius * 0.7), fmin(lm.height - 10.0, s.pinchCenterIOS.y + s.pinchRadius * 0.7));
            [s.delegate stageDidLiveMultiTouchPhase:@"u" p1:q1 p2:q2];
        }];
        return;
    }

    if (event.phase == NSEventPhaseEnded || event.phase == NSEventPhaseCancelled) {
        if (self.scrollTouchDown) {
            self.scrollTouchDown = NO;
            [self.scrollTimer invalidate];
            self.scrollTimer = nil;
            [self.delegate stageDidLiveTouchPhase:@"u" atIOSPoint:self.scrollTouchCurIOS];
        }
        return;
    }

    // Ignore macOS trackpad momentum phase so iOS native inertia handles deceleration cleanly
    if (liveReady && event.momentumPhase != NSEventPhaseNone) {
        return;
    }

    if (liveReady) {
        CGFloat mul = event.hasPreciseScrollingDeltas ? 1.4 : 18.0;
        CGFloat dir = self.invertScroll ? -1.0 : 1.0;
        if (!self.scrollTouchDown) {
            self.scrollTouchDown = YES;
            self.scrollTouchCurIOS = CGPointMake(fmin(fmax(mp.x, 24.0), lim.width - 24.0),
                                                 fmin(fmax(mp.y, 60.0), lim.height - 60.0));
            [self.delegate stageDidLiveTouchPhase:@"d" atIOSPoint:self.scrollTouchCurIOS];
        }
        CGFloat nx = fmin(fmax(self.scrollTouchCurIOS.x + event.scrollingDeltaX * mul * dir, 12.0), lim.width - 12.0);
        CGFloat ny = fmin(fmax(self.scrollTouchCurIOS.y + event.scrollingDeltaY * mul * dir, 24.0), lim.height - 24.0);
        self.scrollTouchCurIOS = CGPointMake(nx, ny);
        [self.delegate stageDidLiveTouchPhase:@"m" atIOSPoint:self.scrollTouchCurIOS];

        [self.scrollTimer invalidate];
        __weak typeof(self) weakSelf = self;
        self.scrollTimer = [NSTimer scheduledTimerWithTimeInterval:0.095 repeats:NO block:^(NSTimer * _Nonnull timer) {
            (void)timer;
            __strong typeof(weakSelf) s = weakSelf;
            if (!s || !s.scrollTouchDown) return;
            s.scrollTouchDown = NO;
            s.scrollTimer = nil;
            [s.delegate stageDidLiveTouchPhase:@"u" atIOSPoint:s.scrollTouchCurIOS];
        }];
        return;
    }

    CGFloat mul = event.hasPreciseScrollingDeltas ? 2.5 : 22.0;
    CGFloat dir = self.invertScroll ? -1.0 : 1.0;
    self.scrollAccumX += event.scrollingDeltaX * mul * dir;
    self.scrollAccumY += event.scrollingDeltaY * mul * dir;
    self.scrollAnchorIOS = mp;

    [self.scrollTimer invalidate];
    __weak typeof(self) weakSelf = self;
    self.scrollTimer = [NSTimer scheduledTimerWithTimeInterval:0.075 repeats:NO block:^(NSTimer * _Nonnull timer) {
        (void)timer;
        __strong typeof(weakSelf) s = weakSelf;
        if (!s) return;
        CGFloat dx = fmin(fmax(s.scrollAccumX, -220.0), 220.0);
        CGFloat dy = fmin(fmax(s.scrollAccumY, -280.0), 280.0);
        s.scrollAccumX = 0;
        s.scrollAccumY = 0;
        if (hypot(dx, dy) < 12.0) return;

        CGSize lm = [s _currentIOSLogicalBounds];
        CGFloat x1 = fmin(fmax(s.scrollAnchorIOS.x, 30.0), lm.width - 30.0);
        CGFloat y1 = fmin(fmax(s.scrollAnchorIOS.y, 60.0), lm.height - 60.0);
        CGFloat x2 = fmin(fmax(x1 + dx, 15.0), lm.width - 15.0);
        CGFloat y2 = fmin(fmax(y1 + dy, 30.0), lm.height - 30.0);
        [s.delegate stageDidSwipeFromIOSPoint:CGPointMake(round(x1), round(y1))
                                   toIOSPoint:CGPointMake(round(x2), round(y2))
                                     duration:0.22];
    }];
}

#pragma mark - Keyboard & Chinese IME (<NSTextInputClient>)

- (void)keyDown:(NSEvent *)event {
    NSEventModifierFlags flags = event.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask;
    BOOL cmd = (flags & NSEventModifierFlagCommand) != 0;
    BOOL ctrl = (flags & NSEventModifierFlagControl) != 0;
    BOOL alt = (flags & NSEventModifierFlagOption) != 0;
    BOOL shift = (flags & NSEventModifierFlagShift) != 0;

    if (cmd && !ctrl && !alt) {
        NSString *ch = [event.charactersIgnoringModifiers lowercaseString];
        if ([ch isEqualToString:@"v"]) {
            NSString *clip = [[NSPasteboard generalPasteboard] stringForType:NSPasteboardTypeString];
            if (clip.length > 0) {
                [self.delegate stageDidTypeText:clip method:@"paste"];
            } else {
                [self.delegate stageDidPressKey:@"v" modifiers:@[@"cmd"]];
            }
            return;
        }
        if ([ch isEqualToString:@"c"] && !shift) {
            [self.delegate stageDidCopyFromDevice];
            return;
        }
        if ([ch isEqualToString:@"a"] || [ch isEqualToString:@"c"] ||
            [ch isEqualToString:@"x"] || [ch isEqualToString:@"z"]) {
            NSMutableArray<NSString *> *mods = [NSMutableArray arrayWithObject:@"cmd"];
            if (shift) [mods addObject:@"shift"];
            [self.delegate stageDidPressKey:ch modifiers:mods];
            return;
        }
    }

    if (ctrl && !cmd && !alt) {
        NSString *ch = [event.charactersIgnoringModifiers lowercaseString];
        if (ch.length == 1) {
            unichar uc = [ch characterAtIndex:0];
            if ((uc >= 'a' && uc <= 'z') || (uc >= '0' && uc <= '9')) {
                NSMutableArray<NSString *> *mods = [NSMutableArray arrayWithObject:@"ctrl"];
                if (shift) [mods addObject:@"shift"];
                [self.delegate stageDidPressKey:ch modifiers:mods];
                return;
            }
        }
    }

    [self interpretKeyEvents:@[event]];
}

- (void)insertText:(id)string replacementRange:(NSRange)replacementRange {
    (void)replacementRange;
    self.markedTextBuf = @"";
    [self _updateIMEPill];
    NSString *txt = [string isKindOfClass:[NSAttributedString class]]
        ? [(NSAttributedString *)string string]
        : ([string isKindOfClass:[NSString class]] ? (NSString *)string : @"");
    if (txt.length == 0) return;
    if ([txt isEqualToString:@"\n"] || [txt isEqualToString:@"\r"]) {
        [self.delegate stageDidPressKey:@"enter" modifiers:nil];
        return;
    }
    if ([txt isEqualToString:@"\t"]) {
        [self.delegate stageDidPressKey:@"tab" modifiers:nil];
        return;
    }
    [self.delegate stageDidTypeText:txt method:@"auto"];
}

- (void)setMarkedText:(id)string selectedRange:(NSRange)selectedRange replacementRange:(NSRange)replacementRange {
    (void)selectedRange;
    (void)replacementRange;
    NSString *txt = [string isKindOfClass:[NSAttributedString class]]
        ? [(NSAttributedString *)string string]
        : ([string isKindOfClass:[NSString class]] ? (NSString *)string : @"");
    self.markedTextBuf = txt ?: @"";
    [self _updateIMEPill];
}

- (void)unmarkText {
    self.markedTextBuf = @"";
    [self _updateIMEPill];
}

- (NSRange)selectedRange {
    return NSMakeRange(NSNotFound, 0);
}

- (NSRange)markedRange {
    return self.markedTextBuf.length > 0
        ? NSMakeRange(0, self.markedTextBuf.length)
        : NSMakeRange(NSNotFound, 0);
}

- (BOOL)hasMarkedText {
    return self.markedTextBuf.length > 0;
}

- (nullable NSAttributedString *)attributedSubstringForProposedRange:(NSRange)range actualRange:(nullable NSRangePointer)actualRange {
    (void)range;
    (void)actualRange;
    return nil;
}

- (NSArray<NSAttributedStringKey> *)validAttributesForMarkedText {
    return @[];
}

- (NSRect)firstRectForCharacterRange:(NSRange)range actualRange:(nullable NSRangePointer)actualRange {
    (void)range;
    (void)actualRange;
    NSRect localRect = NSMakeRect(round(self.bounds.size.width * 0.5), 36.0, 1.0, 20.0);
    NSRect winRect = [self convertRect:localRect toView:nil];
    return self.window ? [self.window convertRectToScreen:winRect] : winRect;
}

- (NSUInteger)characterIndexForPoint:(NSPoint)point {
    (void)point;
    return 0;
}

- (void)doCommandBySelector:(SEL)selector {
    if (selector == @selector(deleteBackward:) || selector == @selector(deleteBackwardByDecomposingPreviousCharacter:)) {
        [self.delegate stageDidPressKey:@"backspace" modifiers:nil];
    } else if (selector == @selector(deleteForward:)) {
        [self.delegate stageDidPressKey:@"delete" modifiers:nil];
    } else if (selector == @selector(insertNewline:) || selector == @selector(insertLineBreak:) || selector == @selector(insertNewlineIgnoringFieldEditor:)) {
        [self.delegate stageDidPressKey:@"enter" modifiers:nil];
    } else if (selector == @selector(insertTab:)) {
        [self.delegate stageDidPressKey:@"tab" modifiers:nil];
    } else if (selector == @selector(insertBacktab:)) {
        [self.delegate stageDidPressKey:@"tab" modifiers:@[@"shift"]];
    } else if (selector == @selector(cancelOperation:)) {
        [self.delegate stageDidPressKey:@"escape" modifiers:nil];
    } else if (selector == @selector(moveUp:)) {
        [self.delegate stageDidPressKey:@"up" modifiers:nil];
    } else if (selector == @selector(moveDown:)) {
        [self.delegate stageDidPressKey:@"down" modifiers:nil];
    } else if (selector == @selector(moveLeft:)) {
        [self.delegate stageDidPressKey:@"left" modifiers:nil];
    } else if (selector == @selector(moveRight:)) {
        [self.delegate stageDidPressKey:@"right" modifiers:nil];
    } else if (selector == @selector(moveToBeginningOfLine:) || selector == @selector(moveToLeftEndOfLine:)) {
        [self.delegate stageDidPressKey:@"home" modifiers:nil];
    } else if (selector == @selector(moveToEndOfLine:) || selector == @selector(moveToRightEndOfLine:)) {
        [self.delegate stageDidPressKey:@"end" modifiers:nil];
    } else if (selector == @selector(pageUp:) || selector == @selector(scrollPageUp:)) {
        [self.delegate stageDidPressKey:@"pageup" modifiers:nil];
    } else if (selector == @selector(pageDown:) || selector == @selector(scrollPageDown:)) {
        [self.delegate stageDidPressKey:@"pagedown" modifiers:nil];
    }
}

@end

#pragma mark - App Controller

typedef NS_ENUM(NSInteger, MirrorMode) {
    MirrorModeAuto = 0,
    MirrorModeH264 = 1,
    MirrorModeUSB60 = 2,
    MirrorModeAgent = 3,
};

@interface ScrcpyAppController : NSObject <NSApplicationDelegate, NSWindowDelegate, AVCaptureVideoDataOutputSampleBufferDelegate, StageViewDelegate, H264StreamClientDelegate>
@property (nonatomic, copy) NSString *agentURL;
@property (nonatomic, copy, nullable) NSString *authToken;
@property (nonatomic, copy, nullable) NSString *preferredDeviceName;
@property (nonatomic, copy, nullable) NSString *customTitle;
@property (nonatomic, copy, nullable) NSString *syncHubURL;
@property (nonatomic, assign) BOOL hasCustomPos;
@property (nonatomic, assign) CGFloat customPosX;
@property (nonatomic, assign) CGFloat customPosY;
@property (nonatomic, assign) MirrorMode requestedMode;
@property (nonatomic, assign) BOOL activeH264Mode;
@property (nonatomic, assign) BOOL activeFallbackMode;
@property (nonatomic, assign) BOOL alwaysOnTop;
@property (nonatomic, assign) BOOL invertScroll;
@property (nonatomic, assign) CGFloat maxWindowHeight;
@property (nonatomic, assign) NSInteger streamWidth;
@property (nonatomic, assign) NSInteger streamBitrate;

@property (nonatomic, strong) AgentClient *agent;
@property (nonatomic, strong, nullable) H264StreamClient *h264Client;
@property (nonatomic, strong, nullable) TouchStreamClient *touchClient;
@property (nonatomic, assign) double currentKbps;
@property (nonatomic, copy) NSString *transportTag;
@property (nonatomic, strong) NSMutableArray<NSDictionary *> *inputQueue;
@property (nonatomic, assign) BOOL inputInFlight;
@property (nonatomic, strong) NSWindow *window;
@property (nonatomic, strong) StageView *stageView;
@property (nonatomic, strong) NSView *bannerView;
@property (nonatomic, strong) NSTextField *bannerLabel;
@property (nonatomic, strong) NSButton *bannerPrimaryBtn;
@property (nonatomic, strong) NSButton *bannerSecondaryBtn;
@property (nonatomic, strong) NSButton *modeBtn;
@property (nonatomic, strong) NSButton *topBtn;
@property (nonatomic, strong) NSButton *recBtn;
@property (nonatomic, strong) NSTextField *statusField;

@property (nonatomic, strong, nullable) AVCaptureSession *captureSession;
@property (nonatomic, strong, nullable) AVCaptureDevice *captureDevice;
@property (nonatomic, strong) dispatch_queue_t videoQueue;
@property (nonatomic, assign) NSInteger framesInWindow;
@property (nonatomic, assign) double fpsWindowStart;
@property (nonatomic, assign) double currentFPS;
@property (nonatomic, assign) BOOL receivedAnyUSBFrame;
@property (nonatomic, assign) BOOL hasAdjustedAspect;
@property (nonatomic, strong) NSObject *pixelLock;
@property (nonatomic, assign) CVPixelBufferRef latestPixelBuffer;

@property (nonatomic, copy) NSString *deviceTitle;
@property (nonatomic, copy) NSString *frontmostBundle;
@property (nonatomic, assign) BOOL agentOnline;
@property (nonatomic, assign) CGPoint hoverPoint;
@property (nonatomic, assign) BOOL hoverInside;

@property (nonatomic, strong, nullable) NSTimer *healthTimer;
@property (nonatomic, strong, nullable) NSTimer *fallbackTimer;
@property (nonatomic, assign) BOOL fallbackInFlight;
@property (nonatomic, strong, nullable) NSTimer *usbStallTimer;
@end

@implementation ScrcpyAppController

- (instancetype)init {
    if ((self = [super init])) {
        _agentURL = @"http://127.0.0.1:8099";
        _requestedMode = MirrorModeAuto;
        _maxWindowHeight = 820.0;
        _streamWidth = 3840;
        _streamBitrate = 16000000;
        _videoQueue = dispatch_queue_create("com.muyang.iosscrcpy.video", DISPATCH_QUEUE_SERIAL);
        _pixelLock = [[NSObject alloc] init];
        _deviceTitle = @"iPhone";
        _frontmostBundle = @"";
        _transportTag = @"";
        _inputQueue = [NSMutableArray array];
    }
    return self;
}

- (void)dealloc {
    @synchronized (self.pixelLock) {
        if (_latestPixelBuffer) {
            CVPixelBufferRelease(_latestPixelBuffer);
            _latestPixelBuffer = NULL;
        }
    }
}

#pragma mark - App Lifecycle & Menu

- (void)_buildMainMenu {
    NSMenu *menubar = [[NSMenu alloc] init];
    NSMenuItem *appItem = [[NSMenuItem alloc] init];
    [menubar addItem:appItem];

    NSMenu *appMenu = [[NSMenu alloc] init];
    [appMenu addItemWithTitle:@"Home (⌘H)" action:@selector(actionHome:) keyEquivalent:@"h"];
    [appMenu addItemWithTitle:@"锁屏 (⌘L)" action:@selector(actionLock:) keyEquivalent:@"l"];
    [appMenu addItemWithTitle:@"亮屏唤醒 (⌘U)" action:@selector(actionWake:) keyEquivalent:@"u"];
    [appMenu addItemWithTitle:@"音量 +" action:@selector(actionVolUp:) keyEquivalent:@"="];
    [appMenu addItemWithTitle:@"音量 -" action:@selector(actionVolDown:) keyEquivalent:@"-"];
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItemWithTitle:@"保存截图 (⌘S)" action:@selector(actionSaveScreenshot:) keyEquivalent:@"s"];
    [appMenu addItemWithTitle:@"开始 / 停止 MP4 录屏 (⌘E)" action:@selector(actionToggleRecord:) keyEquivalent:@"e"];
    [appMenu addItemWithTitle:@"置顶窗口 (⌘T)" action:@selector(actionToggleTop:) keyEquivalent:@"t"];
    [appMenu addItemWithTitle:@"切换 H.264 / USB / 截屏模式 (⌘M)" action:@selector(actionToggleMode:) keyEquivalent:@"m"];
    [appMenu addItemWithTitle:@"清晰度 540p (⌘2)" action:@selector(actionQuality540:) keyEquivalent:@"2"];
    [appMenu addItemWithTitle:@"清晰度 720p (⌘3)" action:@selector(actionQuality720:) keyEquivalent:@"3"];
    [appMenu addItemWithTitle:@"清晰度 900p (⌘4)" action:@selector(actionQuality900:) keyEquivalent:@"4"];
    [appMenu addItemWithTitle:@"清晰度 原画 · 至高4K (⌘5)" action:@selector(actionQualityNative:) keyEquivalent:@"5"];
    [appMenu addItemWithTitle:@"反转滚轮方向" action:@selector(actionToggleInvertScroll:) keyEquivalent:@""];
    [appMenu addItemWithTitle:@"重连视频与设备 (⌘R)" action:@selector(actionReconnect:) keyEquivalent:@"r"];
    [appMenu addItemWithTitle:@"1:1 窗口尺寸 (⌘1)" action:@selector(actionResetSize:) keyEquivalent:@"1"];
    [appMenu addItemWithTitle:@"启动 / 终止 App (⌘O)" action:@selector(actionLaunchPrompt:) keyEquivalent:@"o"];
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItemWithTitle:@"退出 MuScrcpy" action:@selector(terminate:) keyEquivalent:@"q"];
    appItem.submenu = appMenu;
    [NSApp setMainMenu:menubar];
}

- (NSButton *)_makeToolButton:(NSString *)title action:(SEL)sel {
    NSButton *btn = [NSButton buttonWithTitle:title target:self action:sel];
    btn.bezelStyle = NSBezelStyleRounded;
    btn.controlSize = NSControlSizeSmall;
    btn.font = [NSFont systemFontOfSize:11 weight:NSFontWeightMedium];
    btn.refusesFirstResponder = YES;
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    return btn;
}

- (void)_buildWindow {
    NSScreen *mainScreen = [NSScreen mainScreen];
    CGFloat availH = mainScreen ? (mainScreen.visibleFrame.size.height - 60.0) : 820.0;
    CGFloat stageH = fmin(self.maxWindowHeight, availH) - kToolbarHeight;
    if (stageH < 480.0) stageH = 480.0;
    CGFloat stageW = round(stageH * (390.0 / 844.0));
    if (stageW < 340.0) stageW = 340.0;

    NSRect frame = NSMakeRect(0, 0, stageW, stageH + kToolbarHeight);
    NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable;
    self.window = [[NSWindow alloc] initWithContentRect:frame styleMask:style backing:NSBackingStoreBuffered defer:NO];
    self.window.delegate = self;
    self.window.title = self.customTitle.length ? self.customTitle : @"MuScrcpy";
    if (self.customTitle.length) {
        self.deviceTitle = self.customTitle;
    }
    self.window.backgroundColor = [NSColor colorWithRed:0.08 green:0.09 blue:0.11 alpha:1.0];
    self.window.minSize = NSMakeSize(300, 420);
    if (self.hasCustomPos && mainScreen) {
        CGFloat topY = mainScreen.frame.origin.y + mainScreen.frame.size.height;
        CGFloat winH = self.window.frame.size.height;
        CGFloat appkitY = topY - self.customPosY - winH;
        [self.window setFrameOrigin:NSMakePoint(self.customPosX, appkitY)];
    } else {
        [self.window center];
    }
    if (self.alwaysOnTop) {
        self.window.level = NSFloatingWindowLevel;
    }

    NSView *root = self.window.contentView;
    root.wantsLayer = YES;

    // Stage view (video + touch)
    self.stageView = [[StageView alloc] initWithFrame:NSMakeRect(0, kToolbarHeight, stageW, stageH)];
    self.stageView.delegate = self;
    self.stageView.invertScroll = self.invertScroll;
    self.stageView.translatesAutoresizingMaskIntoConstraints = NO;
    [root addSubview:self.stageView];

    // Non-blocking status/permission banner at top of stage
    self.bannerView = [[NSView alloc] initWithFrame:NSZeroRect];
    self.bannerView.wantsLayer = YES;
    self.bannerView.layer.backgroundColor = [NSColor colorWithRed:0.10 green:0.13 blue:0.19 alpha:0.94].CGColor;
    self.bannerView.layer.cornerRadius = 10.0;
    self.bannerView.layer.borderWidth = 1.0;
    self.bannerView.layer.borderColor = [NSColor colorWithRed:0.25 green:0.35 blue:0.55 alpha:0.9].CGColor;
    self.bannerView.translatesAutoresizingMaskIntoConstraints = NO;
    self.bannerView.hidden = YES;
    [root addSubview:self.bannerView];

    self.bannerLabel = [NSTextField wrappingLabelWithString:@""];
    self.bannerLabel.textColor = [NSColor colorWithWhite:0.95 alpha:1.0];
    self.bannerLabel.font = [NSFont systemFontOfSize:12];
    self.bannerLabel.translatesAutoresizingMaskIntoConstraints = NO;
    [self.bannerView addSubview:self.bannerLabel];

    self.bannerPrimaryBtn = [self _makeToolButton:@"打开相机权限设置" action:@selector(actionOpenCameraPrivacy:)];
    self.bannerSecondaryBtn = [self _makeToolButton:@"切到 Agent 截屏" action:@selector(actionSwitchToAgent:)];
    [self.bannerView addSubview:self.bannerPrimaryBtn];
    [self.bannerView addSubview:self.bannerSecondaryBtn];

    // Compact bottom toolbar
    NSView *bar = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, stageW, kToolbarHeight)];
    bar.wantsLayer = YES;
    bar.layer.backgroundColor = [NSColor colorWithRed:0.10 green:0.11 blue:0.14 alpha:1.0].CGColor;
    bar.translatesAutoresizingMaskIntoConstraints = NO;
    [root addSubview:bar];

    NSButton *homeBtn = [self _makeToolButton:@"Home" action:@selector(actionHome:)];
    NSButton *lockBtn = [self _makeToolButton:@"锁屏" action:@selector(actionLock:)];
    NSButton *shotBtn = [self _makeToolButton:@"截图" action:@selector(actionSaveScreenshot:)];
    self.recBtn = [self _makeToolButton:@"录屏" action:@selector(actionToggleRecord:)];
    self.topBtn = [self _makeToolButton:(self.alwaysOnTop ? @"已置顶" : @"置顶") action:@selector(actionToggleTop:)];
    self.modeBtn = [self _makeToolButton:@"60FPS" action:@selector(actionToggleMode:)];
    NSButton *appBtn = [self _makeToolButton:@"App" action:@selector(actionLaunchPrompt:)];

    NSStackView *stack = [NSStackView stackViewWithViews:@[homeBtn, lockBtn, shotBtn, self.recBtn, self.topBtn, self.modeBtn, appBtn]];
    stack.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    stack.spacing = 4.0;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [bar addSubview:stack];

    self.statusField = [NSTextField labelWithString:@""];
    self.statusField.font = [NSFont monospacedSystemFontOfSize:10 weight:NSFontWeightRegular];
    self.statusField.textColor = [NSColor colorWithWhite:0.65 alpha:1.0];
    self.statusField.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusField.hidden = YES;
    [bar addSubview:self.statusField];

    [NSLayoutConstraint activateConstraints:@[
        [bar.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
        [bar.trailingAnchor constraintEqualToAnchor:root.trailingAnchor],
        [bar.bottomAnchor constraintEqualToAnchor:root.bottomAnchor],
        [bar.heightAnchor constraintEqualToConstant:kToolbarHeight],

        [stack.centerXAnchor constraintEqualToAnchor:bar.centerXAnchor],
        [stack.centerYAnchor constraintEqualToAnchor:bar.centerYAnchor],

        [self.stageView.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
        [self.stageView.trailingAnchor constraintEqualToAnchor:root.trailingAnchor],
        [self.stageView.topAnchor constraintEqualToAnchor:root.topAnchor],
        [self.stageView.bottomAnchor constraintEqualToAnchor:bar.topAnchor],

        [self.bannerView.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:12],
        [self.bannerView.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-12],
        [self.bannerView.topAnchor constraintEqualToAnchor:root.topAnchor constant:12],

        [self.bannerLabel.leadingAnchor constraintEqualToAnchor:self.bannerView.leadingAnchor constant:12],
        [self.bannerLabel.trailingAnchor constraintEqualToAnchor:self.bannerView.trailingAnchor constant:-12],
        [self.bannerLabel.topAnchor constraintEqualToAnchor:self.bannerView.topAnchor constant:10],

        [self.bannerPrimaryBtn.leadingAnchor constraintEqualToAnchor:self.bannerView.leadingAnchor constant:12],
        [self.bannerPrimaryBtn.topAnchor constraintEqualToAnchor:self.bannerLabel.bottomAnchor constant:8],
        [self.bannerPrimaryBtn.bottomAnchor constraintEqualToAnchor:self.bannerView.bottomAnchor constant:-10],

        [self.bannerSecondaryBtn.leadingAnchor constraintEqualToAnchor:self.bannerPrimaryBtn.trailingAnchor constant:8],
        [self.bannerSecondaryBtn.centerYAnchor constraintEqualToAnchor:self.bannerPrimaryBtn.centerYAnchor],
    ]];

    [self.window makeKeyAndOrderFront:nil];
    [self.window makeFirstResponder:self.stageView];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)_showBanner:(NSString *)text showSettingsBtn:(BOOL)showSettings {
    dispatch_async(dispatch_get_main_queue(), ^{
        self.bannerLabel.stringValue = text;
        self.bannerPrimaryBtn.hidden = !showSettings;
        if (self.requestedMode == MirrorModeUSB60 && !self.agentOnline) {
            self.bannerSecondaryBtn.title = @"重试 USB 60FPS";
        } else {
            self.bannerSecondaryBtn.title = self.activeFallbackMode ? @"重试 60FPS USB" : @"切到 Agent 截屏";
        }
        self.bannerView.hidden = NO;
    });
}

- (void)_hideBanner {
    dispatch_async(dispatch_get_main_queue(), ^{
        self.bannerView.hidden = YES;
    });
}

- (void)_updateWindowTitleNow {
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    [parts addObject:(self.deviceTitle.length ? self.deviceTitle : @"iPhone")];
    if (self.activeH264Mode) {
        NSString *tr = self.transportTag.length ? self.transportTag : @"H.264";
        if (self.currentFPS > 0.5) {
            [parts addObject:[NSString stringWithFormat:@"%@ %.0f FPS", tr, self.currentFPS]];
        } else {
            [parts addObject:[NSString stringWithFormat:@"%@ 连接中", tr]];
        }
    } else if (self.activeFallbackMode) {
        [parts addObject:@"Agent截屏"];
    } else if (self.currentFPS > 0.5) {
        [parts addObject:[NSString stringWithFormat:@"USB %.0f FPS", self.currentFPS]];
    } else {
        [parts addObject:@"USB连接中"];
    }
    if (self.h264Client.isRecording) {
        [parts addObject:@"● REC"];
    }
    if (self.frontmostBundle.length > 0) {
        [parts addObject:self.frontmostBundle];
    } else if (!self.agentOnline) {
        [parts addObject:@"触控离线"];
    }
    if (self.hoverInside) {
        [parts addObject:[NSString stringWithFormat:@"(%.0f, %.0f)", self.hoverPoint.x, self.hoverPoint.y]];
    }
    self.window.title = [parts componentsJoinedByString:@" · "];
    self.modeBtn.title = self.activeH264Mode ? @"60FPS" : (self.activeFallbackMode ? @"截屏" : @"USB60");
}

- (void)_updateWindowTitle {
    if ([NSThread isMainThread]) {
        [self _updateWindowTitleNow];
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self _updateWindowTitleNow];
        });
    }
}

- (void)_enableCoreMediaIOScreenCapture {
    CMIOObjectPropertyAddress prop = {
        kCMIOHardwarePropertyAllowScreenCaptureDevices,
        kCMIOObjectPropertyScopeGlobal,
        kCMIOObjectPropertyElementMain
    };
    UInt32 allow = 1;
    CMIOObjectSetPropertyData(kCMIOObjectSystemObject, &prop, 0, NULL, sizeof(allow), &allow);
}

- (nullable AVCaptureDevice *)_findIOSCaptureDevice {
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 140000
    NSArray<AVCaptureDeviceType> *types = @[AVCaptureDeviceTypeExternal];
#else
    NSArray<AVCaptureDeviceType> *types = @[AVCaptureDeviceTypeExternalUnknown];
#endif
    AVCaptureDeviceDiscoverySession *ds = [AVCaptureDeviceDiscoverySession discoverySessionWithDeviceTypes:types
                                                                                                 mediaType:nil
                                                                                                  position:AVCaptureDevicePositionUnspecified];
    AVCaptureDevice *firstMatch = nil;
    for (AVCaptureDevice *d in ds.devices) {
        BOOL isIOS = ([d.modelID isEqualToString:@"iOS Device"] || [d hasMediaType:AVMediaTypeMuxed]);
        if (!isIOS) continue;
        if (self.preferredDeviceName.length > 0 &&
            [d.localizedName rangeOfString:self.preferredDeviceName options:NSCaseInsensitiveSearch].location != NSNotFound) {
            return d;
        }
        if (!firstMatch) firstMatch = d;
    }
    return firstMatch;
}

- (void)_stopUSBVideo {
    [self.usbStallTimer invalidate];
    self.usbStallTimer = nil;
    if (self.captureSession) {
        AVCaptureSession *old = self.captureSession;
        self.captureSession = nil;
        self.captureDevice = nil;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            if (old.running) [old stopRunning];
        });
    }
    [self.stageView attachPreviewLayer:nil];
    self.currentFPS = 0;
}

- (void)_startUSBVideoWithAuthCheck {
    [self _stopFallbackPolling];
    self.activeFallbackMode = NO;
    [self.stageView setUsingFallbackImage:NO];
    self.receivedAnyUSBFrame = NO;
    [self _updateWindowTitle];

    AVAuthorizationStatus status = [AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo];
    if (status == AVAuthorizationStatusAuthorized) {
        [self _connectUSBVideoAttempt:0];
    } else if (status == AVAuthorizationStatusNotDetermined) {
        [self _showBanner:@"请在系统弹窗中点击「允许」相机/采集权限，以开启苹果原生 60 FPS USB 投屏。" showSettingsBtn:NO];
        __weak typeof(self) weakSelf = self;
        [AVCaptureDevice requestAccessForMediaType:AVMediaTypeVideo completionHandler:^(BOOL granted) {
            dispatch_async(dispatch_get_main_queue(), ^{
                __strong typeof(weakSelf) s = weakSelf;
                if (!s) return;
                if (granted) {
                    [s _hideBanner];
                    [s _connectUSBVideoAttempt:0];
                } else {
                    if (s.requestedMode == MirrorModeUSB60) {
                        [s _showBanner:@"相机权限未授予：请在「系统设置 → 隐私与安全性 → 相机」中勾选 MuScrcpy，然后点击重试。" showSettingsBtn:YES];
                    } else {
                        [s _showBanner:@"相机权限未授予：无法启用原生 60 FPS USB 流。已自动切换到 Agent 截屏模式。" showSettingsBtn:YES];
                        [s _startFallbackPolling];
                    }
                }
            });
        }];
    } else {
        if (self.requestedMode == MirrorModeUSB60) {
            [self _showBanner:@"系统设置中尚未允许访问相机（CoreMediaIO USB 投屏必需）。请在「隐私与安全性 → 相机」中开启后点击重试。" showSettingsBtn:YES];
        } else {
            [self _showBanner:@"系统设置中尚未允许 IosScrcpy 访问相机（CoreMediaIO 必需）。已自动切换到 Agent 截屏模式。" showSettingsBtn:YES];
            [self _startFallbackPolling];
        }
    }
}

- (void)_connectUSBVideoAttempt:(NSInteger)attempt {
    if (self.activeFallbackMode) return;
    AVCaptureDevice *dev = [self _findIOSCaptureDevice];
    if (!dev) {
        if (attempt < 6) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                [self _connectUSBVideoAttempt:attempt + 1];
            });
            return;
        }
        [self _showBanner:@"未发现 USB 连接的 iOS 视频采集设备（请解锁 iPhone 并确认已信任此 Mac）。" showSettingsBtn:NO];
        if (self.requestedMode == MirrorModeAuto) {
            [self _startFallbackPolling];
        }
        return;
    }

    [self _stopUSBVideo];
    self.captureDevice = dev;
    if (!self.customTitle.length) {
        self.deviceTitle = dev.localizedName ?: @"iPhone";
    }

    NSError *err = nil;
    AVCaptureDeviceInput *input = [AVCaptureDeviceInput deviceInputWithDevice:dev error:&err];
    if (!input || err) {
        [self _showBanner:[NSString stringWithFormat:@"打开 iPhone 视频流失败：%@", err.localizedDescription ?: @"unknown"] showSettingsBtn:YES];
        if (self.requestedMode == MirrorModeAuto) [self _startFallbackPolling];
        return;
    }

    AVCaptureSession *session = [[AVCaptureSession alloc] init];
    [session beginConfiguration];
    if ([session canSetSessionPreset:AVCaptureSessionPresetHigh]) {
        session.sessionPreset = AVCaptureSessionPresetHigh;
    }
    if ([session canAddInput:input]) {
        [session addInput:input];
    }

    AVCaptureVideoDataOutput *vout = [[AVCaptureVideoDataOutput alloc] init];
    vout.alwaysDiscardsLateVideoFrames = YES;
    [vout setSampleBufferDelegate:self queue:self.videoQueue];
    if ([session canAddOutput:vout]) {
        [session addOutput:vout];
    }
    [session commitConfiguration];

    AVCaptureVideoPreviewLayer *preview = [AVCaptureVideoPreviewLayer layerWithSession:session];
    [self.stageView attachPreviewLayer:preview];
    [self.stageView setUsingFallbackImage:NO];
    self.captureSession = session;
    self.framesInWindow = 0;
    self.fpsWindowStart = CFAbsoluteTimeGetCurrent();
    self.receivedAnyUSBFrame = NO;
    [self _hideBanner];
    [self _updateWindowTitle];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [session startRunning];
    });

    // If CoreMediaIO hasn't delivered a frame within 4s (e.g., iPhone locked or permission dialog), inform user cleanly.
    [self.usbStallTimer invalidate];
    __weak typeof(self) weakSelf = self;
    self.usbStallTimer = [NSTimer scheduledTimerWithTimeInterval:4.0 repeats:NO block:^(NSTimer * _Nonnull timer) {
        (void)timer;
        __strong typeof(weakSelf) s = weakSelf;
        if (!s || s.activeFallbackMode || s.receivedAnyUSBFrame) return;
        [s _showBanner:@"USB 60FPS 视频流暂未出画面（请确认 iPhone 已解锁，且在系统设置中允许 IosScrcpy 访问相机）。" showSettingsBtn:YES];
    }];
}

#pragma mark - AVCaptureVideoDataOutputSampleBufferDelegate

- (void)captureOutput:(AVCaptureOutput *)output
didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer
       fromConnection:(AVCaptureConnection *)connection {
    (void)output; (void)connection;
    CVImageBufferRef imgBuf = CMSampleBufferGetImageBuffer(sampleBuffer);
    if (!imgBuf) return;

    CGFloat w = (CGFloat)CVPixelBufferGetWidth(imgBuf);
    CGFloat h = (CGFloat)CVPixelBufferGetHeight(imgBuf);

    @synchronized (self.pixelLock) {
        if (self.latestPixelBuffer) CVPixelBufferRelease(self.latestPixelBuffer);
        self.latestPixelBuffer = CVPixelBufferRetain(imgBuf);
    }

    double now = CFAbsoluteTimeGetCurrent();
    self.framesInWindow++;
    BOOL firstFrame = !self.receivedAnyUSBFrame;
    self.receivedAnyUSBFrame = YES;

    BOOL fpsUpdated = NO;
    if (now - self.fpsWindowStart >= 1.0) {
        self.currentFPS = self.framesInWindow / (now - self.fpsWindowStart);
        self.framesInWindow = 0;
        self.fpsWindowStart = now;
        fpsUpdated = YES;
    }

    if (firstFrame || fpsUpdated || fabs(w - self.stageView.videoSize.width) > 1.0 || fabs(h - self.stageView.videoSize.height) > 1.0) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (firstFrame) {
                [self.usbStallTimer invalidate];
                self.usbStallTimer = nil;
                [self _hideBanner];
            }
            BOOL orientationChanged = (w > 0 && h > 0) && ((w > h) != (self.stageView.videoSize.width > self.stageView.videoSize.height));
            if (w > 0 && h > 0) {
                self.stageView.videoSize = CGSizeMake(w, h);
                if (!self.hasAdjustedAspect || orientationChanged) {
                    self.hasAdjustedAspect = YES;
                    [self _snapWindowAspectToVideoSize:CGSizeMake(w, h)];
                }
            }
            [self _updateWindowTitle];
        });
    }
}

- (void)_snapWindowAspectToVideoSize:(CGSize)vidSize {
    if (vidSize.width <= 0 || vidSize.height <= 0 || !self.window) return;
    CGFloat aspect = vidSize.width / vidSize.height;
    NSRect content = [self.window contentRectForFrameRect:self.window.frame];
    CGFloat stageH = fmax(content.size.height - kToolbarHeight, 360.0);
    CGFloat newW = round(stageH * aspect);
    NSScreen *scr = self.window.screen ?: [NSScreen mainScreen];
    if (scr) {
        CGFloat maxW = scr.visibleFrame.size.width - 80.0;
        if (newW > maxW) {
            newW = maxW;
            stageH = round(newW / aspect);
        }
    }
    if (newW < 300.0) newW = 300.0;
    NSRect newContent = NSMakeRect(content.origin.x, content.origin.y, newW, stageH + kToolbarHeight);
    NSRect newFrame = [self.window frameRectForContentRect:newContent];
    [self.window setFrame:newFrame display:YES animate:YES];
}

#pragma mark - Agent Direct Fallback Mode

- (void)_stopFallbackPolling {
    [self.fallbackTimer invalidate];
    self.fallbackTimer = nil;
    self.fallbackInFlight = NO;
}

- (void)_startFallbackPolling {
    [self _stopUSBVideo];
    self.activeFallbackMode = YES;
    [self.stageView setUsingFallbackImage:YES];
    [self _updateWindowTitle];

    [self.fallbackTimer invalidate];
    __weak typeof(self) weakSelf = self;
    self.fallbackTimer = [NSTimer scheduledTimerWithTimeInterval:0.25 repeats:YES block:^(NSTimer * _Nonnull timer) {
        (void)timer;
        __strong typeof(weakSelf) s = weakSelf;
        if (!s || !s.activeFallbackMode || s.fallbackInFlight) return;
        s.fallbackInFlight = YES;
        [s.agent getData:@"/screenshot" timeout:5.0 completion:^(NSData *data, NSInteger status, NSError *err) {
            dispatch_async(dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    s.fallbackInFlight = NO;
                    if (!s.activeFallbackMode) return;
                    if (!err && status == 200 && data.length > 100) {
                        NSImage *img = [[NSImage alloc] initWithData:data];
                        if (img) {
                            s.stageView.fallbackImageView.image = img;
                            if (img.size.width > 0 && img.size.height > 0) {
                                s.stageView.videoSize = img.size;
                            }
                        }
                    }
                }
            });
        }];
    }];
}

#pragma mark - Agent Health Polling

- (void)_refreshAgentHealth {
    __weak typeof(self) weakSelf = self;
    [self.agent getJSON:@"/health" timeout:3.0 completion:^(NSDictionary *json, NSError *err) {
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) s = weakSelf;
            if (!s) return;
            if (!err && [json[@"ok"] boolValue]) {
                s.agentOnline = YES;
                NSString *tr = [json[@"transport"] isKindOfClass:[NSString class]] ? json[@"transport"] : @"";
                if ([tr isEqualToString:@"wifi"]) {
                    s.transportTag = @"Wi-Fi";
                } else if (tr.length > 0) {
                    s.transportTag = @"USB";
                }
                NSDictionary *scr = json[@"screen"];
                if ([scr isKindOfClass:[NSDictionary class]]) {
                    CGFloat w = [scr[@"width"] doubleValue];
                    CGFloat h = [scr[@"height"] doubleValue];
                    if (w > 0 && h > 0) {
                        s.stageView.logicalPortraitSize = CGSizeMake(fmin(w, h), fmax(w, h));
                    }
                }
            } else {
                s.agentOnline = NO;
            }
            [s _updateWindowTitle];
        });
    }];

    [self.agent getJSON:@"/frontmost" timeout:3.0 completion:^(NSDictionary *json, NSError *err) {
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) s = weakSelf;
            if (!s) return;
            if (!err && [json[@"ok"] boolValue]) {
                NSString *bid = [json[@"frontmost_bundle_id"] isKindOfClass:[NSString class]] ? json[@"frontmost_bundle_id"] : @"";
                s.frontmostBundle = bid;
                [s _updateWindowTitle];
            }
        });
    }];
}

#pragma mark - Native H.264 60 FPS Video Path (Wi-Fi / USB)

- (void)_stopH264Stream {
    if (self.h264Client) {
        [self.h264Client stop];
        self.h264Client.delegate = nil;
        self.h264Client = nil;
    }
    self.activeH264Mode = NO;
    [self.stageView setUsingH264Layer:NO];
    self.currentFPS = 0;
    self.currentKbps = 0;
}

- (void)_startH264Stream {
    [self _stopUSBVideo];
    [self _stopFallbackPolling];
    [self _stopH264Stream];
    self.activeFallbackMode = NO;
    self.activeH264Mode = YES;
    [self.stageView setUsingH264Layer:YES];
    [self _hideBanner];
    [self _updateWindowTitle];

    H264StreamClient *cli = [[H264StreamClient alloc] initWithBaseURL:self.agentURL authToken:self.authToken];
    cli.delegate = self;
    cli.targetFPS = 60;
    cli.streamWidth = self.streamWidth;
    cli.bitrate = self.streamBitrate;
    self.h264Client = cli;
    [cli start];
}

- (void)h264Client:(H264StreamClient *)client didReceiveSampleBuffer:(CMSampleBufferRef)sampleBuffer width:(int)width height:(int)height rotation:(int)rotCode {
    if (client != self.h264Client) return;
    [self.stageView enqueueH264SampleBuffer:sampleBuffer];
    if (width > 0 && height > 0) {
        BOOL sizeChanged = (fabs((CGFloat)width - self.stageView.videoSize.width) > 1.0 || fabs((CGFloat)height - self.stageView.videoSize.height) > 1.0);
        BOOL rotChanged = (rotCode != self.stageView.rotationCode);
        if (!self.hasAdjustedAspect || sizeChanged || rotChanged) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (client != self.h264Client) return;
                self.stageView.videoSize = CGSizeMake(width, height);
                self.stageView.rotationCode = rotCode;
                [self.stageView applyH264LayerTransform];
                if (!self.hasAdjustedAspect || rotChanged) {
                    self.hasAdjustedAspect = YES;
                    CGSize dispSz = (rotCode == 1 || rotCode == 3) ? CGSizeMake(height, width) : CGSizeMake(width, height);
                    [self _snapWindowAspectToVideoSize:dispSz];
                }
            });
        }
    }
}

- (void)h264Client:(H264StreamClient *)client didUpdateStatsFPS:(double)fps kbps:(double)kbps backend:(NSString *)backend {
    (void)backend;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (client != self.h264Client) return;
        self.currentFPS = fps;
        self.currentKbps = kbps;
        [self _hideBanner];
        [self _updateWindowTitle];
    });
}

- (void)h264Client:(H264StreamClient *)client didDisconnectWithStatus:(NSInteger)httpStatus reason:(NSString *)reason {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (client != self.h264Client) return;
        self.currentFPS = 0;
        if (httpStatus == 404 && self.requestedMode == MirrorModeAuto) {
            // Older v1.0.3 .deb: seamlessly fall back to CoreMediaIO USB 60 FPS.
            [self _stopH264Stream];
            [self _startUSBVideoWithAuthCheck];
            return;
        }
        [self _showBanner:reason ?: @"H.264 流已断开" showSettingsBtn:NO];
        [self _updateWindowTitle];
    });
}

#pragma mark - NSApplicationDelegate & NSWindowDelegate

- (void)windowDidBecomeKey:(NSNotification *)notification {
    (void)notification;
    if (self.stageView) {
        [self.window makeFirstResponder:self.stageView];
    }
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    self.agent = [[AgentClient alloc] initWithBaseURL:self.agentURL authToken:self.authToken];
    self.touchClient = [[TouchStreamClient alloc] initWithBaseURL:self.agentURL authToken:self.authToken];
    [self.touchClient start];
    [self _enableCoreMediaIOScreenCapture];
    [self _buildMainMenu];
    [self _buildWindow];

    __weak typeof(self) weakSelf = self;
    [[NSNotificationCenter defaultCenter] addObserverForName:AVCaptureDeviceWasConnectedNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *n) {
        (void)n;
        __strong typeof(weakSelf) s = weakSelf;
        if (s && !s.activeFallbackMode && !s.activeH264Mode && !s.captureSession) {
            [s _connectUSBVideoAttempt:0];
        }
    }];
    [[NSNotificationCenter defaultCenter] addObserverForName:AVCaptureDeviceWasDisconnectedNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *n) {
        __strong typeof(weakSelf) s = weakSelf;
        AVCaptureDevice *disconnected = n.object;
        if (s && s.captureDevice && [disconnected.uniqueID isEqualToString:s.captureDevice.uniqueID]) {
            [s _stopUSBVideo];
            [s _showBanner:@"iPhone USB 已断开，重新插回后将自动恢复 60 FPS 画面。" showSettingsBtn:NO];
            [s _updateWindowTitle];
        }
    }];
    [[NSNotificationCenter defaultCenter] addObserverForName:AVCaptureSessionRuntimeErrorNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification *n) {
        __strong typeof(weakSelf) s = weakSelf;
        NSError *err = n.userInfo[AVCaptureSessionErrorKey];
        if (s && !s.activeFallbackMode && !s.activeH264Mode) {
            [s _showBanner:[NSString stringWithFormat:@"视频流中断：%@", err.localizedDescription ?: @"runtime error"] showSettingsBtn:NO];
        }
    }];

    self.healthTimer = [NSTimer scheduledTimerWithTimeInterval:3.5 repeats:YES block:^(NSTimer * _Nonnull timer) {
        (void)timer;
        [weakSelf _refreshAgentHealth];
    }];

    if (self.requestedMode == MirrorModeAgent) {
        [self _refreshAgentHealth];
        [self _startFallbackPolling];
    } else if (self.requestedMode == MirrorModeUSB60) {
        [self _refreshAgentHealth];
        [self _startUSBVideoWithAuthCheck];
    } else if (self.requestedMode == MirrorModeH264) {
        [self _refreshAgentHealth];
        [self _startH264Stream];
    } else {
        // MirrorModeAuto: prefer native Wi-Fi/USB H.264 60 FPS (zero camera TCC dialog!) when agent v1.1.0+ is ready.
        [self.agent getJSON:@"/health" timeout:2.5 completion:^(NSDictionary *json, NSError *err) {
            dispatch_async(dispatch_get_main_queue(), ^{
                __strong typeof(weakSelf) s = weakSelf;
                if (!s) return;
                if (!err && [json[@"ok"] boolValue]) {
                    s.agentOnline = YES;
                    NSString *tr = [json[@"transport"] isKindOfClass:[NSString class]] ? json[@"transport"] : @"";
                    s.transportTag = [tr isEqualToString:@"wifi"] ? @"Wi-Fi" : @"USB";
                    NSDictionary *scr = json[@"screen"];
                    if ([scr isKindOfClass:[NSDictionary class]]) {
                        CGFloat w = [scr[@"width"] doubleValue];
                        CGFloat h = [scr[@"height"] doubleValue];
                        if (w > 0 && h > 0) {
                            s.stageView.logicalPortraitSize = CGSizeMake(fmin(w, h), fmax(w, h));
                        }
                    }
                    if ([json[@"h264_stream_ready"] boolValue]) {
                        [s _startH264Stream];
                        return;
                    }
                }
                [s _startUSBVideoWithAuthCheck];
            });
        }];
    }
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    (void)sender;
    return YES;
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    (void)notification;
    [self.healthTimer invalidate];
    [self.touchClient stop];
    [self _stopH264Stream];
    [self _stopFallbackPolling];
    [self _stopUSBVideo];
}

#pragma mark - StageViewDelegate (Touch / Swipe / Right-click / Sync / Drop)

- (void)_postSyncEvent:(NSDictionary *)event {
    if (!self.syncHubURL.length || !event) return;
    NSURL *url = [NSURL URLWithString:self.syncHubURL];
    if (!url) return;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:1.5];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:event options:0 error:nil];
    [[self.agent.session dataTaskWithRequest:req] resume];
}

- (CGSize)_activeLogicalSize {
    CGSize lp = self.stageView.logicalPortraitSize;
    CGFloat shortSide = fmin(lp.width, lp.height);
    CGFloat longSide = fmax(lp.width, lp.height);
    if (shortSide <= 0 || longSide <= 0) { shortSide = 390.0; longSide = 844.0; }
    BOOL isLand = (self.stageView.rotationCode == 0) && (self.stageView.videoSize.width > self.stageView.videoSize.height);
    return isLand ? CGSizeMake(longSide, shortSide) : CGSizeMake(shortSide, longSide);
}

- (BOOL)stageIsLiveTouchReady {
    return self.touchClient && [self.touchClient isReady];
}

- (void)stageDidLiveTouchPhase:(NSString *)phase atIOSPoint:(CGPoint)pt {
    [self.touchClient sendPhase:phase point:pt];
}

- (void)stageDidLiveMultiTouchPhase:(NSString *)phase p1:(CGPoint)p1 p2:(CGPoint)p2 {
    [self.touchClient sendPhase:phase p1:p1 p2:p2];
}

- (void)stageDidSyncGestureStart:(CGPoint)startPt end:(CGPoint)endPt duration:(NSTimeInterval)duration moved:(BOOL)moved {
    CGSize ls = [self _activeLogicalSize];
    if (!moved) {
        [self _postSyncEvent:@{@"action": @"tap", @"nx": @(startPt.x / ls.width), @"ny": @(startPt.y / ls.height), @"duration": @(duration)}];
    } else {
        [self _postSyncEvent:@{
            @"action": @"swipe",
            @"nx1": @(startPt.x / ls.width), @"ny1": @(startPt.y / ls.height),
            @"nx2": @(endPt.x / ls.width), @"ny2": @(endPt.y / ls.height),
            @"duration": @(duration), @"steps": @14
        }];
    }
}

- (void)stageDidTapAtIOSPoint:(CGPoint)pt duration:(NSTimeInterval)duration {
    NSTimeInterval dur = fmin(fmax(duration, 0.05), 10.0);
    [self.agent postJSON:@"/tap" body:@{@"x": @(pt.x), @"y": @(pt.y), @"duration": @(dur)} timeout:fmax(4.0, dur + 3.0) completion:nil];
    CGSize ls = [self _activeLogicalSize];
    [self _postSyncEvent:@{@"action": @"tap", @"nx": @(pt.x / ls.width), @"ny": @(pt.y / ls.height), @"duration": @(dur)}];
}

- (void)stageDidSwipeFromIOSPoint:(CGPoint)fromPt toIOSPoint:(CGPoint)toPt duration:(NSTimeInterval)duration {
    [self.agent postJSON:@"/swipe" body:@{
        @"x1": @(fromPt.x), @"y1": @(fromPt.y),
        @"x2": @(toPt.x), @"y2": @(toPt.y),
        @"duration": @(duration),
        @"steps": @14
    } timeout:5.0 completion:nil];
    CGSize ls = [self _activeLogicalSize];
    [self _postSyncEvent:@{
        @"action": @"swipe",
        @"nx1": @(fromPt.x / ls.width), @"ny1": @(fromPt.y / ls.height),
        @"nx2": @(toPt.x / ls.width), @"ny2": @(toPt.y / ls.height),
        @"duration": @(duration), @"steps": @14
    }];
}

- (void)stageDidCopyFromDevice {
    [self stageDidPressKey:@"c" modifiers:@[@"cmd"]];
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.16 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        __strong typeof(weakSelf) s = weakSelf;
        if (!s) return;
        [s.agent getJSON:@"/clipboard" timeout:2.5 completion:^(NSDictionary *json, NSError *err) {
            if (err || ![json[@"ok"] boolValue]) return;
            NSString *txt = [json[@"text"] isKindOfClass:[NSString class]] ? json[@"text"] : @"";
            if (!txt.length) return;
            dispatch_async(dispatch_get_main_queue(), ^{
                NSPasteboard *pb = [NSPasteboard generalPasteboard];
                [pb clearContents];
                [pb setString:txt forType:NSPasteboardTypeString];
                s.window.title = [NSString stringWithFormat:@"已同步手机剪贴板 (%lu 字)", (unsigned long)txt.length];
            });
        }];
    });
}

- (void)stageDidDropFilePath:(NSString *)filePath {
    if (!filePath.length) return;
    NSString *fname = [filePath lastPathComponent];
    self.window.title = [NSString stringWithFormat:@"正在安装 %@ ...", fname];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *tool = nil;
        NSArray<NSString *> *args = nil;
        for (NSString *cand in @[@"/opt/homebrew/bin/pymobiledevice3", @"/usr/local/bin/pymobiledevice3"]) {
            if ([[NSFileManager defaultManager] isExecutableFileAtPath:cand]) {
                tool = cand;
                args = @[@"apps", @"install", filePath];
                break;
            }
        }
        if (!tool) {
            for (NSString *cand in @[@"/opt/homebrew/bin/ideviceinstaller", @"/usr/local/bin/ideviceinstaller"]) {
                if ([[NSFileManager defaultManager] isExecutableFileAtPath:cand]) {
                    tool = cand;
                    args = @[@"-i", filePath];
                    break;
                }
            }
        }
        BOOL ok = NO;
        if (tool) {
            NSTask *t = [[NSTask alloc] init];
            t.executableURL = [NSURL fileURLWithPath:tool];
            t.arguments = args;
            t.standardOutput = [NSFileHandle fileHandleWithNullDevice];
            t.standardError = [NSFileHandle fileHandleWithNullDevice];
            if ([t launchAndReturnError:nil]) {
                [t waitUntilExit];
                ok = (t.terminationStatus == 0);
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self.window.title = ok
                ? [NSString stringWithFormat:@"已安装 %@", fname]
                : @"安装失败（需安装 pymobiledevice3 或 ideviceinstaller 且连接 USB）";
        });
    });
}

- (void)stageDidRightClick {
    [self actionHome:nil];
}

- (void)stageDidHoverIOSPoint:(CGPoint)pt inside:(BOOL)inside {
    if (inside == self.hoverInside && fabs(pt.x - self.hoverPoint.x) < 1.0 && fabs(pt.y - self.hoverPoint.y) < 1.0) {
        return;
    }
    self.hoverPoint = pt;
    self.hoverInside = inside;
    [self _updateWindowTitle];
}

- (void)_drainInputQueue {
    if (self.inputInFlight || self.inputQueue.count == 0) return;
    NSDictionary *item = [self.inputQueue firstObject];
    [self.inputQueue removeObjectAtIndex:0];
    NSString *path = item[@"path"];
    NSDictionary *body = item[@"body"];
    self.inputInFlight = YES;
    __weak typeof(self) weakSelf = self;
    [self.agent postJSON:path body:body timeout:6.0 completion:^(NSDictionary *json, NSError *err) {
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) s = weakSelf;
            if (!s) return;
            s.inputInFlight = NO;
            if (err || (json && ![json[@"ok"] boolValue])) {
                NSString *msg = [json[@"error"] isKindOfClass:[NSString class]] ? json[@"error"] : @"";
                if ([msg containsString:@"Unknown route"]) {
                    s.window.title = @"键盘输入需升级手机端 mu_ios_agent v1.3.0";
                }
            }
            [s _drainInputQueue];
        });
    }];
}

- (void)stageDidTypeText:(NSString *)text method:(NSString *)method {
    if (!text.length) return;
    NSString *m = method ?: @"auto";
    // Coalesce consecutive auto-typed text items waiting in FIFO queue for ultra-fast ordered burst typing.
    if ([m isEqualToString:@"auto"] && self.inputQueue.count > 0) {
        NSDictionary *last = [self.inputQueue lastObject];
        if ([last[@"path"] isEqualToString:@"/type"] && [last[@"body"][@"method"] isEqualToString:@"auto"]) {
            NSString *merged = [last[@"body"][@"text"] stringByAppendingString:text];
            self.inputQueue[self.inputQueue.count - 1] = @{@"path": @"/type", @"body": @{@"text": merged, @"method": @"auto"}};
            [self _drainInputQueue];
            return;
        }
    }
    [self.inputQueue addObject:@{@"path": @"/type", @"body": @{@"text": text, @"method": m}}];
    [self _drainInputQueue];
    [self _postSyncEvent:@{@"action": @"type", @"text": text, @"method": m}];
}

- (void)stageDidPressKey:(NSString *)keyName modifiers:(nullable NSArray<NSString *> *)modifiers {
    if (!keyName.length) return;
    NSMutableDictionary *body = [NSMutableDictionary dictionaryWithObject:keyName forKey:@"key"];
    if (modifiers.count > 0) {
        body[@"modifiers"] = modifiers;
    }
    [self.inputQueue addObject:@{@"path": @"/key", @"body": body}];
    [self _drainInputQueue];
    NSMutableDictionary *ev = [NSMutableDictionary dictionaryWithDictionary:body];
    ev[@"action"] = @"key";
    [self _postSyncEvent:ev];
}

#pragma mark - Toolbar & Menu Actions

- (void)actionHome:(id)sender {
    (void)sender;
    [self.agent postJSON:@"/press" body:@{@"key": @"home"} timeout:4.0 completion:nil];
    [self _postSyncEvent:@{@"action": @"press", @"key": @"home"}];
}

- (void)actionLock:(id)sender {
    (void)sender;
    [self.agent postJSON:@"/press" body:@{@"key": @"lock"} timeout:4.0 completion:nil];
    [self _postSyncEvent:@{@"action": @"press", @"key": @"lock"}];
}

- (void)actionWake:(id)sender {
    (void)sender;
    [self.agent postJSON:@"/wake" body:@{} timeout:4.0 completion:nil];
    [self _postSyncEvent:@{@"action": @"wake"}];
}

- (void)actionToggleRecord:(id)sender {
    (void)sender;
    if (!self.h264Client || !self.activeH264Mode) {
        self.window.title = @"录屏需处于 H.264 60FPS 模式";
        return;
    }
    if (self.h264Client.isRecording) {
        self.recBtn.title = @"封装中";
        [self.h264Client stopRecordingWithCompletion:^(NSString *finalPath, BOOL remuxed) {
            self.recBtn.title = @"录屏";
            [self _updateWindowTitle];
            if (finalPath.length) {
                self.window.title = [NSString stringWithFormat:@"已保存录屏 -> ~/Desktop/%@%@",
                                     [finalPath lastPathComponent], remuxed ? @"" : @" (raw h264)"];
            }
        }];
    } else {
        NSDateFormatter *df = [[NSDateFormatter alloc] init];
        df.dateFormat = @"yyyyMMdd_HHmmss";
        NSString *fname = [NSString stringWithFormat:@"ios_scrcpy_%@.mp4", [df stringFromDate:[NSDate date]]];
        NSString *outPath = [[NSHomeDirectory() stringByAppendingPathComponent:@"Desktop"] stringByAppendingPathComponent:fname];
        if ([self.h264Client startRecordingToMp4Path:outPath]) {
            self.recBtn.title = @"停止";
            [self _updateWindowTitle];
        }
    }
}

- (void)actionVolUp:(id)sender {
    (void)sender;
    [self.agent postJSON:@"/press" body:@{@"key": @"volume_up"} timeout:4.0 completion:nil];
}

- (void)actionVolDown:(id)sender {
    (void)sender;
    [self.agent postJSON:@"/press" body:@{@"key": @"volume_down"} timeout:4.0 completion:nil];
}

- (void)actionToggleInvertScroll:(id)sender {
    (void)sender;
    self.invertScroll = !self.invertScroll;
    self.stageView.invertScroll = self.invertScroll;
}

- (void)actionToggleTop:(id)sender {
    (void)sender;
    self.alwaysOnTop = !self.alwaysOnTop;
    self.window.level = self.alwaysOnTop ? NSFloatingWindowLevel : NSNormalWindowLevel;
    self.topBtn.title = self.alwaysOnTop ? @"已置顶" : @"置顶";
}

- (void)actionQuality540:(id)sender {
    (void)sender;
    self.streamWidth = 540;
    self.streamBitrate = 3500000;
    if (self.activeH264Mode) [self _startH264Stream];
}

- (void)actionQuality720:(id)sender {
    (void)sender;
    self.streamWidth = 720;
    self.streamBitrate = 4500000;
    if (self.activeH264Mode) [self _startH264Stream];
}

- (void)actionQuality900:(id)sender {
    (void)sender;
    self.streamWidth = 900;
    self.streamBitrate = 6000000;
    if (self.activeH264Mode) [self _startH264Stream];
}

- (void)actionQualityNative:(id)sender {
    (void)sender;
    self.streamWidth = 3840;
    self.streamBitrate = 16000000;
    if (self.activeH264Mode) [self _startH264Stream];
}

- (void)actionToggleMode:(id)sender {
    (void)sender;
    if (self.activeH264Mode) {
        [self _stopH264Stream];
        [self _hideBanner];
        [self _startFallbackPolling];
    } else if (self.activeFallbackMode) {
        self.requestedMode = MirrorModeH264;
        [self _startH264Stream];
    } else {
        [self _stopUSBVideo];
        self.requestedMode = MirrorModeH264;
        [self _startH264Stream];
    }
}

- (void)actionSwitchToAgent:(id)sender {
    (void)sender;
    if (self.requestedMode == MirrorModeUSB60 && !self.agentOnline) {
        [self _enableCoreMediaIOScreenCapture];
        [self _startUSBVideoWithAuthCheck];
        return;
    }
    if (self.activeFallbackMode) {
        self.requestedMode = MirrorModeH264;
        [self _startH264Stream];
    } else {
        [self _stopH264Stream];
        [self _hideBanner];
        [self _startFallbackPolling];
    }
}

- (void)actionOpenCameraPrivacy:(id)sender {
    (void)sender;
    NSURL *url = [NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_Camera"];
    if (url) [[NSWorkspace sharedWorkspace] openURL:url];
}

- (void)actionReconnect:(id)sender {
    (void)sender;
    [self _refreshAgentHealth];
    if (self.activeH264Mode) {
        [self _startH264Stream];
    } else if (self.activeFallbackMode) {
        [self _startFallbackPolling];
    } else {
        [self _startUSBVideoWithAuthCheck];
    }
}

- (void)actionResetSize:(id)sender {
    (void)sender;
    CGSize target = self.stageView.logicalPortraitSize;
    BOOL isLand = (self.stageView.videoSize.width > self.stageView.videoSize.height);
    CGFloat w = isLand ? fmax(target.width, target.height) : fmin(target.width, target.height);
    CGFloat h = isLand ? fmin(target.width, target.height) : fmax(target.width, target.height);
    NSRect content = [self.window contentRectForFrameRect:self.window.frame];
    NSRect newFrame = [self.window frameRectForContentRect:NSMakeRect(content.origin.x, content.origin.y, w, h + kToolbarHeight)];
    [self.window setFrame:newFrame display:YES animate:YES];
}

- (void)actionLaunchPrompt:(id)sender {
    (void)sender;
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = @"启动 / 终止 iOS App";
    alert.informativeText = @"输入 Bundle ID（例如 com.netease.news）：";
    [alert addButtonWithTitle:@"启动"];
    [alert addButtonWithTitle:@"终止"];
    [alert addButtonWithTitle:@"取消"];
    NSTextField *input = [[NSTextField alloc] initWithFrame:NSMakeRect(0, 0, 260, 24)];
    input.stringValue = self.frontmostBundle.length ? self.frontmostBundle : @"com.netease.news";
    alert.accessoryView = input;
    NSModalResponse resp = [alert runModal];
    NSString *bid = [input.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (!bid.length) return;
    if (resp == NSAlertFirstButtonReturn) {
        [self.agent postJSON:@"/launch" body:@{@"bundle_id": bid} timeout:5.0 completion:nil];
    } else if (resp == NSAlertSecondButtonReturn) {
        [self.agent postJSON:@"/terminate" body:@{@"bundle_id": bid} timeout:5.0 completion:nil];
    }
}

- (void)actionSaveScreenshot:(id)sender {
    (void)sender;
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.dateFormat = @"yyyyMMdd_HHmmss";
    NSString *fname = [NSString stringWithFormat:@"ios_scrcpy_%@.png", [df stringFromDate:[NSDate date]]];
    NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Desktop"];
    NSString *outPath = [dir stringByAppendingPathComponent:fname];

    CVPixelBufferRef snap = NULL;
    @synchronized (self.pixelLock) {
        if (self.latestPixelBuffer) snap = CVPixelBufferRetain(self.latestPixelBuffer);
    }
    if (snap && !self.activeFallbackMode && !self.activeH264Mode) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            CIImage *ci = [CIImage imageWithCVImageBuffer:snap];
            CIContext *ctx = [CIContext contextWithOptions:nil];
            CGImageRef cg = [ctx createCGImage:ci fromRect:ci.extent];
            if (cg) {
                NSURL *url = [NSURL fileURLWithPath:outPath];
                CGImageDestinationRef dest = CGImageDestinationCreateWithURL((__bridge CFURLRef)url, CFSTR("public.png"), 1, NULL);
                if (dest) {
                    CGImageDestinationAddImage(dest, cg, NULL);
                    CGImageDestinationFinalize(dest);
                    CFRelease(dest);
                }
                CGImageRelease(cg);
            }
            CVPixelBufferRelease(snap);
            dispatch_async(dispatch_get_main_queue(), ^{
                self.window.title = [NSString stringWithFormat:@"已保存截图 -> ~/Desktop/%@", fname];
            });
        });
    } else {
        [self.agent getData:@"/screenshot" timeout:6.0 completion:^(NSData *data, NSInteger status, NSError *err) {
            if (!err && status == 200 && data.length > 100) {
                [data writeToFile:outPath atomically:YES];
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.window.title = [NSString stringWithFormat:@"已保存截图 -> ~/Desktop/%@", fname];
                });
            }
        }];
    }
}

@end

#pragma mark - Self-Test & Main Entry

static int RunSelfTest(NSString *agentURL, NSString * _Nullable authToken) {
    // 1. Portrait coordinate mapping (no letterbox)
    MappedPoint p1 = MapViewPointToIOS(NSMakePoint(0, 844), CGSizeMake(390, 844), CGSizeMake(1170, 2532), CGSizeMake(390, 844));
    if (!p1.inside || fabs(p1.x - 0) > 1 || fabs(p1.y - 0) > 1) {
        fprintf(stderr, "FAIL portrait top-left: (%.1f, %.1f) inside=%d\n", p1.x, p1.y, p1.inside);
        return 11;
    }
    MappedPoint p2 = MapViewPointToIOS(NSMakePoint(390, 0), CGSizeMake(390, 844), CGSizeMake(1170, 2532), CGSizeMake(390, 844));
    if (!p2.inside || fabs(p2.x - 390) > 1 || fabs(p2.y - 844) > 1) {
        fprintf(stderr, "FAIL portrait bottom-right: (%.1f, %.1f) inside=%d\n", p2.x, p2.y, p2.inside);
        return 12;
    }
    // 2. Portrait with wide window (pillarbox bars on left & right)
    MappedPoint p3 = MapViewPointToIOS(NSMakePoint(20, 422), CGSizeMake(800, 844), CGSizeMake(1170, 2532), CGSizeMake(390, 844));
    if (p3.inside) {
        fprintf(stderr, "FAIL pillarbox outside check\n");
        return 13;
    }
    MappedPoint p4 = MapViewPointToIOS(NSMakePoint(400, 422), CGSizeMake(800, 844), CGSizeMake(1170, 2532), CGSizeMake(390, 844));
    if (!p4.inside || fabs(p4.x - 195) > 1 || fabs(p4.y - 422) > 1) {
        fprintf(stderr, "FAIL pillarbox center: (%.1f, %.1f)\n", p4.x, p4.y);
        return 14;
    }
    // 3. Landscape rotation mapping (CoreMediaIO landscape video + H.264 IRH2 rotation flags)
    MappedPoint p5 = MapViewPointToIOS(NSMakePoint(422, 195), CGSizeMake(844, 390), CGSizeMake(2532, 1170), CGSizeMake(390, 844));
    if (!p5.inside || fabs(p5.x - 422) > 1 || fabs(p5.y - 195) > 1) {
        fprintf(stderr, "FAIL landscape center: (%.1f, %.1f)\n", p5.x, p5.y);
        return 15;
    }
    // rotCode=1 (90 CW): top-right of rotated display (844, 390 in AppKit y-up) -> portrait top-left (0, 0)
    MappedPoint r90 = MapViewPointToIOSRot(NSMakePoint(844, 390), CGSizeMake(844, 390), CGSizeMake(720, 1558), CGSizeMake(390, 844), 1);
    if (!r90.inside || fabs(r90.x - 0) > 2 || fabs(r90.y - 0) > 2) {
        fprintf(stderr, "FAIL rot90 top-right: (%.1f, %.1f) inside=%d\n", r90.x, r90.y, r90.inside);
        return 16;
    }
    // rotCode=3 (270 CW): top-left of rotated display (0, 390 in AppKit y-up) -> portrait top-right (390, 0)
    MappedPoint r270 = MapViewPointToIOSRot(NSMakePoint(0, 390), CGSizeMake(844, 390), CGSizeMake(720, 1558), CGSizeMake(390, 844), 3);
    if (!r270.inside || fabs(r270.x - 390) > 2 || fabs(r270.y - 0) > 2) {
        fprintf(stderr, "FAIL rot270 top-left: (%.1f, %.1f) inside=%d\n", r270.x, r270.y, r270.inside);
        return 17;
    }

    // 4. CoreMediaIO allow-screen-capture toggle
    CMIOObjectPropertyAddress prop = {
        kCMIOHardwarePropertyAllowScreenCaptureDevices,
        kCMIOObjectPropertyScopeGlobal,
        kCMIOObjectPropertyElementMain
    };
    UInt32 allow = 1;
    OSStatus cmioStatus = CMIOObjectSetPropertyData(kCMIOObjectSystemObject, &prop, 0, NULL, sizeof(allow), &allow);

    // 5. Agent HTTP check (if reachable)
    __block BOOL agentOk = NO;
    __block NSString *agentVersion = @"";
    if (agentURL.length > 0) {
        AgentClient *cli = [[AgentClient alloc] initWithBaseURL:agentURL authToken:authToken];
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [cli getJSON:@"/health" timeout:2.5 completion:^(NSDictionary *json, NSError *err) {
            if (!err && [json[@"ok"] boolValue]) {
                agentOk = YES;
                agentVersion = [json[@"version"] isKindOfClass:[NSString class]] ? json[@"version"] : @"";
            }
            dispatch_semaphore_signal(sem);
        }];
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)));
    }

    NSDictionary *res = @{
        @"ok": @YES,
        @"coord_math": @"pass",
        @"rotation_math": @"pass",
        @"keyboard_ime": @"enabled",
        @"h264_native_decoder": @"AVSampleBufferDisplayLayer",
        @"cmio_allow_status": @((int)cmioStatus),
        @"agent_ok": @(agentOk),
        @"agent_version": agentVersion ?: @"",
    };
    NSData *jd = [NSJSONSerialization dataWithJSONObject:res options:0 error:nil];
    if (jd) {
        fwrite(jd.bytes, 1, jd.length, stdout);
        fputc('\n', stdout);
    }
    return 0;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *agentURL = @"http://127.0.0.1:8099";
        NSString *authToken = nil;
        NSString *deviceName = nil;
        NSString *customTitle = nil;
        NSString *syncHubURL = nil;
        BOOL hasCustomPos = NO;
        CGFloat customPosX = 0.0;
        CGFloat customPosY = 0.0;
        MirrorMode mode = MirrorModeAuto;
        BOOL alwaysOnTop = NO;
        BOOL invertScroll = NO;
        BOOL selfTest = NO;
        CGFloat maxHeight = 820.0;
        NSInteger streamWidth = 3840;
        NSInteger streamBitrate = 16000000;

        for (int i = 1; i < argc; i++) {
            NSString *arg = [NSString stringWithUTF8String:argv[i]];
            if ([arg isEqualToString:@"--agent-url"] && i + 1 < argc) {
                agentURL = [NSString stringWithUTF8String:argv[++i]];
            } else if ([arg isEqualToString:@"--token"] && i + 1 < argc) {
                authToken = [NSString stringWithUTF8String:argv[++i]];
            } else if ([arg isEqualToString:@"--device-name"] && i + 1 < argc) {
                deviceName = [NSString stringWithUTF8String:argv[++i]];
            } else if ([arg isEqualToString:@"--title"] && i + 1 < argc) {
                customTitle = [NSString stringWithUTF8String:argv[++i]];
            } else if ([arg isEqualToString:@"--sync-hub"] && i + 1 < argc) {
                syncHubURL = [NSString stringWithUTF8String:argv[++i]];
            } else if ([arg isEqualToString:@"--pos-x"] && i + 1 < argc) {
                customPosX = strtod(argv[++i], NULL);
                hasCustomPos = YES;
            } else if ([arg isEqualToString:@"--pos-y"] && i + 1 < argc) {
                customPosY = strtod(argv[++i], NULL);
                hasCustomPos = YES;
            } else if ([arg isEqualToString:@"--mode"] && i + 1 < argc) {
                NSString *m = [[NSString stringWithUTF8String:argv[++i]] lowercaseString];
                if ([m isEqualToString:@"h264"]) mode = MirrorModeH264;
                else if ([m isEqualToString:@"usb60"]) mode = MirrorModeUSB60;
                else if ([m isEqualToString:@"agent"]) mode = MirrorModeAgent;
                else mode = MirrorModeAuto;
            } else if ([arg isEqualToString:@"--width"] && i + 1 < argc) {
                streamWidth = strtol(argv[++i], NULL, 10);
                if (streamWidth < 240) streamWidth = 540;
            } else if ([arg isEqualToString:@"--bitrate"] && i + 1 < argc) {
                streamBitrate = strtol(argv[++i], NULL, 10);
                if (streamBitrate < 400000) streamBitrate = 3500000;
            } else if ([arg isEqualToString:@"--max-height"] && i + 1 < argc) {
                maxHeight = strtod(argv[++i], NULL);
                if (maxHeight < 420.0) maxHeight = 420.0;
            } else if ([arg isEqualToString:@"--always-on-top"]) {
                alwaysOnTop = YES;
            } else if ([arg isEqualToString:@"--invert-scroll"]) {
                invertScroll = YES;
            } else if ([arg isEqualToString:@"--self-test"]) {
                selfTest = YES;
            }
        }

        if (selfTest) {
            return RunSelfTest(agentURL, authToken);
        }

        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

        ScrcpyAppController *controller = [[ScrcpyAppController alloc] init];
        controller.agentURL = agentURL;
        controller.authToken = authToken;
        controller.preferredDeviceName = deviceName;
        controller.customTitle = customTitle;
        controller.syncHubURL = syncHubURL;
        controller.hasCustomPos = hasCustomPos;
        controller.customPosX = customPosX;
        controller.customPosY = customPosY;
        controller.requestedMode = mode;
        controller.alwaysOnTop = alwaysOnTop;
        controller.invertScroll = invertScroll;
        controller.maxWindowHeight = maxHeight;
        controller.streamWidth = streamWidth;
        controller.streamBitrate = streamBitrate;
        [NSApp setDelegate:controller];
        [NSApp run];
    }
    return 0;
}
