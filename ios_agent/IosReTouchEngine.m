#import "IosReTouchEngine.h"
#import "IosReVideoStreamer.h"

#import <CoreFoundation/CoreFoundation.h>
#import <dlfcn.h>
#import <mach/mach_time.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <stdatomic.h>
#import <sys/utsname.h>
#import <unistd.h>

#ifndef IOS_RE_JB_SCHEME
#define IOS_RE_JB_SCHEME "rootful"
#endif

// Private IOKit / BackBoardServices / SpringBoardServices C function signatures loaded via dlsym
typedef void *IOHIDEventRef;
typedef void *IOHIDEventSystemClientRef;
typedef double IOHIDFloat;

typedef IOHIDEventSystemClientRef (*fn_IOHIDEventSystemClientCreate)(CFAllocatorRef allocator);
typedef void (*fn_IOHIDEventSystemClientDispatchEvent)(IOHIDEventSystemClientRef client, IOHIDEventRef event);
typedef IOHIDEventRef (*fn_IOHIDEventCreateDigitizerEvent)(
    CFAllocatorRef allocator, uint64_t timeStamp, uint32_t transducer,
    uint32_t index, uint32_t identity, uint32_t eventMask, uint32_t buttonMask,
    IOHIDFloat x, IOHIDFloat y, IOHIDFloat z, IOHIDFloat tipPressure, IOHIDFloat barrelPressure,
    Boolean range, Boolean touch, uint32_t options);
typedef IOHIDEventRef (*fn_IOHIDEventCreateDigitizerFingerEvent)(
    CFAllocatorRef allocator, uint64_t timeStamp, uint32_t index, uint32_t identity,
    uint32_t eventMask, IOHIDFloat x, IOHIDFloat y, IOHIDFloat z,
    IOHIDFloat tipPressure, IOHIDFloat twist, Boolean range, Boolean touch, uint32_t options);
typedef IOHIDEventRef (*fn_IOHIDEventCreateKeyboardEvent)(
    CFAllocatorRef allocator, uint64_t timeStamp, uint32_t usagePage, uint32_t usage,
    Boolean down, uint32_t flags);
typedef void (*fn_IOHIDEventAppendEvent)(IOHIDEventRef parent, IOHIDEventRef child, uint32_t options);
typedef void (*fn_IOHIDEventSetIntegerValue)(IOHIDEventRef event, int64_t field, int64_t value);
typedef void (*fn_IOHIDEventSetFloatValue)(IOHIDEventRef event, int64_t field, double value);
typedef void (*fn_IOHIDEventSetSenderID)(IOHIDEventRef event, uint64_t senderID);
typedef void (*fn_BKSHIDEventSetDigitizerInfo)(
    IOHIDEventRef event, uint32_t contextID, uint8_t systemGestureIsPossible,
    uint8_t isSystemGestureStateChangeEvent, CFStringRef displayUUID,
    CFTimeInterval initialTouchTimestamp, float maxForce);
typedef CFTypeRef (*fn_UICreateScreenUIImage)(void);
typedef int (*fn_SBSLaunchApplicationWithIdentifier)(CFStringRef identifier, Boolean suspended);
typedef void (*fn_BKSTerminateApplication)(CFStringRef bundleID, int reason, Boolean report, CFStringRef description);
typedef void (*fn_SBSUndimScreen)(void);

// IOHIDDigitizerEventMask constants
static const uint32_t kDigitizerMaskRange    = 1u << 0;
static const uint32_t kDigitizerMaskTouch    = 1u << 1;
static const uint32_t kDigitizerMaskPosition = 1u << 2;
static const uint32_t kDigitizerMaskIdentity = 1u << 5;

static const int64_t kDigitizerFieldDisplayIntegrated = 0x000b0019;
static const int64_t kDigitizerFieldBuiltIn           = 0x00000004;
static const int64_t kDigitizerFieldMajorRadius       = 0x000b0014;
static const int64_t kDigitizerFieldMinorRadius       = 0x000b0015;
static const uint64_t kAppleTouchSenderID             = 0x8000000817319375ULL;

// AXEventRepresentation hand & button constants verified against iOS 16 AccessibilityUtilities / BackBoard
static const uint32_t kAXHandTouchDown   = 1;
static const uint32_t kAXHandTouchMove   = 2;
static const uint32_t kAXHandTouchUp     = 6;
static const uint32_t kAXHandTouchCancel = 8;

static const uint32_t kAXButtonHomeDown    = 1000;
static const uint32_t kAXButtonVolUpDown   = 1006;
static const uint32_t kAXButtonVolDownDown = 1008;
static const uint32_t kAXButtonLockDown    = 1010;

static const uint32_t kAXEventTypeKeyDown  = 10;
static const uint32_t kAXEventTypeKeyUp    = 11;
static const uint16_t kHIDUsagePageKbd     = 7;
static const uint16_t kHIDKeyLeftCtrl      = 0xE0;
static const uint16_t kHIDKeyLeftShift     = 0xE1;
static const uint16_t kHIDKeyLeftAlt       = 0xE2;
static const uint16_t kHIDKeyLeftGUI       = 0xE3;

@interface IosReTouchEngine () {
    IOHIDEventSystemClientRef _hidClient;
    fn_IOHIDEventSystemClientDispatchEvent _dispatchEvent;
    fn_IOHIDEventCreateDigitizerEvent _createDigitizer;
    fn_IOHIDEventCreateDigitizerFingerEvent _createFinger;
    fn_IOHIDEventCreateKeyboardEvent _createKeyboard;
    fn_IOHIDEventAppendEvent _appendEvent;
    fn_IOHIDEventSetIntegerValue _setIntValue;
    fn_IOHIDEventSetFloatValue _setFloatValue;
    fn_IOHIDEventSetSenderID _setSenderID;
    fn_BKSHIDEventSetDigitizerInfo _setDigitizerInfo;
    fn_UICreateScreenUIImage _createScreenImage;
    fn_SBSLaunchApplicationWithIdentifier _sbsLaunch;
    fn_BKSTerminateApplication _bksTerminate;
    fn_SBSUndimScreen _sbsUndim;
    dispatch_queue_t _touchQueue;
    _Atomic uint8_t _cachedRotCode;
    _Atomic uint32_t _cachedScreenW;
    _Atomic uint32_t _cachedScreenH;

    Class _axServerClass;
    Class _axEventRepClass;
    Class _axPathInfoClass;
    Class _axFingerCtrlClass;
    Class _axSysHelperClass;
    Class _caWindowServerClass;
    id _fingerController;
    id _suppressVisualsAssertion;
}
@end

@implementation IosReTouchEngine

+ (instancetype)sharedEngine {
    static IosReTouchEngine *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[IosReTouchEngine alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _touchQueue = dispatch_queue_create("com.muyang.iosreagent.touch", DISPATCH_QUEUE_SERIAL);
        [self _resolvePrivateSymbols];
    }
    return self;
}

- (void)_resolvePrivateSymbols {
    dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore", RTLD_NOW);
    dlopen("/System/Library/PrivateFrameworks/BackBoardServices.framework/BackBoardServices", RTLD_NOW);
    dlopen("/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices", RTLD_NOW);
    dlopen("/System/Library/PrivateFrameworks/AccessibilityUtilities.framework/AccessibilityUtilities", RTLD_NOW);
    dlopen("/System/Library/PrivateFrameworks/AccessibilityPhysicalInteraction.framework/AccessibilityPhysicalInteraction", RTLD_NOW);

    fn_IOHIDEventSystemClientCreate createClient = (fn_IOHIDEventSystemClientCreate)dlsym(RTLD_DEFAULT, "IOHIDEventSystemClientCreate");
    if (createClient) {
        _hidClient = createClient(kCFAllocatorDefault);
    }
    _dispatchEvent     = (fn_IOHIDEventSystemClientDispatchEvent)dlsym(RTLD_DEFAULT, "IOHIDEventSystemClientDispatchEvent");
    _createDigitizer   = (fn_IOHIDEventCreateDigitizerEvent)dlsym(RTLD_DEFAULT, "IOHIDEventCreateDigitizerEvent");
    _createFinger      = (fn_IOHIDEventCreateDigitizerFingerEvent)dlsym(RTLD_DEFAULT, "IOHIDEventCreateDigitizerFingerEvent");
    _createKeyboard    = (fn_IOHIDEventCreateKeyboardEvent)dlsym(RTLD_DEFAULT, "IOHIDEventCreateKeyboardEvent");
    _appendEvent       = (fn_IOHIDEventAppendEvent)dlsym(RTLD_DEFAULT, "IOHIDEventAppendEvent");
    _setIntValue       = (fn_IOHIDEventSetIntegerValue)dlsym(RTLD_DEFAULT, "IOHIDEventSetIntegerValue");
    _setFloatValue     = (fn_IOHIDEventSetFloatValue)dlsym(RTLD_DEFAULT, "IOHIDEventSetFloatValue");
    _setSenderID       = (fn_IOHIDEventSetSenderID)dlsym(RTLD_DEFAULT, "IOHIDEventSetSenderID");
    _setDigitizerInfo  = (fn_BKSHIDEventSetDigitizerInfo)dlsym(RTLD_DEFAULT, "BKSHIDEventSetDigitizerInfo");
    _createScreenImage = (fn_UICreateScreenUIImage)dlsym(RTLD_DEFAULT, "_UICreateScreenUIImage");
    _sbsLaunch         = (fn_SBSLaunchApplicationWithIdentifier)dlsym(RTLD_DEFAULT, "SBSLaunchApplicationWithIdentifier");
    _bksTerminate      = (fn_BKSTerminateApplication)dlsym(RTLD_DEFAULT, "BKSTerminateApplicationForReasonAndReportWithDescription");
    _sbsUndim          = (fn_SBSUndimScreen)dlsym(RTLD_DEFAULT, "SBSUndimScreen");
    atomic_init(&_cachedRotCode, 0);
    atomic_init(&_cachedScreenW, 0);
    atomic_init(&_cachedScreenH, 0);

    _axServerClass       = NSClassFromString(@"AXBackBoardServer");
    _axEventRepClass     = NSClassFromString(@"AXEventRepresentation");
    _axPathInfoClass     = NSClassFromString(@"AXEventPathInfoRepresentation");
    _axFingerCtrlClass   = NSClassFromString(@"AXPIFingerController");
    _axSysHelperClass    = NSClassFromString(@"AXPISystemActionHelper");
    _caWindowServerClass = NSClassFromString(@"CAWindowServer");
}

- (void)dealloc {
    if (_hidClient) {
        CFRelease(_hidClient);
        _hidClient = NULL;
    }
}

- (void)_runOnMainSync:(dispatch_block_t)block {
    if (!block) return;
    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_sync(dispatch_get_main_queue(), block);
    }
}

- (BOOL)_axBackboardReady {
    return _axServerClass != Nil &&
           _axEventRepClass != Nil &&
           [_axServerClass respondsToSelector:NSSelectorFromString(@"server")] &&
           [_axEventRepClass respondsToSelector:NSSelectorFromString(@"touchRepresentationWithHandType:location:")];
}

- (BOOL)_axKeyboardReady {
    return _axServerClass != Nil &&
           _axEventRepClass != Nil &&
           [_axServerClass respondsToSelector:NSSelectorFromString(@"server")] &&
           [_axEventRepClass respondsToSelector:NSSelectorFromString(@"keyRepresentationWithType:")];
}

- (BOOL)_axFingerReady {
    return _axFingerCtrlClass != Nil;
}

- (nullable id)_ensureFingerControllerOnMain {
    if (!_axFingerCtrlClass) return nil;
    if (!_fingerController) {
        @try {
            id ctrl = [[_axFingerCtrlClass alloc] init];
            if (!ctrl) return nil;

            CGRect bounds = [UIScreen mainScreen].bounds;
            SEL setBoundsSel = NSSelectorFromString(@"setFixedReferenceBounds:");
            if ([ctrl respondsToSelector:setBoundsSel]) {
                ((void (*)(id, SEL, CGRect))objc_msgSend)(ctrl, setBoundsSel, bounds);
            }

            UIWindow *refWin = nil;
            UIApplication *app = [UIApplication sharedApplication];
            if (@available(iOS 13.0, *)) {
                for (UIScene *scene in app.connectedScenes) {
                    if ([scene isKindOfClass:[UIWindowScene class]]) {
                        UIWindowScene *ws = (UIWindowScene *)scene;
                        for (UIWindow *w in ws.windows) {
                            if (w.isKeyWindow || !refWin) {
                                refWin = w;
                                if (w.isKeyWindow) break;
                            }
                        }
                    }
                }
            }
            if (!refWin) {
                SEL kwSel = NSSelectorFromString(@"keyWindow");
                if ([app respondsToSelector:kwSel]) {
                    refWin = ((id (*)(id, SEL))objc_msgSend)(app, kwSel);
                }
            }
            SEL setWinSel = NSSelectorFromString(@"setFixedReferenceWindow:");
            if (refWin && [ctrl respondsToSelector:setWinSel]) {
                ((void (*)(id, SEL, id))objc_msgSend)(ctrl, setWinSel, refWin);
            }

            SEL suppSel = NSSelectorFromString(@"acquireAssertionToSuppressVisualsWithReason:");
            if ([ctrl respondsToSelector:suppSel]) {
                _suppressVisualsAssertion = ((id (*)(id, SEL, id))objc_msgSend)(ctrl, suppSel, @"ios-re-agent");
            }
            SEL senderSel = NSSelectorFromString(@"setSenderID:");
            if ([ctrl respondsToSelector:senderSel]) {
                ((void (*)(id, SEL, uint64_t))objc_msgSend)(ctrl, senderSel, kAppleTouchSenderID);
            }
            _fingerController = ctrl;
        } @catch (NSException *ignored) {
            (void)ignored;
            _fingerController = nil;
        }
    }
    return _fingerController;
}

- (uint32_t)_contextIdAtPoint:(CGPoint)pt {
    if (!_caWindowServerClass) return 0;
    @try {
        SEL srvSel = NSSelectorFromString(@"serverIfRunning");
        if (![_caWindowServerClass respondsToSelector:srvSel]) return 0;
        id srv = ((id (*)(id, SEL))objc_msgSend)(_caWindowServerClass, srvSel);
        SEL dispSel = NSSelectorFromString(@"displays");
        if (!srv || ![srv respondsToSelector:dispSel]) return 0;
        NSArray *displays = ((id (*)(id, SEL))objc_msgSend)(srv, dispSel);
        id disp = [displays firstObject];
        SEL ctxSel = NSSelectorFromString(@"contextIdAtPosition:");
        if (disp && [disp respondsToSelector:ctxSel]) {
            return ((uint32_t (*)(id, SEL, CGPoint))objc_msgSend)(disp, ctxSel, pt);
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }
    return 0;
}

- (NSDictionary<NSString *, id> *)_screenMetrics {
    __block CGRect bounds = CGRectZero;
    __block CGFloat scale = 3.0;
    [self _runOnMainSync:^{
        UIScreen *screen = [UIScreen mainScreen];
        bounds = screen.bounds;
        scale = screen.scale;
    }];
    NSInteger w = (NSInteger)llround(bounds.size.width);
    NSInteger h = (NSInteger)llround(bounds.size.height);
    if (w > 0 && h > 0) {
        atomic_store(&_cachedScreenW, (uint32_t)w);
        atomic_store(&_cachedScreenH, (uint32_t)h);
    }
    return @{
        @"width": @(w),
        @"height": @(h),
        @"scale": @(scale),
    };
}

static NSString *deviceModelIdentifier(void) {
    struct utsname sysInfo;
    memset(&sysInfo, 0, sizeof(sysInfo));
    if (uname(&sysInfo) == 0 && sysInfo.machine[0]) {
        return [NSString stringWithUTF8String:sysInfo.machine];
    }
    return @"iPhone";
}

static uint8_t mapInterfaceOrientationToRotCode(NSInteger ori) {
    // 1=Portrait(0), 2=UpsideDown(180), 3=LandscapeRight(270 CW / 90 CCW), 4=LandscapeLeft(90 CW)
    if (ori == 4) return 1;
    if (ori == 2) return 2;
    if (ori == 3) return 3;
    return 0;
}

- (uint8_t)_readOrientationCodeOnMain {
    NSInteger ori = 1;
    @try {
        id app = [UIApplication sharedApplication];
        SEL activeOriSel = NSSelectorFromString(@"activeInterfaceOrientation");
        if ([app respondsToSelector:activeOriSel]) {
            ori = ((NSInteger (*)(id, SEL))objc_msgSend)(app, activeOriSel);
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }
    uint8_t code = mapInterfaceOrientationToRotCode(ori);
    atomic_store(&_cachedRotCode, code);
    return code;
}

- (uint8_t)cachedRotationCode {
    return atomic_load(&_cachedRotCode);
}

- (void)refreshOrientationAsync {
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        __strong typeof(weakSelf) s = weakSelf;
        if (s) [s _readOrientationCodeOnMain];
    });
}

- (NSDictionary<NSString *, id> *)getClipboardText {
    __block NSString *str = @"";
    [self _runOnMainSync:^{
        @try {
            NSString *val = [UIPasteboard generalPasteboard].string;
            if ([val isKindOfClass:[NSString class]]) str = [val copy];
        } @catch (NSException *ignored) {
            (void)ignored;
        }
    }];
    return @{@"ok": @YES, @"text": str ?: @""};
}

- (NSDictionary<NSString *, id> *)setClipboardText:(NSString *)text {
    NSString *val = text ?: @"";
    [self _runOnMainSync:^{
        @try {
            [UIPasteboard generalPasteboard].string = val;
        } @catch (NSException *ignored) {
            (void)ignored;
        }
    }];
    return @{@"ok": @YES, @"length": @(val.length)};
}

- (NSDictionary<NSString *, id> *)wakeScreen {
    BOOL ok = NO;
    if (_sbsUndim) {
        _sbsUndim();
        ok = YES;
    }
    if (!ok) {
        NSDictionary *fm = [self frontmostInfo];
        if ([fm[@"screen_locked"] boolValue]) {
            NSDictionary *pr = [self pressHardwareKey:@"lock" engine:@"auto"];
            ok = [pr[@"ok"] boolValue];
        } else {
            ok = YES;
        }
    }
    return @{@"ok": @(ok), @"driver": @"ios-re-agent", @"method": _sbsUndim ? @"SBSUndimScreen" : @"fallback"};
}

- (NSDictionary<NSString *, id> *)frontmostInfo {
    __block NSString *bundleId = @"";
    __block NSString *displayName = @"";
    __block NSInteger pid = 0;
    __block BOOL locked = NO;
    __block uint8_t rotCode = 0;

    [self _runOnMainSync:^{
        rotCode = [self _readOrientationCodeOnMain];
        @try {
            id app = [UIApplication sharedApplication];
            SEL frontSel = NSSelectorFromString(@"_accessibilityFrontMostApplication");
            if ([app respondsToSelector:frontSel]) {
                id sbApp = ((id (*)(id, SEL))objc_msgSend)(app, frontSel);
                if (sbApp) {
                    SEL bidSel = NSSelectorFromString(@"bundleIdentifier");
                    if ([sbApp respondsToSelector:bidSel]) {
                        id bid = ((id (*)(id, SEL))objc_msgSend)(sbApp, bidSel);
                        if ([bid isKindOfClass:[NSString class]]) bundleId = bid;
                    }
                    SEL nameSel = NSSelectorFromString(@"displayName");
                    if ([sbApp respondsToSelector:nameSel]) {
                        id nm = ((id (*)(id, SEL))objc_msgSend)(sbApp, nameSel);
                        if ([nm isKindOfClass:[NSString class]]) displayName = nm;
                    }
                    SEL procStateSel = NSSelectorFromString(@"processState");
                    if ([sbApp respondsToSelector:procStateSel]) {
                        id pstate = ((id (*)(id, SEL))objc_msgSend)(sbApp, procStateSel);
                        SEL pidSel = NSSelectorFromString(@"pid");
                        if (pstate && [pstate respondsToSelector:pidSel]) {
                            pid = ((int (*)(id, SEL))objc_msgSend)(pstate, pidSel);
                        }
                    }
                }
            }
            SEL lockSel = NSSelectorFromString(@"isLocked");
            if ([app respondsToSelector:lockSel]) {
                locked = ((BOOL (*)(id, SEL))objc_msgSend)(app, lockSel);
            }
        } @catch (NSException *ignored) {
            (void)ignored;
        }
    }];

    return @{
        @"ok": @YES,
        @"frontmost_bundle_id": bundleId ?: @"",
        @"display_name": displayName ?: @"",
        @"pid": @(pid),
        @"screen_locked": @(locked),
        @"rotation_deg": @((NSInteger)rotCode * 90),
        @"screen": [self _screenMetrics],
    };
}

- (NSDictionary<NSString *, id> *)healthInfo {
    NSDictionary *fm = [self frontmostInfo];
    NSString *arch = @"arm64";
#if defined(__arm64e__)
    arch = @"arm64e";
#endif
    __block NSString *devName = @"iPhone";
    [self _runOnMainSync:^{
        NSString *nm = [[UIDevice currentDevice] name];
        if (nm.length > 0) devName = [nm copy];
    }];
    IosReVideoStreamer *streamer = [IosReVideoStreamer sharedStreamer];
    return @{
        @"ok": @YES,
        @"agent": @"ios-re-agent",
        @"version": @"1.3.0",
        @"jb_scheme": @IOS_RE_JB_SCHEME,
        @"arch": arch,
        @"device_name": devName ?: @"iPhone",
        @"model_identifier": deviceModelIdentifier(),
        @"ios_version": [[UIDevice currentDevice] systemVersion] ?: @"",
        @"hid_ready": @(_hidClient != NULL && _dispatchEvent != NULL && _createDigitizer != NULL && _createFinger != NULL),
        @"ax_backboard_ready": @([self _axBackboardReady]),
        @"ax_finger_ready": @([self _axFingerReady]),
        @"live_touch_ready": @([self _axBackboardReady]),
        @"keyboard_ready": @([self _axKeyboardReady]),
        @"clipboard_ready": @YES,
        @"h264_stream_ready": @([streamer videoToolboxAvailable]),
        @"render_server_ready": @([streamer renderServerAvailable]),
        @"ca_window_server_ready": @(_caWindowServerClass != Nil),
        @"screenshot_ready": @(_createScreenImage != NULL),
        @"rotation_deg": fm[@"rotation_deg"] ?: @(0),
        @"screen": fm[@"screen"],
        @"frontmost_bundle_id": fm[@"frontmost_bundle_id"],
    };
}

- (nullable NSData *)captureScreenshotPNG:(BOOL)asJPEG quality:(CGFloat)quality error:(NSString * _Nullable * _Nullable)outError {
    return [self captureScreenshotPNG:asJPEG quality:quality scale:0.0 error:outError];
}

- (nullable NSData *)captureScreenshotPNG:(BOOL)asJPEG quality:(CGFloat)quality scale:(CGFloat)scale error:(NSString * _Nullable * _Nullable)outError {
    if (!_createScreenImage) {
        if (outError) *outError = @"_UICreateScreenUIImage symbol unavailable";
        return nil;
    }
    __block UIImage *captured = nil;
    [self _runOnMainSync:^{
        @autoreleasepool {
            CFTypeRef rawImg = self->_createScreenImage();
            if (rawImg) {
                captured = (__bridge_transfer UIImage *)rawImg;
            }
        }
    }];
    if (!captured || !captured.CGImage) {
        if (outError) *outError = @"Failed to capture screen image";
        return nil;
    }

    __block NSData *resultData = nil;
    @autoreleasepool {
        CGImageRef cgImg = captured.CGImage;
        UIImage *encodeImage = captured;

        // Convert 16-bit DisplayP3 screen captures to 8-bit sRGB when encoding JPEG or resizing.
        BOOL needRedraw = asJPEG || (scale > 0.05 && scale < captured.scale - 0.05);
        if (needRedraw) {
            size_t srcW = CGImageGetWidth(cgImg);
            size_t srcH = CGImageGetHeight(cgImg);
            CGFloat imgScale = captured.scale > 0 ? captured.scale : 3.0;
            size_t dstW = srcW;
            size_t dstH = srcH;
            if (scale > 0.05 && scale < imgScale) {
                double ratio = scale / imgScale;
                dstW = MAX((size_t)llround((double)srcW * ratio), (size_t)16);
                dstH = MAX((size_t)llround((double)srcH * ratio), (size_t)16);
            }
            CGColorSpaceRef cs = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
            if (!cs) cs = CGColorSpaceCreateDeviceRGB();
            CGContextRef ctx = CGBitmapContextCreate(NULL, dstW, dstH, 8, dstW * 4, cs,
                                                     kCGImageAlphaNoneSkipFirst | kCGBitmapByteOrder32Little);
            if (ctx) {
                CGContextSetInterpolationQuality(ctx, kCGInterpolationMedium);
                CGContextDrawImage(ctx, CGRectMake(0, 0, dstW, dstH), cgImg);
                CGImageRef srgbImg = CGBitmapContextCreateImage(ctx);
                if (srgbImg) {
                    encodeImage = [UIImage imageWithCGImage:srgbImg scale:(scale > 0.05 ? scale : imgScale) orientation:UIImageOrientationUp];
                    CGImageRelease(srgbImg);
                }
                CGContextRelease(ctx);
            }
            if (cs) CGColorSpaceRelease(cs);
        }

        if (asJPEG) {
            CGFloat q = MIN(MAX(quality, 0.1), 1.0);
            resultData = UIImageJPEGRepresentation(encodeImage, q);
        } else {
            resultData = UIImagePNGRepresentation(encodeImage);
        }
    }
    if (!resultData && outError) {
        *outError = @"Failed to encode screenshot image";
    }
    return resultData;
}

#pragma mark - Touch Engines

// Engine 1: AccessibilityUtilities AXBackBoardServer + AXEventRepresentation (talks to backboardd over Mach IPC).
// IMPORTANT: AXEventRepresentation touchRepresentationWithHandType:location: expects NORMALIZED [0.0, 1.0] coords!
- (BOOL)_sendAXTouchPhase:(uint32_t)handType atNormalizedPoint:(CGPoint)normPt {
    if (![self _axBackboardReady]) return NO;
    @try {
        SEL srvSel = NSSelectorFromString(@"server");
        id server = ((id (*)(id, SEL))objc_msgSend)(_axServerClass, srvSel);
        if (!server) return NO;

        CGPoint clamped = CGPointMake(MIN(MAX(normPt.x, 0.0), 1.0), MIN(MAX(normPt.y, 0.0), 1.0));
        SEL repSel = NSSelectorFromString(@"touchRepresentationWithHandType:location:");
        id rep = ((id (*)(id, SEL, uint32_t, CGPoint))objc_msgSend)(_axEventRepClass, repSel, handType, clamped);
        if (!rep) return NO;

        SEL winLocSel = NSSelectorFromString(@"setWindowLocation:");
        if ([rep respondsToSelector:winLocSel]) {
            ((void (*)(id, SEL, CGPoint))objc_msgSend)(rep, winLocSel, clamped);
        }
        SEL genSel = NSSelectorFromString(@"setIsGeneratedEvent:");
        if ([rep respondsToSelector:genSel]) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(rep, genSel, YES);
        }
        SEL dispIntSel = NSSelectorFromString(@"setIsDisplayIntegrated:");
        if ([rep respondsToSelector:dispIntSel]) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(rep, dispIntSel, YES);
        }
        SEL senderSel = NSSelectorFromString(@"setSenderID:");
        if ([rep respondsToSelector:senderSel]) {
            ((void (*)(id, SEL, uint64_t))objc_msgSend)(rep, senderSel, kAppleTouchSenderID);
        }

        SEL postTapSel = NSSelectorFromString(@"postEvent:afterNamedTap:includeTaps:");
        SEL postSysSel = NSSelectorFromString(@"postEvent:systemEvent:");
        if ([server respondsToSelector:postTapSel]) {
            ((void (*)(id, SEL, id, id, id))objc_msgSend)(server, postTapSel, rep, nil, nil);
            return YES;
        }
        if ([server respondsToSelector:postSysSel]) {
            ((void (*)(id, SEL, id, BOOL))objc_msgSend)(server, postSysSel, rep, NO);
            return YES;
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }
    return NO;
}

- (BOOL)_sendAXTouchPhase:(uint32_t)handType atNormalizedPoints:(NSArray<NSValue *> *)normPoints {
    if (![self _axBackboardReady] || normPoints.count == 0) return NO;
    if (normPoints.count == 1) {
        return [self _sendAXTouchPhase:handType atNormalizedPoint:[normPoints[0] CGPointValue]];
    }
    @try {
        SEL srvSel = NSSelectorFromString(@"server");
        id server = ((id (*)(id, SEL))objc_msgSend)(_axServerClass, srvSel);
        if (!server) return NO;

        CGPoint p0 = [normPoints[0] CGPointValue];
        CGPoint c0 = CGPointMake(MIN(MAX(p0.x, 0.0), 1.0), MIN(MAX(p0.y, 0.0), 1.0));
        SEL repSel = NSSelectorFromString(@"touchRepresentationWithHandType:location:");
        id rep = ((id (*)(id, SEL, uint32_t, CGPoint))objc_msgSend)(_axEventRepClass, repSel, handType, c0);
        if (!rep) return NO;

        SEL handInfoSel = NSSelectorFromString(@"handInfo");
        id handInfo = [rep respondsToSelector:handInfoSel] ? ((id (*)(id, SEL))objc_msgSend)(rep, handInfoSel) : nil;
        if (handInfo) {
            NSUInteger cnt = MIN(normPoints.count, (NSUInteger)5);
            BOOL isUpOrCancel = (handType == kAXHandTouchUp || handType == kAXHandTouchCancel);

            SEL pathsSel = NSSelectorFromString(@"paths");
            NSArray *origPaths = [handInfo respondsToSelector:pathsSel] ? ((id (*)(id, SEL))objc_msgSend)(handInfo, pathsSel) : nil;
            id protoPath = [origPaths firstObject];

            NSMutableArray *newPaths = [NSMutableArray arrayWithCapacity:cnt];
            SEL setIdxSel = NSSelectorFromString(@"setPathIndex:");
            SEL setIdSel  = NSSelectorFromString(@"setPathIdentity:");
            SEL setLocSel = NSSelectorFromString(@"setPathLocation:");
            SEL setProxSel = NSSelectorFromString(@"setPathProximity:");
            SEL setOrbSel = NSSelectorFromString(@"setOrbValue:");
            SEL setTransSel = NSSelectorFromString(@"setTransducerType:");
            SEL setRadSel = NSSelectorFromString(@"setPathMajorRadius:");

            for (NSUInteger i = 0; i < cnt; i++) {
                CGPoint pi = [normPoints[i] CGPointValue];
                CGPoint ci = CGPointMake(MIN(MAX(pi.x, 0.0), 1.0), MIN(MAX(pi.y, 0.0), 1.0));
                id pathObj = nil;
                if (i == 0 && protoPath) {
                    pathObj = protoPath;
                } else if (protoPath && [protoPath conformsToProtocol:@protocol(NSCopying)]) {
                    pathObj = [protoPath copy];
                } else if (_axPathInfoClass) {
                    pathObj = [[_axPathInfoClass alloc] init];
                }
                if (!pathObj) continue;
                if ([pathObj respondsToSelector:setIdxSel]) {
                    ((void (*)(id, SEL, uint8_t))objc_msgSend)(pathObj, setIdxSel, (uint8_t)(i + 1));
                }
                if ([pathObj respondsToSelector:setIdSel]) {
                    ((void (*)(id, SEL, uint8_t))objc_msgSend)(pathObj, setIdSel, (uint8_t)(i + 1));
                }
                if ([pathObj respondsToSelector:setLocSel]) {
                    ((void (*)(id, SEL, CGPoint))objc_msgSend)(pathObj, setLocSel, ci);
                }
                if ([pathObj respondsToSelector:setProxSel]) {
                    ((void (*)(id, SEL, uint32_t))objc_msgSend)(pathObj, setProxSel, isUpOrCancel ? 0u : 0x03u);
                }
                if ([pathObj respondsToSelector:setOrbSel]) {
                    ((void (*)(id, SEL, float))objc_msgSend)(pathObj, setOrbSel, isUpOrCancel ? 0.0f : 1.0f);
                }
                if ([pathObj respondsToSelector:setTransSel]) {
                    ((void (*)(id, SEL, uint32_t))objc_msgSend)(pathObj, setTransSel, 3u);
                }
                if ([pathObj respondsToSelector:setRadSel]) {
                    ((void (*)(id, SEL, float))objc_msgSend)(pathObj, setRadSel, 5.0f);
                }
                [newPaths addObject:pathObj];
            }

            if (newPaths.count > 0) {
                SEL setPathsSel = NSSelectorFromString(@"setPaths:");
                if ([handInfo respondsToSelector:setPathsSel]) {
                    ((void (*)(id, SEL, id))objc_msgSend)(handInfo, setPathsSel, newPaths);
                }
                SEL setInitCntSel = NSSelectorFromString(@"setInitialFingerCount:");
                if ([handInfo respondsToSelector:setInitCntSel]) {
                    ((void (*)(id, SEL, uint16_t))objc_msgSend)(handInfo, setInitCntSel, (uint16_t)newPaths.count);
                }
                SEL setCurCntSel = NSSelectorFromString(@"setCurrentFingerCount:");
                if ([handInfo respondsToSelector:setCurCntSel]) {
                    ((void (*)(id, SEL, uint16_t))objc_msgSend)(handInfo, setCurCntSel, isUpOrCancel ? 0 : (uint16_t)newPaths.count);
                }
            }
        }

        SEL winLocSel = NSSelectorFromString(@"setWindowLocation:");
        if ([rep respondsToSelector:winLocSel]) {
            ((void (*)(id, SEL, CGPoint))objc_msgSend)(rep, winLocSel, c0);
        }
        SEL genSel = NSSelectorFromString(@"setIsGeneratedEvent:");
        if ([rep respondsToSelector:genSel]) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(rep, genSel, YES);
        }
        SEL dispIntSel = NSSelectorFromString(@"setIsDisplayIntegrated:");
        if ([rep respondsToSelector:dispIntSel]) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(rep, dispIntSel, YES);
        }
        SEL senderSel = NSSelectorFromString(@"setSenderID:");
        if ([rep respondsToSelector:senderSel]) {
            ((void (*)(id, SEL, uint64_t))objc_msgSend)(rep, senderSel, kAppleTouchSenderID);
        }

        SEL postTapSel = NSSelectorFromString(@"postEvent:afterNamedTap:includeTaps:");
        SEL postSysSel = NSSelectorFromString(@"postEvent:systemEvent:");
        if ([server respondsToSelector:postTapSel]) {
            ((void (*)(id, SEL, id, id, id))objc_msgSend)(server, postTapSel, rep, nil, nil);
            return YES;
        }
        if ([server respondsToSelector:postSysSel]) {
            ((void (*)(id, SEL, id, BOOL))objc_msgSend)(server, postSysSel, rep, NO);
            return YES;
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }
    return NO;
}

- (BOOL)sendLiveTouchPhase:(NSString *)phase points:(NSArray<NSValue *> *)points {
    if (!phase.length || points.count == 0) return NO;
    uint32_t sw = atomic_load(&_cachedScreenW);
    uint32_t sh = atomic_load(&_cachedScreenH);
    if (sw == 0 || sh == 0) {
        NSDictionary *m = [self _screenMetrics];
        sw = MAX(1u, (uint32_t)[m[@"width"] unsignedIntValue]);
        sh = MAX(1u, (uint32_t)[m[@"height"] unsignedIntValue]);
    }

    NSString *p = [phase lowercaseString];
    uint32_t handType = kAXHandTouchMove;
    if ([p isEqualToString:@"down"] || [p isEqualToString:@"d"]) handType = kAXHandTouchDown;
    else if ([p isEqualToString:@"move"] || [p isEqualToString:@"m"]) handType = kAXHandTouchMove;
    else if ([p isEqualToString:@"up"] || [p isEqualToString:@"u"]) handType = kAXHandTouchUp;
    else if ([p isEqualToString:@"cancel"] || [p isEqualToString:@"c"]) handType = kAXHandTouchCancel;
    else return NO;

    NSMutableArray<NSValue *> *normPts = [NSMutableArray arrayWithCapacity:points.count];
    for (NSValue *v in points) {
        CGPoint pt = [v CGPointValue];
        double nx = MIN(MAX((double)pt.x / (double)sw, 0.0), 1.0);
        double ny = MIN(MAX((double)pt.y / (double)sh, 0.0), 1.0);
        [normPts addObject:[NSValue valueWithCGPoint:CGPointMake(nx, ny)]];
    }

    __block BOOL ok = NO;
    dispatch_sync(_touchQueue, ^{
        if ([self _axBackboardReady]) {
            ok = [self _sendAXTouchPhase:handType atNormalizedPoints:normPts];
        } else if ([self _axFingerReady]) {
            ok = [self _sendAXFingerPhase:(handType == kAXHandTouchCancel ? kAXHandTouchUp : handType)
                                  atPoint:[points[0] CGPointValue]];
        }
    });
    return ok;
}

- (NSDictionary<NSString *, id> *)handleTouchJSON:(NSDictionary *)jsonBody {
    NSString *phase = [jsonBody[@"phase"] isKindOfClass:[NSString class]]
        ? jsonBody[@"phase"]
        : ([jsonBody[@"t"] isKindOfClass:[NSString class]] ? jsonBody[@"t"] : @"");
    NSMutableArray<NSValue *> *pts = [NSMutableArray array];
    NSArray *fingers = [jsonBody[@"fingers"] isKindOfClass:[NSArray class]]
        ? jsonBody[@"fingers"]
        : ([jsonBody[@"f"] isKindOfClass:[NSArray class]] ? jsonBody[@"f"] : nil);
    if (fingers.count > 0) {
        for (id item in fingers) {
            if ([item isKindOfClass:[NSArray class]] && [(NSArray *)item count] >= 2) {
                NSArray *pair = (NSArray *)item;
                [pts addObject:[NSValue valueWithCGPoint:CGPointMake([pair[0] doubleValue], [pair[1] doubleValue])]];
            } else if ([item isKindOfClass:[NSDictionary class]]) {
                NSDictionary *d = (NSDictionary *)item;
                [pts addObject:[NSValue valueWithCGPoint:CGPointMake([d[@"x"] doubleValue], [d[@"y"] doubleValue])]];
            }
        }
    } else if (jsonBody[@"x"] && jsonBody[@"y"]) {
        [pts addObject:[NSValue valueWithCGPoint:CGPointMake([jsonBody[@"x"] doubleValue], [jsonBody[@"y"] doubleValue])]];
    }
    if (!phase.length || pts.count == 0) {
        return @{@"ok": @NO, @"error": @"Missing phase or touch coordinates"};
    }
    BOOL ok = [self sendLiveTouchPhase:phase points:pts];
    return @{@"ok": @(ok), @"driver": @"ios-re-agent", @"phase": phase, @"fingers": @(pts.count)};
}

// Engine 2: AccessibilityPhysicalInteraction AXPIFingerController (HIDVirtualEventService)
- (BOOL)_sendAXFingerPhase:(uint32_t)handType atPoint:(CGPoint)pt {
    if (![self _axFingerReady]) return NO;
    __block BOOL ok = NO;
    [self _runOnMainSync:^{
        @try {
            id fc = [self _ensureFingerControllerOnMain];
            if (!fc) return;
            SEL sel = NULL;
            if (handType == kAXHandTouchDown) {
                sel = NSSelectorFromString(@"performDownAtPoint:");
            } else if (handType == kAXHandTouchMove) {
                sel = NSSelectorFromString(@"performMoveToPoint:");
            } else {
                sel = NSSelectorFromString(@"performUpAtPoint:");
            }
            if ([fc respondsToSelector:sel]) {
                ((void (*)(id, SEL, CGPoint))objc_msgSend)(fc, sel, pt);
                ok = YES;
            }
        } @catch (NSException *ignored) {
            (void)ignored;
            ok = NO;
        }
    }];
    return ok;
}

// Engine 3: Direct IOHIDEvent with fixed parent/child coords, buttonMask, tipPressure, radii & CAWindowServer contextID
- (BOOL)_dispatchDirectHIDAtPoint:(CGPoint)pt normX:(double)nx normY:(double)ny touching:(BOOL)touching initialTs:(uint64_t)initialTs contextID:(uint32_t)contextID {
    if (!_hidClient || !_dispatchEvent || !_createDigitizer || !_createFinger || !_appendEvent) {
        return NO;
    }
    uint64_t ts = mach_absolute_time();
    uint32_t parentMask = kDigitizerMaskRange | kDigitizerMaskTouch | kDigitizerMaskPosition;
    IOHIDEventRef parent = _createDigitizer(
        kCFAllocatorDefault, ts, 3 /* Hand */, 99, 1,
        parentMask, touching ? 1u : 0u,
        0.0, 0.0, 0.0, 0.0, 0.0,
        touching ? true : false, touching ? true : false, 0);
    if (!parent) return NO;

    if (_setIntValue) {
        _setIntValue(parent, kDigitizerFieldDisplayIntegrated, 1);
        _setIntValue(parent, kDigitizerFieldBuiltIn, 1);
    }

    uint32_t fingerMask = touching
        ? (kDigitizerMaskRange | kDigitizerMaskTouch | kDigitizerMaskPosition | kDigitizerMaskIdentity)
        : (kDigitizerMaskRange | kDigitizerMaskTouch | kDigitizerMaskIdentity);
    IOHIDEventRef child = _createFinger(
        kCFAllocatorDefault, ts, 1, 3,
        fingerMask,
        nx, ny, 0.0, touching ? 1.0 : 0.0, 0.0,
        touching ? true : false, touching ? true : false, 0);
    if (!child) {
        CFRelease(parent);
        return NO;
    }
    if (_setIntValue) {
        _setIntValue(child, kDigitizerFieldDisplayIntegrated, 1);
    }
    if (_setFloatValue) {
        _setFloatValue(child, kDigitizerFieldMajorRadius, 0.04);
        _setFloatValue(child, kDigitizerFieldMinorRadius, 0.04);
    }
    _appendEvent(parent, child, 0);
    if (_setSenderID) {
        _setSenderID(parent, kAppleTouchSenderID);
    }
    if (_setDigitizerInfo) {
        (void)pt;
        _setDigitizerInfo(parent, contextID, 0, 0, NULL, (CFTimeInterval)initialTs, touching ? 1.0f : 0.0f);
    }
    _dispatchEvent(_hidClient, parent);
    CFRelease(child);
    CFRelease(parent);
    return YES;
}

- (NSString *)_resolveTouchEngine:(nullable NSString *)requested {
    NSString *req = requested.length ? [requested lowercaseString] : @"auto";
    if ([req isEqualToString:@"ax_server"] || [req isEqualToString:@"ax_finger"] || [req isEqualToString:@"hid"]) {
        return req;
    }
    if ([self _axBackboardReady]) return @"ax_server";
    if ([self _axFingerReady]) return @"ax_finger";
    return @"hid";
}

- (NSDictionary<NSString *, id> *)tapAtX:(CGFloat)x y:(CGFloat)y duration:(NSTimeInterval)duration engine:(nullable NSString *)engine {
    NSDictionary *metrics = [self _screenMetrics];
    double sw = MAX(1.0, [metrics[@"width"] doubleValue]);
    double sh = MAX(1.0, [metrics[@"height"] doubleValue]);
    double cx = MIN(MAX((double)x, 0.0), sw);
    double cy = MIN(MAX((double)y, 0.0), sh);
    double nx = cx / sw;
    double ny = cy / sh;
    NSTimeInterval hold = MIN(MAX(duration, 0.02), 10.0);
    CGPoint pt = CGPointMake(cx, cy);
    CGPoint normPt = CGPointMake(nx, ny);
    NSString *eng = [self _resolveTouchEngine:engine];

    __block BOOL ok = NO;
    dispatch_sync(_touchQueue, ^{
        if ([eng isEqualToString:@"ax_server"]) {
            ok = [self _sendAXTouchPhase:kAXHandTouchDown atNormalizedPoint:normPt];
            usleep((useconds_t)(hold * 1000000.0));
            ok = ok && [self _sendAXTouchPhase:kAXHandTouchUp atNormalizedPoint:normPt];
        } else if ([eng isEqualToString:@"ax_finger"]) {
            ok = [self _sendAXFingerPhase:kAXHandTouchDown atPoint:pt];
            usleep((useconds_t)(hold * 1000000.0));
            ok = ok && [self _sendAXFingerPhase:kAXHandTouchUp atPoint:pt];
        } else {
            uint64_t ts0 = mach_absolute_time();
            uint32_t ctx = [self _contextIdAtPoint:pt];
            ok = [self _dispatchDirectHIDAtPoint:pt normX:nx normY:ny touching:YES initialTs:ts0 contextID:ctx];
            usleep((useconds_t)(hold * 1000000.0));
            ok = ok && [self _dispatchDirectHIDAtPoint:pt normX:nx normY:ny touching:NO initialTs:ts0 contextID:ctx];
        }
    });

    if (!ok) {
        return @{@"ok": @NO, @"engine": eng, @"error": [NSString stringWithFormat:@"Touch engine %@ unavailable/failed", eng]};
    }
    return @{
        @"ok": @YES,
        @"driver": @"ios-re-agent",
        @"engine": eng,
        @"x": @(cx),
        @"y": @(cy),
        @"nx": @(nx),
        @"ny": @(ny),
        @"duration": @(hold),
    };
}

- (NSDictionary<NSString *, id> *)swipeFromX:(CGFloat)x1 y:(CGFloat)y1 toX:(CGFloat)x2 y:(CGFloat)y2 duration:(NSTimeInterval)duration steps:(NSInteger)steps engine:(nullable NSString *)engine {
    NSDictionary *metrics = [self _screenMetrics];
    double sw = MAX(1.0, [metrics[@"width"] doubleValue]);
    double sh = MAX(1.0, [metrics[@"height"] doubleValue]);
    double sx = MIN(MAX((double)x1, 0.0), sw);
    double sy = MIN(MAX((double)y1, 0.0), sh);
    double ex = MIN(MAX((double)x2, 0.0), sw);
    double ey = MIN(MAX((double)y2, 0.0), sh);

    NSInteger nSteps = MIN(MAX(steps, 4), 40);
    NSTimeInterval totalDur = MIN(MAX(duration, 0.08), 3.0);
    useconds_t stepUs = (useconds_t)((totalDur / (double)nSteps) * 1000000.0);
    NSString *eng = [self _resolveTouchEngine:engine];

    __block BOOL ok = NO;
    dispatch_sync(_touchQueue, ^{
        CGPoint pStart = CGPointMake(sx, sy);
        CGPoint pEnd = CGPointMake(ex, ey);
        if ([eng isEqualToString:@"ax_server"]) {
            ok = [self _sendAXTouchPhase:kAXHandTouchDown atNormalizedPoint:CGPointMake(sx / sw, sy / sh)];
            if (!ok) return;
            for (NSInteger i = 1; i <= nSteps; i++) {
                usleep(stepUs);
                double t = (double)i / (double)nSteps;
                double mx = sx + (ex - sx) * t;
                double my = sy + (ey - sy) * t;
                [self _sendAXTouchPhase:kAXHandTouchMove atNormalizedPoint:CGPointMake(mx / sw, my / sh)];
            }
            usleep(20000);
            ok = [self _sendAXTouchPhase:kAXHandTouchUp atNormalizedPoint:CGPointMake(ex / sw, ey / sh)];
        } else if ([eng isEqualToString:@"ax_finger"]) {
            ok = [self _sendAXFingerPhase:kAXHandTouchDown atPoint:pStart];
            if (!ok) return;
            for (NSInteger i = 1; i <= nSteps; i++) {
                usleep(stepUs);
                double t = (double)i / (double)nSteps;
                [self _sendAXFingerPhase:kAXHandTouchMove atPoint:CGPointMake(sx + (ex - sx) * t, sy + (ey - sy) * t)];
            }
            usleep(20000);
            ok = [self _sendAXFingerPhase:kAXHandTouchUp atPoint:pEnd];
        } else {
            uint64_t ts0 = mach_absolute_time();
            uint32_t ctx = [self _contextIdAtPoint:pStart];
            ok = [self _dispatchDirectHIDAtPoint:pStart normX:(sx / sw) normY:(sy / sh) touching:YES initialTs:ts0 contextID:ctx];
            if (!ok) return;
            for (NSInteger i = 1; i <= nSteps; i++) {
                usleep(stepUs);
                double t = (double)i / (double)nSteps;
                double mx = sx + (ex - sx) * t;
                double my = sy + (ey - sy) * t;
                [self _dispatchDirectHIDAtPoint:CGPointMake(mx, my) normX:(mx / sw) normY:(my / sh) touching:YES initialTs:ts0 contextID:ctx];
            }
            usleep(20000);
            ok = [self _dispatchDirectHIDAtPoint:pEnd normX:(ex / sw) normY:(ey / sh) touching:NO initialTs:ts0 contextID:ctx];
        }
    });

    if (!ok) {
        return @{@"ok": @NO, @"engine": eng, @"error": [NSString stringWithFormat:@"Swipe engine %@ unavailable/failed", eng]};
    }
    return @{
        @"ok": @YES,
        @"driver": @"ios-re-agent",
        @"engine": eng,
        @"from": @{@"x": @(sx), @"y": @(sy)},
        @"to": @{@"x": @(ex), @"y": @(ey)},
        @"steps": @(nSteps),
    };
}

- (BOOL)_sendAXButtonType:(uint32_t)btnType {
    if (!_axServerClass || !_axEventRepClass) return NO;
    @try {
        SEL srvSel = NSSelectorFromString(@"server");
        SEL btnSel = NSSelectorFromString(@"buttonRepresentationWithType:");
        if (![_axServerClass respondsToSelector:srvSel] || ![_axEventRepClass respondsToSelector:btnSel]) {
            return NO;
        }
        id server = ((id (*)(id, SEL))objc_msgSend)(_axServerClass, srvSel);
        id rep = ((id (*)(id, SEL, uint32_t))objc_msgSend)(_axEventRepClass, btnSel, btnType);
        if (!server || !rep) return NO;

        SEL flagsSel = NSSelectorFromString(@"additionalFlags");
        SEL setFlagsSel = NSSelectorFromString(@"setAdditionalFlags:");
        if ([rep respondsToSelector:flagsSel] && [rep respondsToSelector:setFlagsSel]) {
            uint64_t f = ((uint64_t (*)(id, SEL))objc_msgSend)(rep, flagsSel);
            ((void (*)(id, SEL, uint64_t))objc_msgSend)(rep, setFlagsSel, f | 0x4000ULL);
        }
        SEL postSysSel = NSSelectorFromString(@"postEvent:systemEvent:");
        SEL postTapSel = NSSelectorFromString(@"postEvent:afterNamedTap:includeTaps:");
        if ([server respondsToSelector:postTapSel]) {
            ((void (*)(id, SEL, id, id, id))objc_msgSend)(server, postTapSel, rep, nil, nil);
            return YES;
        }
        if ([server respondsToSelector:postSysSel]) {
            ((void (*)(id, SEL, id, BOOL))objc_msgSend)(server, postSysSel, rep, YES);
            return YES;
        }
    } @catch (NSException *ignored) {
        (void)ignored;
    }
    return NO;
}

- (BOOL)_triggerSpringBoardHomeDirect {
    __block BOOL ok = NO;
    [self _runOnMainSync:^{
        @try {
            UIApplication *app = [UIApplication sharedApplication];
            SEL simSel = NSSelectorFromString(@"_simulateHomeButtonPress");
            if ([app respondsToSelector:simSel]) {
                ((void (*)(id, SEL))objc_msgSend)(app, simSel);
                ok = YES;
                return;
            }
            Class uiCtrlCls = NSClassFromString(@"SBUIController");
            SEL sharedSel = NSSelectorFromString(@"sharedInstanceIfExists");
            SEL pressSel = NSSelectorFromString(@"handleHomeButtonSinglePressUp");
            if (uiCtrlCls && [uiCtrlCls respondsToSelector:sharedSel]) {
                id ctrl = ((id (*)(id, SEL))objc_msgSend)(uiCtrlCls, sharedSel);
                if (ctrl && [ctrl respondsToSelector:pressSel]) {
                    ((BOOL (*)(id, SEL))objc_msgSend)(ctrl, pressSel);
                    ok = YES;
                    return;
                }
            }
        } @catch (NSException *ignored) {
            (void)ignored;
            ok = NO;
        }
    }];
    return ok;
}

- (NSDictionary<NSString *, id> *)pressHardwareKey:(NSString *)keyName engine:(nullable NSString *)engine {
    NSString *low = [keyName lowercaseString];
    uint32_t axDown = 0;
    uint32_t hidUsage = 0;
    if ([low isEqualToString:@"home"]) {
        axDown = kAXButtonHomeDown;
        hidUsage = 0x40;
    } else if ([low isEqualToString:@"lock"] || [low isEqualToString:@"power"]) {
        axDown = kAXButtonLockDown;
        hidUsage = 0x30;
    } else if ([low isEqualToString:@"volume_up"]) {
        axDown = kAXButtonVolUpDown;
        hidUsage = 0xE9;
    } else if ([low isEqualToString:@"volume_down"]) {
        axDown = kAXButtonVolDownDown;
        hidUsage = 0xEA;
    } else {
        return @{@"ok": @NO, @"error": [NSString stringWithFormat:@"Unsupported key: %@", keyName]};
    }

    NSString *reqEng = engine.length ? [engine lowercaseString] : @"auto";

    if ([low isEqualToString:@"home"] && [reqEng isEqualToString:@"springboard"]) {
        if ([self _triggerSpringBoardHomeDirect]) {
            return @{@"ok": @YES, @"driver": @"ios-re-agent", @"engine": @"springboard", @"key": low};
        }
    }

    if (([reqEng isEqualToString:@"auto"] || [reqEng isEqualToString:@"ax_server"]) && axDown > 0 && _axServerClass && _axEventRepClass) {
        __block BOOL ok = NO;
        dispatch_sync(_touchQueue, ^{
            ok = [self _sendAXButtonType:axDown];
            usleep(60000);
            ok = ok && [self _sendAXButtonType:(axDown + 1)];
        });
        if (ok) {
            return @{@"ok": @YES, @"driver": @"ios-re-agent", @"engine": @"ax_server", @"key": low};
        }
    }

    if ([low isEqualToString:@"home"] && [reqEng isEqualToString:@"auto"]) {
        if ([self _triggerSpringBoardHomeDirect]) {
            return @{@"ok": @YES, @"driver": @"ios-re-agent", @"engine": @"springboard", @"key": low};
        }
    }

    if (_hidClient && _dispatchEvent && _createKeyboard) {
        dispatch_sync(_touchQueue, ^{
            uint64_t ts = mach_absolute_time();
            IOHIDEventRef down = self->_createKeyboard(kCFAllocatorDefault, ts, 0x0C, hidUsage, true, 0);
            if (down) {
                if (self->_setSenderID) self->_setSenderID(down, kAppleTouchSenderID);
                self->_dispatchEvent(self->_hidClient, down);
                CFRelease(down);
            }
            usleep(50000);
            IOHIDEventRef up = self->_createKeyboard(kCFAllocatorDefault, mach_absolute_time(), 0x0C, hidUsage, false, 0);
            if (up) {
                if (self->_setSenderID) self->_setSenderID(up, kAppleTouchSenderID);
                self->_dispatchEvent(self->_hidClient, up);
                CFRelease(up);
            }
        });
        return @{@"ok": @YES, @"driver": @"ios-re-agent", @"engine": @"hid", @"key": low};
    }

    return @{@"ok": @NO, @"error": @"No hardware key dispatch mechanism available"};
}

#pragma mark - Keyboard & Text Input (AXBackBoardServer HID Page 0x07 + UIPasteboard)

- (BOOL)_sendAXKeyCode:(uint16_t)hidCode down:(BOOL)isDown {
    if (![self _axKeyboardReady]) return NO;
    @try {
        id server = ((id (*)(id, SEL))objc_msgSend)(_axServerClass, NSSelectorFromString(@"server"));
        if (!server) return NO;
        SEL postSel = NSSelectorFromString(@"postEvent:systemEvent:");
        if (![server respondsToSelector:postSel]) return NO;

        uint32_t evType = isDown ? kAXEventTypeKeyDown : kAXEventTypeKeyUp;
        id rep = ((id (*)(id, SEL, uint32_t))objc_msgSend)(_axEventRepClass, NSSelectorFromString(@"keyRepresentationWithType:"), evType);
        if (!rep) return NO;

        id ki = ((id (*)(id, SEL))objc_msgSend)(rep, NSSelectorFromString(@"keyInfo"));
        if (!ki) return NO;

        ((void (*)(id, SEL, unsigned int))objc_msgSend)(ki, NSSelectorFromString(@"setUsagePage:"), kHIDUsagePageKbd);
        ((void (*)(id, SEL, unsigned short))objc_msgSend)(ki, NSSelectorFromString(@"setKeyCode:"), hidCode);
        ((void (*)(id, SEL, BOOL))objc_msgSend)(ki, NSSelectorFromString(@"setKeyDown:"), isDown);
        SEL transSel = NSSelectorFromString(@"translateKeycode");
        if ([ki respondsToSelector:transSel]) {
            ((void (*)(id, SEL))objc_msgSend)(ki, transSel);
        }
        ((void (*)(id, SEL, id, BOOL))objc_msgSend)(server, postSel, rep, YES);
        return YES;
    } @catch (NSException *ignored) {
        (void)ignored;
        return NO;
    }
}

- (BOOL)_sendHIDKeyChordOnQueue:(uint16_t)hidCode modCodes:(NSArray<NSNumber *> *)modCodes {
    BOOL ok = YES;
    for (NSNumber *m in modCodes) {
        ok = ok && [self _sendAXKeyCode:(uint16_t)m.unsignedShortValue down:YES];
        usleep(12000);
    }
    ok = ok && [self _sendAXKeyCode:hidCode down:YES];
    usleep(18000);
    ok = ok && [self _sendAXKeyCode:hidCode down:NO];
    for (NSInteger i = (NSInteger)modCodes.count - 1; i >= 0; i--) {
        usleep(12000);
        [self _sendAXKeyCode:(uint16_t)modCodes[(NSUInteger)i].unsignedShortValue down:NO];
    }
    return ok;
}

static BOOL mapAsciiToHID(unichar ch, uint16_t *outCode, BOOL *outShift) {
    *outShift = NO;
    if (ch >= 'a' && ch <= 'z') { *outCode = (uint16_t)(0x04 + (ch - 'a')); return YES; }
    if (ch >= 'A' && ch <= 'Z') { *outCode = (uint16_t)(0x04 + (ch - 'A')); *outShift = YES; return YES; }
    if (ch >= '1' && ch <= '9') { *outCode = (uint16_t)(0x1E + (ch - '1')); return YES; }
    if (ch == '0') { *outCode = 0x27; return YES; }
    switch (ch) {
        case '\n': case '\r': *outCode = 0x28; return YES;
        case '\b': *outCode = 0x2A; return YES;
        case '\t': *outCode = 0x2B; return YES;
        case ' ':  *outCode = 0x2C; return YES;
        case '-':  *outCode = 0x2D; return YES;
        case '_':  *outCode = 0x2D; *outShift = YES; return YES;
        case '=':  *outCode = 0x2E; return YES;
        case '+':  *outCode = 0x2E; *outShift = YES; return YES;
        case '[':  *outCode = 0x2F; return YES;
        case '{':  *outCode = 0x2F; *outShift = YES; return YES;
        case ']':  *outCode = 0x30; return YES;
        case '}':  *outCode = 0x30; *outShift = YES; return YES;
        case '\\': *outCode = 0x31; return YES;
        case '|':  *outCode = 0x31; *outShift = YES; return YES;
        case ';':  *outCode = 0x33; return YES;
        case ':':  *outCode = 0x33; *outShift = YES; return YES;
        case '\'': *outCode = 0x34; return YES;
        case '"':  *outCode = 0x34; *outShift = YES; return YES;
        case '`':  *outCode = 0x35; return YES;
        case '~':  *outCode = 0x35; *outShift = YES; return YES;
        case ',':  *outCode = 0x36; return YES;
        case '<':  *outCode = 0x36; *outShift = YES; return YES;
        case '.':  *outCode = 0x37; return YES;
        case '>':  *outCode = 0x37; *outShift = YES; return YES;
        case '/':  *outCode = 0x38; return YES;
        case '?':  *outCode = 0x38; *outShift = YES; return YES;
        case '!':  *outCode = 0x1E; *outShift = YES; return YES;
        case '@':  *outCode = 0x1F; *outShift = YES; return YES;
        case '#':  *outCode = 0x20; *outShift = YES; return YES;
        case '$':  *outCode = 0x21; *outShift = YES; return YES;
        case '%':  *outCode = 0x22; *outShift = YES; return YES;
        case '^':  *outCode = 0x23; *outShift = YES; return YES;
        case '&':  *outCode = 0x24; *outShift = YES; return YES;
        case '*':  *outCode = 0x25; *outShift = YES; return YES;
        case '(':  *outCode = 0x26; *outShift = YES; return YES;
        case ')':  *outCode = 0x27; *outShift = YES; return YES;
        default: return NO;
    }
}

static uint16_t mapKeyNameToHID(NSString *name, BOOL *outShift) {
    *outShift = NO;
    if (name.length == 1) {
        uint16_t code = 0;
        if (mapAsciiToHID([name characterAtIndex:0], &code, outShift)) return code;
    }
    NSString *low = [name lowercaseString];
    if ([low isEqualToString:@"enter"] || [low isEqualToString:@"return"]) return 0x28;
    if ([low isEqualToString:@"esc"] || [low isEqualToString:@"escape"]) return 0x29;
    if ([low isEqualToString:@"backspace"] || [low isEqualToString:@"delete_backward"]) return 0x2A;
    if ([low isEqualToString:@"tab"]) return 0x2B;
    if ([low isEqualToString:@"space"]) return 0x2C;
    if ([low isEqualToString:@"delete"] || [low isEqualToString:@"forward_delete"]) return 0x4C;
    if ([low isEqualToString:@"right"] || [low isEqualToString:@"arrowright"]) return 0x4F;
    if ([low isEqualToString:@"left"] || [low isEqualToString:@"arrowleft"]) return 0x50;
    if ([low isEqualToString:@"down"] || [low isEqualToString:@"arrowdown"]) return 0x51;
    if ([low isEqualToString:@"up"] || [low isEqualToString:@"arrowup"]) return 0x52;
    if ([low isEqualToString:@"home_key"]) return 0x4A;
    if ([low isEqualToString:@"end"]) return 0x4D;
    return 0;
}

- (NSDictionary<NSString *, id> *)sendKeyName:(nullable NSString *)keyName
                                      hidCode:(NSInteger)hidCode
                                    modifiers:(nullable NSArray<NSString *> *)modifiers {
    if (![self _axKeyboardReady]) {
        return @{@"ok": @NO, @"error": @"AXBackBoardServer keyboard injection unavailable"};
    }
    uint16_t code = (hidCode > 0 && hidCode <= 0xFF) ? (uint16_t)hidCode : 0;
    BOOL autoShift = NO;
    if (code == 0 && keyName.length > 0) {
        code = mapKeyNameToHID(keyName, &autoShift);
    }
    if (code == 0) {
        return @{@"ok": @NO, @"error": [NSString stringWithFormat:@"Unknown key: %@", keyName ?: @""]};
    }

    NSMutableArray<NSNumber *> *modCodes = [NSMutableArray array];
    BOOL hasShift = NO;
    for (id rawMod in modifiers) {
        if (![rawMod isKindOfClass:[NSString class]]) continue;
        NSString *m = [(NSString *)rawMod lowercaseString];
        if ([m isEqualToString:@"shift"]) { [modCodes addObject:@(kHIDKeyLeftShift)]; hasShift = YES; }
        else if ([m isEqualToString:@"cmd"] || [m isEqualToString:@"command"] || [m isEqualToString:@"meta"] || [m isEqualToString:@"gui"]) { [modCodes addObject:@(kHIDKeyLeftGUI)]; }
        else if ([m isEqualToString:@"ctrl"] || [m isEqualToString:@"control"]) { [modCodes addObject:@(kHIDKeyLeftCtrl)]; }
        else if ([m isEqualToString:@"alt"] || [m isEqualToString:@"option"]) { [modCodes addObject:@(kHIDKeyLeftAlt)]; }
    }
    if (autoShift && !hasShift) {
        [modCodes addObject:@(kHIDKeyLeftShift)];
    }

    __block BOOL ok = NO;
    dispatch_sync(_touchQueue, ^{
        ok = [self _sendHIDKeyChordOnQueue:code modCodes:modCodes];
    });
    return @{@"ok": @(ok), @"driver": @"ios-re-agent", @"code": @(code), @"modifiers": modifiers ?: @[]};
}

- (NSDictionary<NSString *, id> *)typeText:(NSString *)text method:(nullable NSString *)method submit:(BOOL)submit {
    if (![self _axKeyboardReady]) {
        return @{@"ok": @NO, @"error": @"AXBackBoardServer keyboard injection unavailable"};
    }
    if (!text) text = @"";
    NSString *mode = method.length ? [method lowercaseString] : @"auto";

    // Check if every character maps cleanly to US-QWERTY HID keycodes.
    BOOL allAsciiHID = (text.length > 0 && text.length <= 64);
    if (allAsciiHID) {
        for (NSUInteger i = 0; i < text.length; i++) {
            uint16_t c = 0; BOOL sh = NO;
            if (!mapAsciiToHID([text characterAtIndex:i], &c, &sh)) {
                allAsciiHID = NO;
                break;
            }
        }
    }

    BOOL useHID = [mode isEqualToString:@"hid"] || ([mode isEqualToString:@"auto"] && allAsciiHID);
    __block BOOL ok = YES;
    NSString *usedMethod = useHID ? @"hid" : @"paste";

    if (useHID) {
        dispatch_sync(_touchQueue, ^{
            for (NSUInteger i = 0; i < text.length; i++) {
                uint16_t c = 0; BOOL sh = NO;
                if (mapAsciiToHID([text characterAtIndex:i], &c, &sh)) {
                    NSArray<NSNumber *> *mods = sh ? @[@(kHIDKeyLeftShift)] : @[];
                    ok = ok && [self _sendHIDKeyChordOnQueue:c modCodes:mods];
                    usleep(12000);
                }
            }
            if (submit) {
                usleep(20000);
                ok = ok && [self _sendHIDKeyChordOnQueue:0x28 modCodes:@[]];
            }
        });
    } else {
        if (text.length > 0) {
            [self _runOnMainSync:^{
                [UIPasteboard generalPasteboard].string = text;
            }];
            dispatch_sync(_touchQueue, ^{
                usleep(35000);
                // Cmd+V pastes Unicode/Chinese text into any focused iOS input field.
                ok = [self _sendHIDKeyChordOnQueue:0x19 modCodes:@[@(kHIDKeyLeftGUI)]];
                if (submit) {
                    usleep(45000);
                    ok = ok && [self _sendHIDKeyChordOnQueue:0x28 modCodes:@[]];
                }
            });
        } else if (submit) {
            dispatch_sync(_touchQueue, ^{
                ok = [self _sendHIDKeyChordOnQueue:0x28 modCodes:@[]];
            });
        }
    }

    return @{
        @"ok": @(ok),
        @"driver": @"ios-re-agent",
        @"method": usedMethod,
        @"length": @(text.length),
        @"submit": @(submit),
    };
}

- (NSDictionary<NSString *, id> *)launchBundleId:(NSString *)bundleId {
    if (bundleId.length == 0) {
        return @{@"ok": @NO, @"error": @"bundle_id cannot be empty"};
    }
    if (_sbsLaunch) {
        int rc = _sbsLaunch((__bridge CFStringRef)bundleId, false);
        if (rc == 0) {
            return @{@"ok": @YES, @"driver": @"ios-re-agent", @"bundle_id": bundleId, @"method": @"SBSLaunchApplicationWithIdentifier"};
        }
    }
    Class wsCls = NSClassFromString(@"LSApplicationWorkspace");
    if (wsCls) {
        SEL defSel = NSSelectorFromString(@"defaultWorkspace");
        SEL openSel = NSSelectorFromString(@"openApplicationWithBundleID:");
        if ([wsCls respondsToSelector:defSel]) {
            id ws = ((id (*)(id, SEL))objc_msgSend)(wsCls, defSel);
            if (ws && [ws respondsToSelector:openSel]) {
                BOOL ok = ((BOOL (*)(id, SEL, id))objc_msgSend)(ws, openSel, bundleId);
                return @{@"ok": @(ok), @"driver": @"ios-re-agent", @"bundle_id": bundleId, @"method": @"LSApplicationWorkspace"};
            }
        }
    }
    return @{@"ok": @NO, @"error": @"Unable to launch application"};
}

- (NSDictionary<NSString *, id> *)terminateBundleId:(NSString *)bundleId {
    if (bundleId.length == 0) {
        return @{@"ok": @NO, @"error": @"bundle_id cannot be empty"};
    }
    if (_bksTerminate) {
        _bksTerminate((__bridge CFStringRef)bundleId, 1, false, CFSTR("Terminated by ios-re-agent"));
        return @{@"ok": @YES, @"driver": @"ios-re-agent", @"bundle_id": bundleId};
    }
    return @{@"ok": @NO, @"error": @"BKSTerminateApplication symbol unavailable"};
}

@end
