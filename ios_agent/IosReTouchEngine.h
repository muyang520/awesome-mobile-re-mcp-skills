#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface IosReTouchEngine : NSObject

+ (instancetype)sharedEngine;

- (NSDictionary<NSString *, id> *)healthInfo;
- (NSDictionary<NSString *, id> *)frontmostInfo;
- (uint8_t)cachedRotationCode;
- (void)refreshOrientationAsync;
- (NSDictionary<NSString *, id> *)getClipboardText;
- (NSDictionary<NSString *, id> *)setClipboardText:(NSString *)text;
- (NSDictionary<NSString *, id> *)wakeScreen;
- (nullable NSData *)captureScreenshotPNG:(BOOL)asJPEG quality:(CGFloat)quality error:(NSString * _Nullable * _Nullable)outError;
- (nullable NSData *)captureScreenshotPNG:(BOOL)asJPEG quality:(CGFloat)quality scale:(CGFloat)scale error:(NSString * _Nullable * _Nullable)outError;
- (NSDictionary<NSString *, id> *)tapAtX:(CGFloat)x y:(CGFloat)y duration:(NSTimeInterval)duration engine:(nullable NSString *)engine;
- (NSDictionary<NSString *, id> *)swipeFromX:(CGFloat)x1 y:(CGFloat)y1 toX:(CGFloat)x2 y:(CGFloat)y2 duration:(NSTimeInterval)duration steps:(NSInteger)steps engine:(nullable NSString *)engine;
- (BOOL)sendLiveTouchPhase:(NSString *)phase points:(NSArray<NSValue *> *)points;
- (NSDictionary<NSString *, id> *)handleTouchJSON:(NSDictionary *)jsonBody;
- (NSDictionary<NSString *, id> *)pressHardwareKey:(NSString *)keyName engine:(nullable NSString *)engine;
- (NSDictionary<NSString *, id> *)sendKeyName:(nullable NSString *)keyName hidCode:(NSInteger)hidCode modifiers:(nullable NSArray<NSString *> *)modifiers;
- (NSDictionary<NSString *, id> *)typeText:(NSString *)text method:(nullable NSString *)method submit:(BOOL)submit;
- (NSDictionary<NSString *, id> *)launchBundleId:(NSString *)bundleId;
- (NSDictionary<NSString *, id> *)terminateBundleId:(NSString *)bundleId;

@end

NS_ASSUME_NONNULL_END
