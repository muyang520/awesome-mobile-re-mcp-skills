#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface IosReHttpServer : NSObject

+ (instancetype)sharedServer;
- (BOOL)startOnLoopbackPort:(uint16_t)port;
- (NSDictionary<NSString *, id> *)wifiStatusInfo;
- (void)stop;

@end

NS_ASSUME_NONNULL_END
