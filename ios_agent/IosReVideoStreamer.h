#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>

NS_ASSUME_NONNULL_BEGIN

@interface IosReVideoStreamer : NSObject

+ (instancetype)sharedStreamer;

- (BOOL)renderServerAvailable;
- (BOOL)videoToolboxAvailable;

/// Stream hardware-encoded Annex-B H.264 frames over an accepted socket fd.
/// Sends HTTP 200 header, then either framed packets (rawAnnexB=NO) or raw Annex-B bytes (rawAnnexB=YES).
/// Blocks until the client disconnects or an unrecoverable error occurs; caller closes fd.
- (void)streamH264ToFd:(int)fd
                   fps:(NSInteger)fps
              maxWidth:(NSInteger)maxWidth
               bitrate:(NSInteger)bitrate
             rawAnnexB:(BOOL)rawAnnexB;

/// Stream multipart/x-mixed-replace MJPEG frames over an accepted socket fd (universal fallback).
- (void)streamMJPEGToFd:(int)fd
                    fps:(NSInteger)fps
                  scale:(CGFloat)scale
                quality:(CGFloat)quality;

@end

NS_ASSUME_NONNULL_END
