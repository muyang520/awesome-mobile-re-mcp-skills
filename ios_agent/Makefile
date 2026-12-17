TARGET := iphone:clang:16.5:14.0
INSTALL_TARGET_PROCESSES = SpringBoard

ifeq ($(THEOS_PACKAGE_SCHEME),roothide)
  ARCHS = arm64e arm64
  JB_SCHEME_NAME = roothide
else ifeq ($(THEOS_PACKAGE_SCHEME),rootless)
  ARCHS = arm64 arm64e
  JB_SCHEME_NAME = rootless
else
  ARCHS = arm64 arm64e
  JB_SCHEME_NAME = rootful
endif

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = IosReAgent

IosReAgent_FILES = Tweak.x IosReTouchEngine.m IosReVideoStreamer.m IosReHttpServer.m
IosReAgent_CFLAGS = -fobjc-arc -O2 -Wall -Wextra -Wno-unused-parameter -DIOS_RE_JB_SCHEME=\"$(JB_SCHEME_NAME)\"
IosReAgent_FRAMEWORKS = UIKit Foundation CoreGraphics CoreFoundation VideoToolbox CoreMedia CoreVideo IOSurface QuartzCore
IosReAgent_LDFLAGS = -Wl,-dead_strip

include $(THEOS_MAKE_PATH)/tweak.mk
