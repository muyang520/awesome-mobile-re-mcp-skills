#import "IosReHttpServer.h"
#import "IosReTouchEngine.h"
#import "IosReVideoStreamer.h"

#import <arpa/inet.h>
#import <errno.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <netinet/in.h>
#import <netinet/tcp.h>
#import <stdlib.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <unistd.h>

static const size_t kMaxRequestBytes = 65536;
static NSString * const kPrefsPath = @"/var/mobile/Library/Preferences/com.muyang.iosreagent.plist";

static BOOL isPrivateIPv4HostOrder(uint32_t ip) {
    uint8_t a = (ip >> 24) & 0xFF;
    uint8_t b = (ip >> 16) & 0xFF;
    if (a == 127) return YES;
    if (a == 10) return YES;
    if (a == 192 && b == 168) return YES;
    if (a == 172 && (b >= 16 && b <= 31)) return YES;
    if (a == 169 && b == 254) return YES;
    if (a == 100 && (b >= 64 && b <= 127)) return YES;
    return NO;
}

static NSString * _Nullable detectWiFiIPv4Address(struct in_addr *outAddr) {
    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0 || !ifaddr) return nil;
    NSString *found = nil;
    struct in_addr bestAddr;
    memset(&bestAddr, 0, sizeof(bestAddr));

    // Prefer Wi-Fi primary interface en0; accept en1/en2 fallback if needed.
    for (int pass = 0; pass < 2 && !found; pass++) {
        for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
            if ((ifa->ifa_flags & IFF_UP) == 0 || (ifa->ifa_flags & IFF_LOOPBACK) != 0) continue;
            if (!ifa->ifa_name) continue;
            BOOL match = (pass == 0)
                ? (strcmp(ifa->ifa_name, "en0") == 0)
                : (strncmp(ifa->ifa_name, "en", 2) == 0);
            if (!match) continue;
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            uint32_t hostIP = ntohl(sin->sin_addr.s_addr);
            if (!isPrivateIPv4HostOrder(hostIP)) continue;
            char ipBuf[INET_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf))) {
                found = [NSString stringWithUTF8String:ipBuf];
                bestAddr = sin->sin_addr;
                break;
            }
        }
    }
    freeifaddrs(ifaddr);
    if (found && outAddr) *outAddr = bestAddr;
    return found;
}

static NSString *generateRandomHexToken(void) {
    uint8_t raw[12];
    arc4random_buf(raw, sizeof(raw));
    NSMutableString *hex = [NSMutableString stringWithCapacity:24];
    for (size_t i = 0; i < sizeof(raw); i++) {
        [hex appendFormat:@"%02x", raw[i]];
    }
    return [hex copy];
}

static BOOL constantTimeEquals(NSString * _Nullable a, NSString * _Nullable b) {
    if (!a.length || !b.length) return NO;
    NSData *da = [a dataUsingEncoding:NSUTF8StringEncoding];
    NSData *db = [b dataUsingEncoding:NSUTF8StringEncoding];
    if (!da || !db || da.length != db.length || da.length == 0) return NO;
    const uint8_t *pa = (const uint8_t *)da.bytes;
    const uint8_t *pb = (const uint8_t *)db.bytes;
    uint8_t diff = 0;
    for (NSUInteger i = 0; i < da.length; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0;
}

static NSDictionary<NSString *, NSString *> *parseQueryParams(NSString *fullPath) {
    NSRange q = [fullPath rangeOfString:@"?"];
    if (q.location == NSNotFound || q.location + 1 >= fullPath.length) return @{};
    NSString *qs = [fullPath substringFromIndex:q.location + 1];
    NSMutableDictionary<NSString *, NSString *> *out = [NSMutableDictionary dictionary];
    for (NSString *pair in [qs componentsSeparatedByString:@"&"]) {
        NSRange eq = [pair rangeOfString:@"="];
        if (eq.location == NSNotFound) continue;
        NSString *k = [[pair substringToIndex:eq.location] lowercaseString];
        NSString *v = [pair substringFromIndex:eq.location + 1];
        if (k.length > 0) out[k] = v;
    }
    return out;
}

@interface IosReHttpServer () {
    uint16_t _port;
    int _listenFd;
    int _wifiListenFd;
    dispatch_queue_t _acceptQueue;
    dispatch_queue_t _workerQueue;
    dispatch_source_t _acceptSource;
    dispatch_source_t _wifiAcceptSource;
    dispatch_source_t _wifiWatchTimer;
    BOOL _wifiEnabled;
    BOOL _wifiAuthRequired;
    NSString *_wifiToken;
    NSString *_boundWiFiIP;
    NSNetService *_bonjourService;
}
@end

@implementation IosReHttpServer

+ (instancetype)sharedServer {
    static IosReHttpServer *srv = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        srv = [[IosReHttpServer alloc] init];
    });
    return srv;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _port = 8099;
        _listenFd = -1;
        _wifiListenFd = -1;
        _acceptQueue = dispatch_queue_create("com.muyang.iosreagent.accept", DISPATCH_QUEUE_SERIAL);
        _workerQueue = dispatch_queue_create("com.muyang.iosreagent.worker", DISPATCH_QUEUE_CONCURRENT);
        _wifiEnabled = YES;
        _wifiAuthRequired = NO;
        _wifiToken = @"";
        _boundWiFiIP = @"";
    }
    return self;
}

#pragma mark - Wi-Fi Preferences & Specific-Interface Listener (never wildcard)

- (void)_loadWiFiPrefsLocked {
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:kPrefsPath];
    if (![d isKindOfClass:[NSDictionary class]]) {
        _wifiEnabled = YES;
        _wifiAuthRequired = NO;
        return;
    }
    _wifiEnabled = (d[@"wifi_enabled"] != nil) ? [d[@"wifi_enabled"] boolValue] : YES;
    _wifiAuthRequired = (d[@"wifi_auth_required"] != nil) ? [d[@"wifi_auth_required"] boolValue] : NO;
    NSString *tok = [d[@"wifi_token"] isKindOfClass:[NSString class]] ? d[@"wifi_token"] : @"";
    if (tok.length >= 16) {
        _wifiToken = [tok copy];
    } else if (_wifiEnabled && _wifiAuthRequired) {
        _wifiToken = generateRandomHexToken();
        [self _saveWiFiPrefsLocked];
    }
}

- (void)_saveWiFiPrefsLocked {
    NSDictionary *d = @{
        @"wifi_enabled": @(_wifiEnabled),
        @"wifi_auth_required": @(_wifiAuthRequired),
        @"wifi_token": _wifiToken ?: @"",
    };
    [d writeToFile:kPrefsPath atomically:YES];
    chmod(kPrefsPath.fileSystemRepresentation, 0600);
}

- (void)_stopBonjourLocked {
    if (_bonjourService) {
        NSNetService *svc = _bonjourService;
        _bonjourService = nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            [svc stop];
        });
    }
}

- (void)_publishBonjourLockedForIP:(NSString *)ip {
    [self _stopBonjourLocked];
    if (!ip.length) return;
    NSDictionary *health = [[IosReTouchEngine sharedEngine] healthInfo];
    NSString *devName = [health[@"device_name"] isKindOfClass:[NSString class]] ? health[@"device_name"] : @"iPhone";
    NSString *model = [health[@"model_identifier"] isKindOfClass:[NSString class]] ? health[@"model_identifier"] : @"iPhone";
    NSString *iosVer = [health[@"ios_version"] isKindOfClass:[NSString class]] ? health[@"ios_version"] : @"";
    NSString *jb = [health[@"jb_scheme"] isKindOfClass:[NSString class]] ? health[@"jb_scheme"] : @"";
    NSString *ver = [health[@"version"] isKindOfClass:[NSString class]] ? health[@"version"] : @"1.3.0";
    // Publish ONLY non-secret discovery metadata (NEVER broadcast wifi_token!).
    NSDictionary<NSString *, NSData *> *txt = @{
        @"ip": [ip dataUsingEncoding:NSUTF8StringEncoding],
        @"model": [model dataUsingEncoding:NSUTF8StringEncoding],
        @"ios": [iosVer dataUsingEncoding:NSUTF8StringEncoding],
        @"jb": [jb dataUsingEncoding:NSUTF8StringEncoding],
        @"ver": [ver dataUsingEncoding:NSUTF8StringEncoding],
    };
    NSData *txtData = [NSNetService dataFromTXTRecordDictionary:txt];
    uint16_t port = _port;
    NSNetService *svc = [[NSNetService alloc] initWithDomain:@"local." type:@"_iosreagent._tcp." name:devName port:(int)port];
    [svc setTXTRecordData:txtData];
    _bonjourService = svc;
    dispatch_async(dispatch_get_main_queue(), ^{
        [svc publish];
    });
}

- (void)_stopWiFiListenerLocked {
    [self _stopBonjourLocked];
    if (_wifiAcceptSource) {
        dispatch_source_cancel(_wifiAcceptSource);
        _wifiAcceptSource = nil;
    }
    if (_wifiListenFd >= 0) {
        close(_wifiListenFd);
        _wifiListenFd = -1;
    }
    _boundWiFiIP = @"";
}

- (BOOL)_ensureWiFiListenerLocked {
    if (!_wifiEnabled || (_wifiAuthRequired && _wifiToken.length < 16)) {
        [self _stopWiFiListenerLocked];
        return NO;
    }
    struct in_addr wifiAddr;
    NSString *curIP = detectWiFiIPv4Address(&wifiAddr);
    if (!curIP.length) {
        [self _stopWiFiListenerLocked];
        return NO;
    }
    if (_wifiListenFd >= 0 && [_boundWiFiIP isEqualToString:curIP]) {
        return YES;
    }

    [self _stopWiFiListenerLocked];

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return NO;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    // Bind strictly to the detected private Wi-Fi en0 IPv4 address (never wildcard).
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(_port);
    addr.sin_addr = wifiAddr;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 16) != 0) {
        close(fd);
        return NO;
    }

    _wifiListenFd = fd;
    _boundWiFiIP = [curIP copy];
    _wifiAcceptSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, _acceptQueue);
    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(_wifiAcceptSource, ^{
        __strong typeof(self) s = weakSelf;
        if (!s || s->_wifiListenFd < 0) return;
        struct sockaddr_in cli;
        socklen_t cliLen = sizeof(cli);
        int clientFd = accept(s->_wifiListenFd, (struct sockaddr *)&cli, &cliLen);
        if (clientFd >= 0) {
            uint32_t peerHostIP = ntohl(cli.sin_addr.s_addr);
            if (!isPrivateIPv4HostOrder(peerHostIP)) {
                close(clientFd);
                return;
            }
            dispatch_async(s->_workerQueue, ^{
                @autoreleasepool {
                    [s _handleClientFd:clientFd isWiFi:YES];
                }
            });
        }
    });
    dispatch_resume(_wifiAcceptSource);
    [self _publishBonjourLockedForIP:_boundWiFiIP];
    NSLog(@"[IosReAgent] Wi-Fi LAN listener active on %@:%u (%@)",
          _boundWiFiIP, _port, _wifiAuthRequired ? @"token auth required" : @"open on private LAN");
    return YES;
}

- (void)_startWiFiWatchTimerLocked {
    if (_wifiWatchTimer) return;
    _wifiWatchTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, _acceptQueue);
    dispatch_source_set_timer(_wifiWatchTimer, dispatch_time(DISPATCH_TIME_NOW, 8 * NSEC_PER_SEC), 8 * NSEC_PER_SEC, 2 * NSEC_PER_SEC);
    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(_wifiWatchTimer, ^{
        __strong typeof(self) s = weakSelf;
        if (!s) return;
        @synchronized (s) {
            if (s->_wifiEnabled) {
                [s _ensureWiFiListenerLocked];
            }
        }
    });
    dispatch_resume(_wifiWatchTimer);
}

- (void)_stopWiFiWatchTimerLocked {
    if (_wifiWatchTimer) {
        dispatch_source_cancel(_wifiWatchTimer);
        _wifiWatchTimer = nil;
    }
}

- (NSDictionary<NSString *, id> *)wifiStatusInfo {
    @synchronized (self) {
        NSString *curIP = _boundWiFiIP.length ? _boundWiFiIP : (detectWiFiIPv4Address(NULL) ?: @"");
        return @{
            @"wifi_enabled": @(_wifiEnabled),
            @"wifi_auth_required": @(_wifiAuthRequired),
            @"wifi_listening": @(_wifiListenFd >= 0),
            @"wifi_ip": curIP,
            @"wifi_port": @(_port),
        };
    }
}

- (BOOL)startOnLoopbackPort:(uint16_t)port {
    @synchronized (self) {
        if (_listenFd >= 0) return YES;
        _port = port;

        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return NO;

        int yes = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        // Primary control channel: loopback (127.0.0.1) reachable via USB iproxy tunnel.
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 16) != 0) {
            close(fd);
            return NO;
        }

        _listenFd = fd;
        _acceptSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, _acceptQueue);
        __weak typeof(self) weakSelf = self;
        dispatch_source_set_event_handler(_acceptSource, ^{
            __strong typeof(self) strongSelf = weakSelf;
            if (!strongSelf || strongSelf->_listenFd < 0) return;
            struct sockaddr_in cli;
            socklen_t cliLen = sizeof(cli);
            int clientFd = accept(strongSelf->_listenFd, (struct sockaddr *)&cli, &cliLen);
            if (clientFd >= 0) {
                dispatch_async(strongSelf->_workerQueue, ^{
                    @autoreleasepool {
                        [strongSelf _handleClientFd:clientFd isWiFi:NO];
                    }
                });
            }
        });
        dispatch_resume(_acceptSource);
        NSLog(@"[IosReAgent] Listening on 127.0.0.1:%u", port);

        [self _loadWiFiPrefsLocked];
        if (_wifiEnabled) {
            [self _ensureWiFiListenerLocked];
            [self _startWiFiWatchTimerLocked];
        }
        return YES;
    }
}

- (void)stop {
    @synchronized (self) {
        [self _stopWiFiWatchTimerLocked];
        [self _stopWiFiListenerLocked];
        if (_acceptSource) {
            dispatch_source_cancel(_acceptSource);
            _acceptSource = nil;
        }
        if (_listenFd >= 0) {
            close(_listenFd);
            _listenFd = -1;
        }
    }
}

#pragma mark - HTTP Response Helpers

- (void)_sendResponseToFd:(int)fd status:(int)status statusText:(NSString *)statusText contentType:(NSString *)contentType body:(NSData *)body {
    NSString *header = [NSString stringWithFormat:
        @"HTTP/1.1 %d %@\r\n"
        @"Content-Type: %@\r\n"
        @"Content-Length: %lu\r\n"
        @"Connection: close\r\n\r\n",
        status, statusText, contentType, (unsigned long)body.length];
    NSData *hdrData = [header dataUsingEncoding:NSUTF8StringEncoding];
    NSMutableData *wire = [NSMutableData dataWithCapacity:hdrData.length + body.length];
    [wire appendData:hdrData];
    [wire appendData:body];

    const uint8_t *bytes = wire.bytes;
    size_t remaining = wire.length;
    size_t offset = 0;
    while (remaining > 0) {
        ssize_t n = send(fd, bytes + offset, remaining, 0);
        if (n <= 0) break;
        offset += (size_t)n;
        remaining -= (size_t)n;
    }
}

- (void)_sendJSONToFd:(int)fd status:(int)status object:(NSDictionary *)obj {
    NSError *err = nil;
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:obj options:0 error:&err];
    if (!jsonData) {
        jsonData = [@"{\"ok\":false,\"error\":\"json serialization failed\"}" dataUsingEncoding:NSUTF8StringEncoding];
    }
    NSString *stText = @"OK";
    if (status == 400) stText = @"Bad Request";
    else if (status == 401) stText = @"Unauthorized";
    else if (status == 403) stText = @"Forbidden";
    else if (status == 404) stText = @"Not Found";
    else if (status >= 500) stText = @"Internal Server Error";
    [self _sendResponseToFd:fd status:status statusText:stText contentType:@"application/json; charset=utf-8" body:jsonData];
}

#pragma mark - Request Handling

- (void)_handleClientFd:(int)fd isWiFi:(BOOL)isWiFi {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    NSMutableData *buf = [NSMutableData data];
    uint8_t chunk[4096];
    NSRange headerEnd = NSMakeRange(NSNotFound, 0);
    NSData *sep = [@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];
    NSInteger contentLength = 0;

    while (buf.length < kMaxRequestBytes) {
        ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n <= 0) break;
        [buf appendBytes:chunk length:(NSUInteger)n];
        if (headerEnd.location == NSNotFound) {
            headerEnd = [buf rangeOfData:sep options:0 range:NSMakeRange(0, buf.length)];
            if (headerEnd.location != NSNotFound) {
                NSString *hdrStr = [[NSString alloc] initWithBytes:buf.bytes length:headerEnd.location encoding:NSUTF8StringEncoding];
                for (NSString *line in [hdrStr componentsSeparatedByString:@"\r\n"]) {
                    if ([[line lowercaseString] hasPrefix:@"content-length:"]) {
                        NSInteger parsedLen = [[[line substringFromIndex:15] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]] integerValue];
                        contentLength = (parsedLen > 0 && parsedLen <= (NSInteger)kMaxRequestBytes) ? parsedLen : 0;
                    }
                }
            }
        }
        if (headerEnd.location != NSNotFound) {
            NSUInteger bodyStart = headerEnd.location + headerEnd.length;
            if ((NSInteger)(buf.length - bodyStart) >= contentLength) {
                break;
            }
        }
    }

    if (headerEnd.location == NSNotFound) {
        [self _sendJSONToFd:fd status:400 object:@{@"ok": @NO, @"error": @"Malformed HTTP request"}];
        close(fd);
        return;
    }

    NSString *hdrStr = [[NSString alloc] initWithBytes:buf.bytes length:headerEnd.location encoding:NSUTF8StringEncoding];
    NSArray<NSString *> *hdrLines = [hdrStr componentsSeparatedByString:@"\r\n"];
    NSArray<NSString *> *reqParts = [[hdrLines firstObject] componentsSeparatedByString:@" "];
    if (reqParts.count < 2) {
        [self _sendJSONToFd:fd status:400 object:@{@"ok": @NO, @"error": @"Invalid request line"}];
        close(fd);
        return;
    }

    NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary dictionary];
    for (NSUInteger i = 1; i < hdrLines.count; i++) {
        NSString *ln = hdrLines[i];
        NSRange colon = [ln rangeOfString:@":"];
        if (colon.location == NSNotFound) continue;
        NSString *k = [[[ln substringToIndex:colon.location] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]] lowercaseString];
        NSString *v = [[ln substringFromIndex:colon.location + 1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (k.length > 0) headers[k] = v;
    }

    NSString *method = [reqParts[0] uppercaseString];
    NSString *fullPath = reqParts[1];
    NSString *path = [[fullPath componentsSeparatedByString:@"?"] firstObject] ?: @"/";
    NSDictionary<NSString *, NSString *> *query = parseQueryParams(fullPath);

    // Private LAN Wi-Fi listener; enforce constant-time X-Auth-Token only when auth is explicitly enabled.
    if (isWiFi) {
        NSString *expectedToken = nil;
        BOOL enabled = NO;
        BOOL authRequired = NO;
        @synchronized (self) {
            enabled = _wifiEnabled;
            authRequired = _wifiAuthRequired;
            expectedToken = _wifiToken;
        }
        if (!enabled) {
            [self _sendJSONToFd:fd status:403 object:@{@"ok": @NO, @"error": @"Wi-Fi access is disabled"}];
            close(fd);
            return;
        }
        if (authRequired) {
            NSString *provided = headers[@"x-auth-token"];
            if (!provided.length) {
                NSString *auth = headers[@"authorization"];
                if (auth.length > 7 && [[[auth substringToIndex:7] lowercaseString] isEqualToString:@"bearer "]) {
                    provided = [auth substringFromIndex:7];
                }
            }
            if (!provided.length) {
                provided = query[@"token"];
            }
            if (!constantTimeEquals(provided, expectedToken)) {
                [self _sendJSONToFd:fd status:401 object:@{@"ok": @NO, @"error": @"Unauthorized: valid X-Auth-Token required for Wi-Fi access"}];
                close(fd);
                return;
            }
        }
    }

    NSDictionary *jsonBody = @{};
    NSUInteger bodyStart = headerEnd.location + headerEnd.length;
    if (contentLength > 0 && buf.length >= bodyStart + (NSUInteger)contentLength) {
        NSData *bodyData = [buf subdataWithRange:NSMakeRange(bodyStart, (NSUInteger)contentLength)];
        id parsed = [NSJSONSerialization JSONObjectWithData:bodyData options:0 error:nil];
        if ([parsed isKindOfClass:[NSDictionary class]]) {
            jsonBody = parsed;
        }
    }

    IosReTouchEngine *engine = [IosReTouchEngine sharedEngine];

    if ([method isEqualToString:@"GET"] && [path isEqualToString:@"/health"]) {
        NSMutableDictionary *info = [[engine healthInfo] mutableCopy];
        [info addEntriesFromDictionary:[self wifiStatusInfo]];
        info[@"transport"] = isWiFi ? @"wifi" : @"usb_loopback";
        [self _sendJSONToFd:fd status:200 object:info];
    } else if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/wifi"]) {
        BOOL reqEnable = jsonBody[@"enabled"] ? [jsonBody[@"enabled"] boolValue] : YES;
        BOOL rotate = [jsonBody[@"rotate_token"] boolValue];
        NSString *customTok = [jsonBody[@"token"] isKindOfClass:[NSString class]] ? jsonBody[@"token"] : nil;
        NSMutableDictionary *resp = [NSMutableDictionary dictionary];
        @synchronized (self) {
            if (jsonBody[@"require_auth"] != nil && !isWiFi) {
                _wifiAuthRequired = [jsonBody[@"require_auth"] boolValue];
            }
            if (reqEnable) {
                if (customTok.length >= 16 && !isWiFi) {
                    _wifiToken = [customTok copy];
                } else if (rotate || _wifiToken.length < 16) {
                    _wifiToken = generateRandomHexToken();
                }
                _wifiEnabled = YES;
                [self _saveWiFiPrefsLocked];
                [self _ensureWiFiListenerLocked];
                [self _startWiFiWatchTimerLocked];
            } else {
                _wifiEnabled = NO;
                [self _saveWiFiPrefsLocked];
                [self _stopWiFiWatchTimerLocked];
                [self _stopWiFiListenerLocked];
            }
            resp[@"ok"] = @YES;
            resp[@"wifi_enabled"] = @(_wifiEnabled);
            resp[@"wifi_auth_required"] = @(_wifiAuthRequired);
            resp[@"wifi_listening"] = @(_wifiListenFd >= 0);
            NSString *curIP = _boundWiFiIP.length ? _boundWiFiIP : (detectWiFiIPv4Address(NULL) ?: @"");
            resp[@"wifi_ip"] = curIP;
            resp[@"wifi_port"] = @(_port);
            if (_wifiEnabled && curIP.length > 0) {
                resp[@"connect_url"] = [NSString stringWithFormat:@"http://%@:%u", curIP, _port];
            }
            if (!isWiFi || rotate) {
                resp[@"token"] = _wifiToken ?: @"";
            }
        }
        [self _sendJSONToFd:fd status:200 object:resp];
    } else if ([method isEqualToString:@"GET"] && [path isEqualToString:@"/frontmost"]) {
        [self _sendJSONToFd:fd status:200 object:[engine frontmostInfo]];
    } else if ([method isEqualToString:@"GET"] && [path isEqualToString:@"/clipboard"]) {
        [self _sendJSONToFd:fd status:200 object:[engine getClipboardText]];
    } else if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/clipboard"]) {
        NSString *text = [jsonBody[@"text"] isKindOfClass:[NSString class]] ? jsonBody[@"text"] : @"";
        [self _sendJSONToFd:fd status:200 object:[engine setClipboardText:text]];
    } else if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/wake"]) {
        [self _sendJSONToFd:fd status:200 object:[engine wakeScreen]];
    } else if ([method isEqualToString:@"GET"] && [path isEqualToString:@"/screenshot"]) {
        BOOL asJpeg = [[query[@"format"] lowercaseString] isEqualToString:@"jpeg"] || [[query[@"format"] lowercaseString] isEqualToString:@"jpg"];
        CGFloat quality = query[@"quality"] ? [query[@"quality"] doubleValue] : 0.78;
        CGFloat scale = query[@"scale"] ? [query[@"scale"] doubleValue] : 0.0;
        NSString *errMsg = nil;
        NSData *imgData = [engine captureScreenshotPNG:asJpeg quality:quality scale:scale error:&errMsg];
        if (imgData) {
            [self _sendResponseToFd:fd status:200 statusText:@"OK" contentType:(asJpeg ? @"image/jpeg" : @"image/png") body:imgData];
        } else {
            [self _sendJSONToFd:fd status:500 object:@{@"ok": @NO, @"error": errMsg ?: @"screenshot failed"}];
        }
    } else if ([method isEqualToString:@"GET"] && [path isEqualToString:@"/stream/touch"]) {
        NSData *leftover = (buf.length > bodyStart) ? [buf subdataWithRange:NSMakeRange(bodyStart, buf.length - bodyStart)] : nil;
        [self _handleTouchStreamFd:fd leftover:leftover engine:engine];
    } else if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/touch"]) {
        [self _sendJSONToFd:fd status:200 object:[engine handleTouchJSON:jsonBody]];
    } else if ([method isEqualToString:@"GET"] && ([path isEqualToString:@"/stream/h264"] || [path isEqualToString:@"/h264"])) {
        NSInteger fps = query[@"fps"] ? [query[@"fps"] integerValue] : 60;
        NSInteger maxW = query[@"width"] ? [query[@"width"] integerValue] : 540;
        NSInteger bitrate = query[@"bitrate"] ? [query[@"bitrate"] integerValue] : 3500000;
        BOOL raw = [query[@"raw"] isEqualToString:@"1"] || [[query[@"raw"] lowercaseString] isEqualToString:@"true"];
        [[IosReVideoStreamer sharedStreamer] streamH264ToFd:fd fps:fps maxWidth:maxW bitrate:bitrate rawAnnexB:raw];
    } else if ([method isEqualToString:@"GET"] && ([path isEqualToString:@"/stream/mjpeg"] || [path isEqualToString:@"/stream"])) {
        NSInteger fps = query[@"fps"] ? [query[@"fps"] integerValue] : 15;
        CGFloat scale = query[@"scale"] ? [query[@"scale"] doubleValue] : 1.0;
        CGFloat quality = query[@"quality"] ? [query[@"quality"] doubleValue] : 0.65;
        [[IosReVideoStreamer sharedStreamer] streamMJPEGToFd:fd fps:fps scale:scale quality:quality];
    } else if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/tap"]) {
        if (!jsonBody[@"x"] || !jsonBody[@"y"]) {
            [self _sendJSONToFd:fd status:400 object:@{@"ok": @NO, @"error": @"Missing x or y"}];
        } else {
            CGFloat x = [jsonBody[@"x"] doubleValue];
            CGFloat y = [jsonBody[@"y"] doubleValue];
            NSTimeInterval dur = jsonBody[@"duration"] ? [jsonBody[@"duration"] doubleValue] : 0.05;
            NSString *eng = [jsonBody[@"engine"] isKindOfClass:[NSString class]] ? jsonBody[@"engine"] : nil;
            [self _sendJSONToFd:fd status:200 object:[engine tapAtX:x y:y duration:dur engine:eng]];
        }
    } else if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/swipe"]) {
        if (!jsonBody[@"x1"] || !jsonBody[@"y1"] || !jsonBody[@"x2"] || !jsonBody[@"y2"]) {
            [self _sendJSONToFd:fd status:400 object:@{@"ok": @NO, @"error": @"Missing swipe coordinates"}];
        } else {
            CGFloat x1 = [jsonBody[@"x1"] doubleValue];
            CGFloat y1 = [jsonBody[@"y1"] doubleValue];
            CGFloat x2 = [jsonBody[@"x2"] doubleValue];
            CGFloat y2 = [jsonBody[@"y2"] doubleValue];
            NSTimeInterval dur = jsonBody[@"duration"] ? [jsonBody[@"duration"] doubleValue] : 0.3;
            NSInteger steps = jsonBody[@"steps"] ? [jsonBody[@"steps"] integerValue] : 12;
            NSString *eng = [jsonBody[@"engine"] isKindOfClass:[NSString class]] ? jsonBody[@"engine"] : nil;
            [self _sendJSONToFd:fd status:200 object:[engine swipeFromX:x1 y:y1 toX:x2 y:y2 duration:dur steps:steps engine:eng]];
        }
    } else if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/press"]) {
        NSString *key = [jsonBody[@"key"] isKindOfClass:[NSString class]] ? jsonBody[@"key"] : @"";
        NSString *eng = [jsonBody[@"engine"] isKindOfClass:[NSString class]] ? jsonBody[@"engine"] : nil;
        [self _sendJSONToFd:fd status:200 object:[engine pressHardwareKey:key engine:eng]];
    } else if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/key"]) {
        NSString *key = [jsonBody[@"key"] isKindOfClass:[NSString class]] ? jsonBody[@"key"] : nil;
        NSInteger code = jsonBody[@"code"] ? [jsonBody[@"code"] integerValue] : 0;
        NSArray *mods = [jsonBody[@"modifiers"] isKindOfClass:[NSArray class]] ? jsonBody[@"modifiers"] : nil;
        [self _sendJSONToFd:fd status:200 object:[engine sendKeyName:key hidCode:code modifiers:mods]];
    } else if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/type"]) {
        NSString *text = [jsonBody[@"text"] isKindOfClass:[NSString class]] ? jsonBody[@"text"] : @"";
        NSString *m = [jsonBody[@"method"] isKindOfClass:[NSString class]] ? jsonBody[@"method"] : nil;
        BOOL submit = [jsonBody[@"submit"] boolValue];
        [self _sendJSONToFd:fd status:200 object:[engine typeText:text method:m submit:submit]];
    } else if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/launch"]) {
        NSString *bid = [jsonBody[@"bundle_id"] isKindOfClass:[NSString class]] ? jsonBody[@"bundle_id"] : @"";
        [self _sendJSONToFd:fd status:200 object:[engine launchBundleId:bid]];
    } else if ([method isEqualToString:@"POST"] && [path isEqualToString:@"/terminate"]) {
        NSString *bid = [jsonBody[@"bundle_id"] isKindOfClass:[NSString class]] ? jsonBody[@"bundle_id"] : @"";
        [self _sendJSONToFd:fd status:200 object:[engine terminateBundleId:bid]];
    } else {
        [self _sendJSONToFd:fd status:404 object:@{@"ok": @NO, @"error": @"Unknown route"}];
    }

    close(fd);
}

- (void)_handleTouchStreamFd:(int)fd leftover:(nullable NSData *)leftover engine:(IosReTouchEngine *)engine {
    const char *hdr =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/x-ndjson\r\n"
        "X-Touch-Stream: 1\r\n"
        "Connection: close\r\n\r\n";
    if (send(fd, hdr, strlen(hdr), 0) <= 0) return;

    struct timeval tv;
    tv.tv_sec = 45;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    NSMutableData *rx = [NSMutableData dataWithCapacity:4096];
    if (leftover.length > 0) [rx appendData:leftover];
    uint8_t tmp[2048];
    BOOL fingerDown = NO;
    NSArray<NSValue *> *lastPts = @[[NSValue valueWithCGPoint:CGPointMake(195.0, 422.0)]];

    for (;;) {
        @autoreleasepool {
            // Process all complete '\n'-delimited JSON frames currently buffered
            for (;;) {
                const uint8_t *bytes = (const uint8_t *)rx.bytes;
                NSUInteger len = rx.length;
                NSUInteger nl = NSNotFound;
                for (NSUInteger i = 0; i < len; i++) {
                    if (bytes[i] == '\n') { nl = i; break; }
                }
                if (nl == NSNotFound) break;

                NSData *lineData = [rx subdataWithRange:NSMakeRange(0, nl)];
                [rx replaceBytesInRange:NSMakeRange(0, nl + 1) withBytes:NULL length:0];
                if (lineData.length < 2) continue;

                id obj = [NSJSONSerialization JSONObjectWithData:lineData options:0 error:nil];
                if (![obj isKindOfClass:[NSDictionary class]]) continue;
                NSDictionary *d = (NSDictionary *)obj;
                NSString *t = [d[@"t"] isKindOfClass:[NSString class]] ? d[@"t"] : ([d[@"phase"] isKindOfClass:[NSString class]] ? d[@"phase"] : @"");
                if (!t.length || [t isEqualToString:@"p"] || [t isEqualToString:@"ping"]) continue;

                NSMutableArray<NSValue *> *pts = [NSMutableArray array];
                NSArray *fingers = [d[@"f"] isKindOfClass:[NSArray class]] ? d[@"f"] : ([d[@"fingers"] isKindOfClass:[NSArray class]] ? d[@"fingers"] : nil);
                if (fingers.count > 0) {
                    for (id it in fingers) {
                        if ([it isKindOfClass:[NSArray class]] && [(NSArray *)it count] >= 2) {
                            NSArray *pair = (NSArray *)it;
                            [pts addObject:[NSValue valueWithCGPoint:CGPointMake([pair[0] doubleValue], [pair[1] doubleValue])]];
                        }
                    }
                } else if (d[@"x"] && d[@"y"]) {
                    [pts addObject:[NSValue valueWithCGPoint:CGPointMake([d[@"x"] doubleValue], [d[@"y"] doubleValue])]];
                } else if ([t isEqualToString:@"c"] || [t isEqualToString:@"cancel"]) {
                    [pts addObjectsFromArray:lastPts];
                }

                if (pts.count > 0) {
                    [engine sendLiveTouchPhase:t points:pts];
                    lastPts = pts;
                    if ([t isEqualToString:@"d"] || [t isEqualToString:@"down"] || [t isEqualToString:@"m"] || [t isEqualToString:@"move"]) {
                        fingerDown = YES;
                    } else if ([t isEqualToString:@"u"] || [t isEqualToString:@"up"] || [t isEqualToString:@"c"] || [t isEqualToString:@"cancel"]) {
                        fingerDown = NO;
                    }
                }
            }

            if (rx.length > 16384) {
                [rx setLength:0];
            }

            ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
            if (n > 0) {
                [rx appendBytes:tmp length:(NSUInteger)n];
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                // Idle timeout: keep persistent touch stream open while client is alive
                continue;
            } else {
                break;
            }
        }
    }

    // Safety guard: never leave a virtual finger stuck down if client disconnects mid-gesture.
    if (fingerDown && lastPts.count > 0) {
        [engine sendLiveTouchPhase:@"up" points:lastPts];
    }
}

@end
