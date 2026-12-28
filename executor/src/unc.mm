#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <CommonCrypto/CommonCrypto.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <algorithm>
#include <utility>
#include <cctype>
#include <cstdio>
#include <strings.h>
#include <dispatch/dispatch.h>

#include "lua.h"
#include "lualib.h"
#include "lapi.h"
#include "lstate.h"
#include "lobject.h"
#include "lfunc.h"
#include "lgc.h"
#include "3rdparty/httplib.h"

#include "closure.h"
#include "exploit.h"
#include "debuglog.h"

// compile_script is declared in exploit.h (included above)

static int unc_invoke_callable(lua_State *L, int nargs, const TValue *fn_tv, int fn_idx);

// ------------------------------------------------------------------ workspace / filesystem

static NSString *unc_workspace() {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSString *ws = [docs stringByAppendingPathComponent:@"workspace"];
    [[NSFileManager defaultManager] createDirectoryAtPath:ws withIntermediateDirectories:YES attributes:nil error:nil];
    return ws;
}

static NSString *unc_path(lua_State *L, const char *rel) {
    NSString *p = [NSString stringWithUTF8String:(rel ? rel : "")];
    if (!p || p.length == 0 || p.isAbsolutePath)
        luaL_error(L, "path must be a non-empty relative path");

    NSString *root = [[unc_workspace() stringByStandardizingPath] stringByResolvingSymlinksInPath];
    NSString *full = [[root stringByAppendingPathComponent:p] stringByStandardizingPath];
    NSString *resolved = [full stringByResolvingSymlinksInPath];
    NSString *rootPrefix = [root hasSuffix:@"/"] ? root : [root stringByAppendingString:@"/"];
    BOOL fullIsInside = [full isEqualToString:root] || [full hasPrefix:rootPrefix];
    BOOL resolvedIsInside = [resolved isEqualToString:root] || [resolved hasPrefix:rootPrefix];
    if (!fullIsInside || !resolvedIsInside)
        luaL_error(L, "path escapes workspace");
    return resolved;
}

static int unc_readfile(lua_State *L) {
    const char *rel = luaL_checkstring(L, 1);
    NSData *d = [NSData dataWithContentsOfFile:unc_path(L, rel)];
    if (!d) luaL_error(L, "readfile: '%s' does not exist", rel);
    lua_pushlstring(L, (const char *)d.bytes, d.length);
    return 1;
}

static int unc_writefile(lua_State *L) {
    const char *rel = luaL_checkstring(L, 1);
    size_t n = 0; const char *data = luaL_checklstring(L, 2, &n);
    [[NSData dataWithBytes:data length:n] writeToFile:unc_path(L, rel) atomically:YES];
    return 0;
}

static int unc_appendfile(lua_State *L) {
    const char *rel = luaL_checkstring(L, 1);
    size_t n = 0; const char *data = luaL_checklstring(L, 2, &n);
    NSString *path = unc_path(L, rel);
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) { [[NSData dataWithBytes:data length:n] writeToFile:path atomically:YES]; return 0; }
    [fh seekToEndOfFile];
    [fh writeData:[NSData dataWithBytes:data length:n]];
    [fh closeFile];
    return 0;
}

static int unc_isfile(lua_State *L) {
    BOOL dir = NO;
    BOOL e = [[NSFileManager defaultManager] fileExistsAtPath:unc_path(L, luaL_checkstring(L, 1)) isDirectory:&dir];
    lua_pushboolean(L, e && !dir);
    return 1;
}

static int unc_isfolder(lua_State *L) {
    BOOL dir = NO;
    BOOL e = [[NSFileManager defaultManager] fileExistsAtPath:unc_path(L, luaL_checkstring(L, 1)) isDirectory:&dir];
    lua_pushboolean(L, e && dir);
    return 1;
}

static int unc_makefolder(lua_State *L) {
    [[NSFileManager defaultManager] createDirectoryAtPath:unc_path(L, luaL_checkstring(L, 1))
                              withIntermediateDirectories:YES attributes:nil error:nil];
    return 0;
}

static int unc_delfile(lua_State *L) {
    [[NSFileManager defaultManager] removeItemAtPath:unc_path(L, luaL_checkstring(L, 1)) error:nil];
    return 0;
}

static int unc_delfolder(lua_State *L) {
    [[NSFileManager defaultManager] removeItemAtPath:unc_path(L, luaL_checkstring(L, 1)) error:nil];
    return 0;
}

static int unc_listfiles(lua_State *L) {
    const char *rel = luaL_checkstring(L, 1);
    NSString *base = unc_path(L, rel);
    NSArray *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:base error:nil];
    lua_newtable(L);
    int i = 1;
    for (NSString *name in items) {
        NSString *full = [NSString stringWithFormat:@"%s/%@", rel, name];
        lua_pushinteger(L, i++);
        lua_pushstring(L, full.UTF8String);
        lua_settable(L, -3);
    }
    return 1;
}

static int unc_loadfile(lua_State *L) {
    const char *rel = luaL_checkstring(L, 1);
    NSData *d = [NSData dataWithContentsOfFile:unc_path(L, rel)];
    if (!d) { lua_pushnil(L); lua_pushstring(L, "loadfile: file not found"); return 2; }
    std::string src((const char *)d.bytes, d.length);
    std::string bc = compile_script(src);
    if (rbx_load(L, "=loadfile", bc) != 0) {
        lua_pushnil(L); lua_pushvalue(L, -2); return 2;
    }
    const TValue *loaded = luaA_toobject(L, -1);
    if (loaded && ttisfunction(loaded)) {
        Closure *cl = clvalue(loaded);
        if (cl && !cl->isC) {
            executor_lclosures.insert(cl);
        }
    }
    return 1;
}

// ------------------------------------------------------------------ crypt

static int unc_base64encode(lua_State *L) {
    size_t n = 0; const unsigned char *s = (const unsigned char *)luaL_checklstring(L, 1, &n);
    NSData *d = [[NSData dataWithBytes:s length:n] base64EncodedDataWithOptions:0];
    lua_pushlstring(L, (const char *)d.bytes, d.length);
    return 1;
}

static int unc_base64decode(lua_State *L) {
    const char *s = luaL_checkstring(L, 1);
    NSData *d = [[NSData alloc] initWithBase64EncodedString:[NSString stringWithUTF8String:s]
                                                   options:NSDataBase64DecodingIgnoreUnknownCharacters];
    lua_pushlstring(L, (const char *)d.bytes, d.length);
    return 1;
}

static int unc_generatebytes(lua_State *L) {
    int count = (int)luaL_checkinteger(L, 1);
    std::vector<uint8_t> buf(count > 0 ? count : 0);
    if (count > 0) arc4random_buf(buf.data(), buf.size());
    NSData *d = [[NSData dataWithBytes:buf.data() length:buf.size()] base64EncodedDataWithOptions:0];
    lua_pushlstring(L, (const char *)d.bytes, d.length);
    return 1;
}

static int unc_generatekey(lua_State *L) {
    uint8_t key[32]; arc4random_buf(key, sizeof(key));
    NSData *d = [[NSData dataWithBytes:key length:sizeof(key)] base64EncodedDataWithOptions:0];
    lua_pushlstring(L, (const char *)d.bytes, d.length);
    return 1;
}

static int unc_hash(lua_State *L) {
    size_t n = 0; const void *s = luaL_checklstring(L, 1, &n);
    const char *algo = luaL_optstring(L, 2, "sha256");
    unsigned char out[CC_SHA512_DIGEST_LENGTH]; int len = 0;
    if (!strcmp(algo, "sha1"))        { CC_SHA1(s, (CC_LONG)n, out);   len = CC_SHA1_DIGEST_LENGTH; }
    else if (!strcmp(algo, "sha384")) { CC_SHA384(s, (CC_LONG)n, out); len = CC_SHA384_DIGEST_LENGTH; }
    else if (!strcmp(algo, "sha512")) { CC_SHA512(s, (CC_LONG)n, out); len = CC_SHA512_DIGEST_LENGTH; }
    else if (!strcmp(algo, "md5"))    { CC_MD5(s, (CC_LONG)n, out);    len = CC_MD5_DIGEST_LENGTH; }
    else                              { CC_SHA256(s, (CC_LONG)n, out); len = CC_SHA256_DIGEST_LENGTH; }
    char hex[CC_SHA512_DIGEST_LENGTH * 2 + 1];
    for (int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", out[i]);
    lua_pushstring(L, hex);
    return 1;
}

// ------------------------------------------------------------------ metatable

static int unc_getrawmetatable(lua_State *L) {
    luaL_checkany(L, 1);
    if (!lua_getmetatable(L, 1)) lua_pushnil(L);
    return 1;
}

static int unc_setrawmetatable(lua_State *L) {
    luaL_checkany(L, 1);
    luaL_argcheck(L, lua_istable(L, 2) || lua_isnil(L, 2), 2, "nil or table expected");
    lua_settop(L, 2);
    lua_setmetatable(L, 1);
    lua_pushvalue(L, 1);
    return 1;
}

static int unc_setreadonly(lua_State *L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    bool ro = lua_toboolean(L, 2);
    LuaTable *t = hvalue(luaA_toobject(L, 1));
    t->readonly = ro ? 1 : 0;
    return 0;
}

static int unc_isreadonly(lua_State *L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    LuaTable *t = hvalue(luaA_toobject(L, 1));
    lua_pushboolean(L, t->readonly);
    return 1;
}

static int unc_getnamecallmethod(lua_State *L) {
    TString *nc = L->namecall;
    if (nc) lua_pushlstring(L, getstr(nc), nc->len); else lua_pushnil(L);
    return 1;
}

// ------------------------------------------------------------------ closures

static int unc_iscclosure(lua_State *L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    Closure *cl = clvalue(luaA_toobject(L, 1));
    lua_pushboolean(L, cl->isC);
    return 1;
}

static int unc_islclosure(lua_State *L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    Closure *cl = clvalue(luaA_toobject(L, 1));
    lua_pushboolean(L, !cl->isC);
    return 1;
}

static int unc_isexecutorclosure(lua_State *L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    Closure *cl = clvalue(luaA_toobject(L, 1));
    bool ours = cl->isC ? (cclosure_map.find(cl) != cclosure_map.end())
                        : (executor_lclosures.find(cl) != executor_lclosures.end());
    lua_pushboolean(L, ours);
    return 1;
}

static int unc_checkcaller(lua_State *L) {
    lua_pushboolean(L, L == exploit_state);
    return 1;
}

static int unc_newcclosure_handler(lua_State *L) {
    int nargs = lua_gettop(L);
    return unc_invoke_callable(L, nargs, nullptr, lua_upvalueindex(1));
}

static int unc_newcclosure(lua_State *L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    lua_pushvalue(L, 1);
    pushcclosure(L, unc_newcclosure_handler, "newcclosure", 1);
    return 1;
}

static int unc_clonefunction(lua_State *L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    const TValue *tv = luaA_toobject(L, 1);
    Closure *cl = tv ? clvalue(tv) : nullptr;
    if (!cl) { lua_pushnil(L); return 1; }
    if (!cl->isC) {
        // Shares the Proto and copies upvalue TValues (same as Roblox's
        // lua_clonefunction lapi).
        lua_clonefunction(L, 1);
        return 1;
    }
    // C closure: clone the Roblox closure object itself (function pointer,
    // continuation, debug name and upvalues) into an executor C closure.
    Closure *nc = luaF_newCclosure(L, cl->nupvalues, cl->env);
    nc->c.f = cl->c.f;
    nc->c.cont = cl->c.cont;
    nc->c.debugname = cl->c.debugname;
    nc->stacksize = cl->stacksize;
    for (int i = 0; i < cl->nupvalues; i++)
        nc->c.upvals[i] = cl->c.upvals[i];
    TValue out;
    setclvalue(L, &out, nc);
    luaA_pushobject(L, &out);
    auto mapped = cclosure_map.find(cl);
    if (mapped != cclosure_map.end())
        cclosure_map[nc] = mapped->second;
    return 1;
}

// ------------------------------------------------------------------ misc / env

static int unc_getgenv(lua_State *L) { lua_pushvalue(L, LUA_GLOBALSINDEX); return 1; }
static int unc_getrenv(lua_State *L) {
    if (!rbx_original_globals) {
        lua_pushnil(L);
        return 1;
    }
    TValue value;
    sethvalue(L, &value, rbx_original_globals);
    luaA_pushobject(L, &value);
    return 1;
}
static int unc_getreg(lua_State *L)  { lua_pushvalue(L, LUA_REGISTRYINDEX); return 1; }

static int unc_compareinstances(lua_State *L) {
    void *a = lua_touserdata(L, 1);
    void *b = lua_touserdata(L, 2);
    lua_pushboolean(L, a && b && (*(void **)a == *(void **)b));
    return 1;
}

static std::unordered_map<lua_State *, int> g_identity_levels;

static int unc_setthreadidentity(lua_State *L) {
    int level = (int)luaL_optinteger(L, 1, 8);
    g_identity_levels[L] = level;
    uint64_t caps = level >= 2 ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;
    set_thread_identity(L, caps);
    return 0;
}

// The executor thread runs with kMaxCapabilities, corresponding to the
// maximum Roblox identity level unless a script has called
// setthreadidentity(). Track the requested level per thread so the getters
// round-trip consistently.
static int unc_getthreadidentity(lua_State *L) {
    auto it = g_identity_levels.find(L);
    lua_pushinteger(L, it != g_identity_levels.end() ? it->second : 8);
    return 1;
}

static int unc_getidentity(lua_State *L) { return unc_getthreadidentity(L); }
static int unc_getIdentity(lua_State *L) { return unc_getthreadidentity(L); }

static int unc_identifyexecutor(lua_State *L) {
    lua_pushstring(L, "leeksov");
    lua_pushstring(L, "1.0");
    return 2;
}

static int unc_setclipboard(lua_State *L) {
    size_t n = 0;
    const char *s = luaL_checklstring(L, 1, &n);
    NSString *str = [[NSString alloc] initWithBytes:s length:n encoding:NSUTF8StringEncoding];
    if (!str) str = @"";
    void (^setClip)(void) = ^{ [UIPasteboard generalPasteboard].string = str; };
    if ([NSThread isMainThread]) setClip();
    else dispatch_sync(dispatch_get_main_queue(), setClip);
    return 0;
}

static int unc_getclipboard(lua_State *L) {
    NSString *s = [UIPasteboard generalPasteboard].string;
    lua_pushstring(L, s ? s.UTF8String : "");
    return 1;
}

static int unc_messagebox(lua_State *L) {
    size_t n = 0;
    const char *msg = luaL_checklstring(L, 1, &n);
    NSString *m = [[NSString alloc] initWithBytes:msg length:n encoding:NSUTF8StringEncoding];
    if (!m) m = @"";
    void (^showBox)(void) = ^{
        UIAlertController *a = [UIAlertController alertControllerWithTitle:@"executor" message:m preferredStyle:UIAlertControllerStyleAlert];
        [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        UIWindow *key = [UIApplication sharedApplication].keyWindow;
        if (!key) key = [UIApplication sharedApplication].windows.firstObject;
        UIViewController *root = key.rootViewController;
        while (root.presentedViewController) root = root.presentedViewController;
        if (root) [root presentViewController:a animated:YES completion:nil];
    };
    if ([NSThread isMainThread]) showBox();
    else dispatch_async(dispatch_get_main_queue(), showBox);
    return 0;
}

static int unc_loadstring(lua_State *L) {
    size_t n = 0; const char *src = luaL_checklstring(L, 1, &n);
    const char *chunk = luaL_optstring(L, 2, "=loadstring");
    std::string bc = compile_script(std::string(src, n));
    if (rbx_load(L, chunk, bc) != 0) {
        lua_pushnil(L);
        lua_pushvalue(L, -2);
        return 2;
    }
    const TValue *loaded = luaA_toobject(L, -1);
    if (loaded && ttisfunction(loaded)) {
        Closure *cl = clvalue(loaded);
        if (cl && !cl->isC) {
            executor_lclosures.insert(cl);
        }
    }
    return 1;
}

struct HttpResult {
    bool gotResponse = false;
    int status = 0;
    std::string body;
    std::string reason;
    std::string error;
    std::vector<std::pair<std::string, std::string>> headers;
};

static bool unc_url_has_supported_scheme(const std::string &url, std::string &err) {
    size_t schemePos = url.find("://");
    if (schemePos == std::string::npos) {
        err = "missing scheme";
        return false;
    }
    std::string scheme = url.substr(0, schemePos);
    std::transform(scheme.begin(), scheme.end(), scheme.begin(),
                   [](unsigned char c) { return (char)std::tolower(c); });
    if (scheme != "http" && scheme != "https") {
        err = "unsupported URL scheme or host";
        return false;
    }
    if (schemePos + 3 >= url.size() || url[schemePos + 3] == '/' || url[schemePos + 3] == '?') {
        err = "unsupported URL scheme or host";
        return false;
    }
    return true;
}

// Synchronous HTTP(S) via NSURLSession (iOS native TLS). The completion
// handler runs on a private operation queue, never the main thread, so
// waiting on the semaphore cannot deadlock even when called from the main
// dispatcher (where execute_script runs).
static HttpResult unc_http_perform(const std::string &method,
                                   const std::string &url,
                                   const std::vector<std::pair<std::string, std::string>> &headers,
                                   const std::string &body,
                                   const std::string &contentType) {
    HttpResult out;
    @autoreleasepool {
        NSString *urlString = [NSString stringWithUTF8String:url.c_str()];
        NSURL *nsurl = urlString ? [NSURL URLWithString:urlString] : nil;
        NSString *scheme = [[nsurl scheme] lowercaseString];
        if (!nsurl || !nsurl.host || !scheme) {
            out.error = "invalid URL";
        } else if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) {
            out.error = "unsupported URL scheme or host";
        } else {
            NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:nsurl
                cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                timeoutInterval:15.0];
            NSString *methodString = [NSString stringWithUTF8String:method.c_str()];
            req.HTTPMethod = methodString ?: @"GET";

            bool hasContentType = false;
            for (const auto &kv : headers) {
                NSString *k = [NSString stringWithUTF8String:kv.first.c_str()];
                NSString *v = [NSString stringWithUTF8String:kv.second.c_str()];
                if (!k || !v) continue;
                if ([k caseInsensitiveCompare:@"Content-Type"] == NSOrderedSame)
                    hasContentType = true;
                [req setValue:v forHTTPHeaderField:k];
            }
            if (!hasContentType && !contentType.empty()) {
                NSString *ct = [NSString stringWithUTF8String:contentType.c_str()];
                if (ct) [req setValue:ct forHTTPHeaderField:@"Content-Type"];
            }
            if (!body.empty() && strcasecmp(method.c_str(), "GET") != 0 &&
                strcasecmp(method.c_str(), "HEAD") != 0) {
                req.HTTPBody = [NSData dataWithBytes:body.data() length:body.size()];
            }

            NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
            cfg.timeoutIntervalForRequest = 15.0;
            cfg.timeoutIntervalForResource = 20.0;
            NSOperationQueue *queue = [[NSOperationQueue alloc] init];
            queue.maxConcurrentOperationCount = 1;
            NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg
                                                                  delegate:nil
                                                             delegateQueue:queue];
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            __block NSData *respData = nil;
            __block NSURLResponse *resp = nil;
            __block NSError *err = nil;
            NSURLSessionDataTask *task = [session dataTaskWithRequest:req
                completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
                    respData = data;
                    resp = response;
                    err = error;
                    dispatch_semaphore_signal(sem);
                }];
            [task resume];
            long waitRc = dispatch_semaphore_wait(sem,
                dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25 * NSEC_PER_SEC)));
            [session finishTasksAndInvalidate];

            if (waitRc != 0) {
                out.error = "request timed out";
            } else if (err) {
                NSString *desc = [err localizedDescription];
                out.error = (desc && desc.UTF8String) ? desc.UTF8String : "request failed";
            } else if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
                NSHTTPURLResponse *http = (NSHTTPURLResponse *)resp;
                out.gotResponse = true;
                out.status = (int)[http statusCode];
                NSString *reason = [NSHTTPURLResponse localizedStringForStatusCode:http.statusCode];
                out.reason = (reason && reason.UTF8String) ? reason.UTF8String : "";
                if (respData && respData.length > 0)
                    out.body.assign((const char *)respData.bytes, respData.length);
                NSDictionary *hdr = [http allHeaderFields];
                for (id key in hdr) {
                    id val = hdr[key];
                    NSString *ks = [key isKindOfClass:[NSString class]] ? (NSString *)key : [key description];
                    NSString *vs = [val isKindOfClass:[NSString class]] ? (NSString *)val : [val description];
                    if (ks && vs)
                        out.headers.emplace_back(ks.UTF8String ? ks.UTF8String : "",
                                                 vs.UTF8String ? vs.UTF8String : "");
                }
            } else {
                out.error = "request failed";
            }
        }
    }
    return out;
}

static int unc_request(lua_State *L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    lua_getfield(L, 1, "Url");
    std::string url = luaL_checkstring(L, -1); lua_pop(L, 1);
    lua_getfield(L, 1, "Method");
    std::string method = luaL_optstring(L, -1, "GET"); lua_pop(L, 1);

    std::vector<std::pair<std::string, std::string>> headers;
    lua_getfield(L, 1, "Headers");
    if (lua_istable(L, -1)) {
        lua_pushnil(L);
        while (lua_next(L, -2) != 0) {
            const char *key = lua_tostring(L, -2);
            const char *value = lua_tostring(L, -1);
            if (key && value) headers.emplace_back(key, value);
            lua_pop(L, 1);
        }
    }
    lua_pop(L, 1);

    std::string body;
    lua_getfield(L, 1, "Body");
    size_t bodySize = 0;
    const char *bodyData = lua_tolstring(L, -1, &bodySize);
    if (bodyData) body.assign(bodyData, bodySize);
    lua_pop(L, 1);
    lua_getfield(L, 1, "ContentType");
    std::string contentType = luaL_optstring(L, -1, "application/octet-stream");
    lua_pop(L, 1);

    HttpResult res;
    std::string requestError;
    if (strcasecmp(method.c_str(), "GET") != 0 &&
        strcasecmp(method.c_str(), "HEAD") != 0 &&
        strcasecmp(method.c_str(), "POST") != 0 &&
        strcasecmp(method.c_str(), "PUT") != 0 &&
        strcasecmp(method.c_str(), "PATCH") != 0 &&
        strcasecmp(method.c_str(), "DELETE") != 0) {
        requestError = "unsupported HTTP method";
    } else {
        res = unc_http_perform(method, url, headers, body, contentType);
        if (!res.gotResponse)
            requestError = res.error.empty() ? "request failed" : res.error;
    }

    lua_newtable(L);
    if (res.gotResponse) {
        lua_pushinteger(L, res.status);           lua_setfield(L, -2, "StatusCode");
        lua_pushinteger(L, res.status);           lua_setfield(L, -2, "ResponseCode");
        lua_pushlstring(L, res.body.data(), res.body.size()); lua_setfield(L, -2, "Body");
        lua_pushlstring(L, res.reason.data(), res.reason.size()); lua_setfield(L, -2, "StatusMessage");
        lua_pushboolean(L, res.status >= 200 && res.status < 300); lua_setfield(L, -2, "Success");
        lua_newtable(L);
        for (const auto &kv : res.headers) {
            lua_pushlstring(L, kv.second.data(), kv.second.size());
            lua_setfield(L, -2, kv.first.c_str());
            std::string lower = kv.first;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return (char)std::tolower(c); });
            if (lower != kv.first) {
                lua_pushlstring(L, kv.second.data(), kv.second.size());
                lua_setfield(L, -2, lower.c_str());
            }
        }
        lua_setfield(L, -2, "Headers");
    } else {
        lua_pushinteger(L, 0);    lua_setfield(L, -2, "StatusCode");
        lua_pushinteger(L, 0);    lua_setfield(L, -2, "ResponseCode");
        lua_pushstring(L, "");    lua_setfield(L, -2, "Body");
        lua_pushstring(L, "");    lua_setfield(L, -2, "StatusMessage");
        lua_pushboolean(L, false); lua_setfield(L, -2, "Success");
        lua_newtable(L);          lua_setfield(L, -2, "Headers");
        lua_pushstring(L, requestError.empty() ? "request failed" : requestError.c_str());
        lua_setfield(L, -2, "Error");
    }
    return 1;
}

static int unc_httppost(lua_State *L) {
    std::string url = luaL_checkstring(L, 1);
    size_t bodySize = 0;
    const char *bodyData = luaL_optlstring(L, 2, "", &bodySize);
    std::string contentType = luaL_optstring(L, 3, "application/octet-stream");
    std::string err;
    if (!unc_url_has_supported_scheme(url, err)) {
        lua_pushnil(L);
        lua_pushstring(L, err == "missing scheme" ? "HttpPost: URL must include a scheme"
                                                  : "HttpPost: unsupported URL scheme or host");
        return 2;
    }
    std::string body(bodyData, bodySize);
    HttpResult res = unc_http_perform("POST", url, {}, body, contentType);
    if (!res.gotResponse) {
        lua_pushnil(L);
        lua_pushstring(L, "HttpPost: request failed");
        return 2;
    }
    lua_pushlstring(L, res.body.data(), res.body.size());
    return 1;
}

static int unc_httpget(lua_State *L) {
    std::string url = luaL_checkstring(L, 1);
    std::string err;
    if (!unc_url_has_supported_scheme(url, err)) {
        lua_pushnil(L);
        lua_pushstring(L, err == "missing scheme" ? "HttpGet: URL must include a scheme"
                                                  : "HttpGet: unsupported URL scheme or host");
        return 2;
    }
    HttpResult res = unc_http_perform("GET", url, {}, "", "");
    if (!res.gotResponse) {
        lua_pushnil(L);
        lua_pushstring(L, "HttpGet: request failed");
        return 2;
    }
    lua_pushlstring(L, res.body.data(), res.body.size());
    return 1;
}

// ------------------------------------------------------------------ debug.*

// ------------------------------------------------------------------ hookfunction

static std::unordered_map<Closure *, TValue> g_hook_targets;
static int g_hook_anchor_counter = 0;

// Keep the replacement hook function strongly referenced by the Roblox GC.
// Executor-side C closures/maps live outside Roblox's GC heap.
static void anchor_hook_value(lua_State *L, const TValue *tv) {
    if (!tv) return;
    char key[64];
    snprintf(key, sizeof(key), "__nth_hook_%d", ++g_hook_anchor_counter);
    luaA_pushobject(L, tv);
    lua_setfield(L, LUA_GLOBALSINDEX, key);
}

// Invoke a callable with the given arguments (already on the stack at
// 1..nargs) and return the number of results left on top of the stack.
//
// Lua closures execute through the cached original Roblox pcall so their
// bytecode runs in Roblox's native VM (the vendored VM interpreter expects
// stock opcode numbering while loaded chunks use Roblox's internal encoding).
// C closures are called directly via the vendored dispatcher.
static int unc_invoke_callable(lua_State *L, int nargs, const TValue *fn_tv, int fn_idx) {
    const TValue *tv = fn_tv ? fn_tv : luaA_toobject(L, fn_idx);
    bool is_lua = tv && ttisfunction(tv) && clvalue(tv) && !clvalue(tv)->isC;
    if (is_lua) {
        lua_getfield(L, LUA_GLOBALSINDEX, "__nth_orig_pcall");
        if (lua_isfunction(L, -1)) {
            if (fn_tv)
                luaA_pushobject(L, fn_tv);
            else
                lua_pushvalue(L, fn_idx);
            for (int i = 1; i <= nargs; i++)
                lua_pushvalue(L, i);
            lua_call(L, nargs + 1, LUA_MULTRET);
            int nres = lua_gettop(L) - nargs;
            if (nres >= 1 && lua_type(L, nargs + 1) == LUA_TBOOLEAN &&
                !lua_toboolean(L, nargs + 1)) {
                if (nres < 2)
                    lua_pushstring(L, "hook error");
                lua_error(L);
            }
            int r = nres > 1 ? nres - 1 : 0;
            for (int i = 0; i < r; i++)
                lua_pushvalue(L, nargs + 2 + i);
            return r;
        }
        lua_pop(L, 1); // fall back to direct call
    }
    if (fn_tv)
        luaA_pushobject(L, fn_tv);
    else
        lua_pushvalue(L, fn_idx);
    lua_insert(L, 1);
    lua_call(L, nargs, LUA_MULTRET);
    return lua_gettop(L);
}

// Invoked when a hooked C closure is called. Forwards all arguments to the
// replacement function stored in g_hook_targets.
static int unc_hook_trampoline(lua_State *L) {
    int nargs = lua_gettop(L);
    Closure *self = curr_func(L);
    auto it = g_hook_targets.find(self);
    if (it == g_hook_targets.end()) {
        lua_pushnil(L);
        return 1;
    }
    return unc_invoke_callable(L, nargs, &it->second, 0);
}

static Closure *clone_c_closure_to_stack(lua_State *L, Closure *cl) {
    Closure *nc = luaF_newCclosure(L, cl->nupvalues, cl->env);
    nc->c.f = cl->c.f;
    nc->c.cont = cl->c.cont;
    nc->c.debugname = cl->c.debugname;
    nc->stacksize = cl->stacksize;
    for (int i = 0; i < cl->nupvalues; i++)
        nc->c.upvals[i] = cl->c.upvals[i];
    auto mapped = cclosure_map.find(cl);
    if (mapped != cclosure_map.end())
        cclosure_map[nc] = mapped->second;
    TValue out;
    setclvalue(L, &out, nc);
    luaA_pushobject(L, &out);
    return nc;
}

static int unc_hookfunction(lua_State *L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    const TValue *otv = luaA_toobject(L, 1);
    const TValue *htv = luaA_toobject(L, 2);
    Closure *orig = otv ? clvalue(otv) : nullptr;
    Closure *hook = htv ? clvalue(htv) : nullptr;
    if (!orig || !hook) {
        lua_pushvalue(L, 1);
        return 1;
    }

    if (!orig->isC) {
        // Save an independent clone of the original Lua function as the
        // returned "old" function.
        lua_clonefunction(L, 1);

        if (hook->isC) {
            // C replacement for a Lua target: turn the target closure into a
            // C trampoline that forwards to the hook.
            g_hook_targets[orig] = *htv;
            anchor_hook_value(L, htv);
            orig->isC = 1;
            orig->nupvalues = 0;
            orig->stacksize = LUA_MINSTACK;
            orig->c.debugname = nullptr;
            orig->c.cont = nullptr;
            orig->c.f = unc_hook_trampoline;
            return 1;
        }

        // Lua -> Lua hook: redirect the closure in place by swapping its
        // Proto/env/upvalues. Calls execute natively in Roblox's VM and keep
        // yieldability, and the returned clone still points at the old Proto.
        // Closure uprefs are allocated for the target's original nupvalues, so
        // never copy beyond that slot count.
        int copy_nup = (int)orig->nupvalues;
        if ((int)hook->nupvalues < copy_nup)
            copy_nup = (int)hook->nupvalues;
        orig->l.p = hook->l.p;
        orig->env = hook->env;
        orig->stacksize = hook->stacksize;
        orig->nupvalues = (uint8_t)copy_nup;
        for (int i = 0; i < copy_nup; i++)
            orig->l.uprefs[i] = hook->l.uprefs[i];
        return 1;
    }

    // C target: return a cloned copy of the original C closure, then replace
    // the target's function pointer with our forwarding trampoline.
    clone_c_closure_to_stack(L, orig);
    g_hook_targets[orig] = *htv;
    anchor_hook_value(L, htv);
    orig->c.f = unc_hook_trampoline;
    orig->c.cont = nullptr;
    return 1;
}

// ------------------------------------------------------------------ registration

void register_unc(lua_State *L) {
    struct { const char *name; lua_CFunction fn; } fns[] = {
        {"readfile", unc_readfile}, {"writefile", unc_writefile}, {"appendfile", unc_appendfile},
        {"isfile", unc_isfile}, {"isfolder", unc_isfolder}, {"makefolder", unc_makefolder},
        {"delfile", unc_delfile}, {"delfolder", unc_delfolder}, {"listfiles", unc_listfiles},
        {"loadfile", unc_loadfile},
        {"base64encode", unc_base64encode}, {"base64decode", unc_base64decode},
        {"getrawmetatable", unc_getrawmetatable}, {"setrawmetatable", unc_setrawmetatable},
        {"setreadonly", unc_setreadonly}, {"isreadonly", unc_isreadonly},
        {"getnamecallmethod", unc_getnamecallmethod},
        {"iscclosure", unc_iscclosure}, {"islclosure", unc_islclosure},
        {"isexecutorclosure", unc_isexecutorclosure}, {"checkcaller", unc_checkcaller},
        {"newcclosure", unc_newcclosure}, {"clonefunction", unc_clonefunction},
        {"getgenv", unc_getgenv}, {"getrenv", unc_getrenv}, {"getreg", unc_getreg},
        {"identifyexecutor", unc_identifyexecutor},
        {"compareinstances", unc_compareinstances},
        {"setthreadidentity", unc_setthreadidentity}, {"getthreadidentity", unc_getthreadidentity},
        {"setidentity", unc_setthreadidentity}, {"getidentity", unc_getidentity},
        {"GetIdentity", unc_getIdentity},
        {"setclipboard", unc_setclipboard}, {"getclipboard", unc_getclipboard},
        {"messagebox", unc_messagebox},
        {"loadstring", unc_loadstring}, {"request", unc_request},
        {"HttpGet", unc_httpget}, {"HttpPost", unc_httppost},
        {"hookfunction", unc_hookfunction},
    };
    lua_pushvalue(L, LUA_GLOBALSINDEX);
    int registered = 0;
    for (auto &f : fns) {
        pushcclosure(L, f.fn, f.name, 0);
        lua_setfield(L, -2, f.name);
        exec_log("unc registered global %s", f.name);
        registered++;
    }
    lua_pop(L, 1);

    // crypt.* table
    lua_pushvalue(L, LUA_GLOBALSINDEX);
    lua_newtable(L);
    struct { const char *name; lua_CFunction fn; } crypt[] = {
        {"base64encode", unc_base64encode}, {"base64decode", unc_base64decode},
        {"base64_encode", unc_base64encode}, {"base64_decode", unc_base64decode},
        {"generatebytes", unc_generatebytes}, {"generatekey", unc_generatekey}, {"hash", unc_hash},
    };
    for (auto &f : crypt) { pushcclosure(L, f.fn, f.name, 0); lua_setfield(L, -2, f.name); }
    lua_setfield(L, -2, "crypt");
    lua_pop(L, 1);
    exec_log("unc registration complete globals=%d", registered);

    // Keep Roblox's own debug table intact. The custom debug extensions read
    // Proto fields that have not been verified for this Roblox build.
}
