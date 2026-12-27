#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <CommonCrypto/CommonCrypto.h>
#include <string>
#include <vector>

#include "lua.h"
#include "lualib.h"
#include "lapi.h"
#include "lstate.h"
#include "lobject.h"
#include "lgc.h"
#include "3rdparty/httplib.h"

#include "closure.h"
#include "exploit.h"
#include "debuglog.h"

// compile_script is declared in exploit.h (included above)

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
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, nargs, LUA_MULTRET);
    return lua_gettop(L);
}

static int unc_newcclosure(lua_State *L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    lua_pushvalue(L, 1);
    lua_pushcclosurek(L, unc_newcclosure_handler, "newcclosure", 1, nullptr);
    return 1;
}

static int unc_clonefunction(lua_State *L) {
    luaL_error(L, "clonefunction is unavailable in this build");
    return 0;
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

static int unc_setthreadidentity(lua_State *L) {
    luaL_error(L, "thread identity access is unavailable in this build");
    return 0;
}

// The executor thread runs with kMaxCapabilities, which corresponds to the
// maximum Roblox identity level. The exact identity field offset for this
// build has not been reversed, so the getters report the effective level.
static int unc_getthreadidentity(lua_State *L) {
    lua_pushinteger(L, 8);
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
    const char *s = luaL_checkstring(L, 1);
    dispatch_async(dispatch_get_main_queue(), ^{ [UIPasteboard generalPasteboard].string = [NSString stringWithUTF8String:s]; });
    return 0;
}

static int unc_getclipboard(lua_State *L) {
    NSString *s = [UIPasteboard generalPasteboard].string;
    lua_pushstring(L, s ? s.UTF8String : "");
    return 1;
}

static int unc_messagebox(lua_State *L) {
    const char *msg = luaL_checkstring(L, 1);
    NSString *m = [NSString stringWithUTF8String:msg];
    dispatch_async(dispatch_get_main_queue(), ^{
        UIAlertController *a = [UIAlertController alertControllerWithTitle:@"executor" message:m preferredStyle:UIAlertControllerStyleAlert];
        [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        UIViewController *root = [UIApplication sharedApplication].keyWindow.rootViewController;
        [root presentViewController:a animated:YES completion:nil];
    });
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
    return 1;
}

static bool unc_split_url(const std::string &url, std::string &base, std::string &path) {
    size_t scheme = url.find("://");
    if (scheme == std::string::npos) return false;
    size_t hostStart = scheme + 3;
    size_t pathStart = url.find_first_of("/?#", hostStart);
    base = pathStart == std::string::npos ? url : url.substr(0, pathStart);
    if (pathStart == std::string::npos) {
        path = "/";
    } else if (url[pathStart] == '?') {
        path = "/" + url.substr(pathStart);
    } else if (url[pathStart] == '#') {
        path = "/";
    } else {
        size_t fragment = url.find('#', pathStart);
        path = url.substr(pathStart, fragment == std::string::npos ? fragment : fragment - pathStart);
    }
    return !base.empty();
}

static int unc_request(lua_State *L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    lua_getfield(L, 1, "Url");
    std::string url = luaL_checkstring(L, -1); lua_pop(L, 1);
    lua_getfield(L, 1, "Method");
    std::string method = luaL_optstring(L, -1, "GET"); lua_pop(L, 1);

    httplib::Headers headers;
    lua_getfield(L, 1, "Headers");
    if (lua_istable(L, -1)) {
        lua_pushnil(L);
        while (lua_next(L, -2) != 0) {
            const char *key = lua_tostring(L, -2);
            const char *value = lua_tostring(L, -1);
            if (key && value) headers.emplace(key, value);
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

    std::string base, path;
    httplib::Result res;
    std::string requestError;
    if (!unc_split_url(url, base, path)) {
        requestError = "invalid URL";
    } else {
        httplib::Client cli(base.c_str());
        if (!cli.is_valid()) {
            requestError = "unsupported URL scheme or host";
        } else {
            cli.set_follow_location(true);
            cli.set_connection_timeout(5);
            cli.set_read_timeout(15);
            cli.set_write_timeout(15);
            if (strcasecmp(method.c_str(), "GET") == 0)
                res = cli.Get(path.c_str(), headers);
            else if (strcasecmp(method.c_str(), "HEAD") == 0)
                res = cli.Head(path.c_str(), headers);
            else if (strcasecmp(method.c_str(), "POST") == 0)
                res = cli.Post(path.c_str(), headers, body, contentType);
            else if (strcasecmp(method.c_str(), "PUT") == 0)
                res = cli.Put(path.c_str(), headers, body, contentType);
            else if (strcasecmp(method.c_str(), "PATCH") == 0)
                res = cli.Patch(path.c_str(), headers, body, contentType);
            else if (strcasecmp(method.c_str(), "DELETE") == 0)
                res = cli.Delete(path.c_str(), headers, body, contentType);
            else
                requestError = "unsupported HTTP method";
            if (requestError.empty() && !res) requestError = "request failed";
        }
    }
    lua_newtable(L);
    if (res) {
        lua_pushinteger(L, res->status);           lua_setfield(L, -2, "StatusCode");
        lua_pushlstring(L, res->body.data(), res->body.size()); lua_setfield(L, -2, "Body");
        lua_pushboolean(L, res->status >= 200 && res->status < 300); lua_setfield(L, -2, "Success");
    } else {
        lua_pushinteger(L, 0);    lua_setfield(L, -2, "StatusCode");
        lua_pushstring(L, "");    lua_setfield(L, -2, "Body");
        lua_pushboolean(L, false); lua_setfield(L, -2, "Success");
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
    std::string base, path;
    if (!unc_split_url(url, base, path)) {
        lua_pushnil(L);
        lua_pushstring(L, "HttpPost: URL must include a scheme");
        return 2;
    }
    httplib::Client cli(base.c_str());
    if (!cli.is_valid()) {
        lua_pushnil(L);
        lua_pushstring(L, "HttpPost: unsupported URL scheme or host");
        return 2;
    }
    cli.set_follow_location(true);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(15);
    cli.set_write_timeout(15);
    httplib::Result res = cli.Post(path.c_str(), bodyData, bodySize, contentType);
    if (!res) {
        lua_pushnil(L);
        lua_pushstring(L, "HttpPost: request failed");
        return 2;
    }
    lua_pushlstring(L, res->body.data(), res->body.size());
    return 1;
}

static int unc_httpget(lua_State *L) {
    std::string url = luaL_checkstring(L, 1);
    std::string base, path;
    if (!unc_split_url(url, base, path)) {
        lua_pushnil(L);
        lua_pushstring(L, "HttpGet: URL must include a scheme");
        return 2;
    }
    httplib::Client cli(base.c_str());
    if (!cli.is_valid()) {
        lua_pushnil(L);
        lua_pushstring(L, "HttpGet: unsupported URL scheme or host");
        return 2;
    }
    cli.set_follow_location(true);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(15);
    cli.set_write_timeout(15);
    httplib::Result res = cli.Get(path.c_str());
    if (!res) {
        lua_pushnil(L);
        lua_pushstring(L, "HttpGet: request failed");
        return 2;
    }
    lua_pushlstring(L, res->body.data(), res->body.size());
    return 1;
}

// ------------------------------------------------------------------ debug.*

static int unc_hookfunction(lua_State *L) {
    luaL_error(L, "hookfunction is unavailable in this build");
    return 0;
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
