#import <Foundation/Foundation.h>
#include <cstdarg>
#include <cstdio>
#include <ctime>
#include <pthread.h>
#include <string>
#include "debuglog.h"

static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static std::string g_log_path;
static std::string g_log_ring;
static constexpr size_t kMaxRingBytes = 16384;

void exec_log_init() {
    pthread_mutex_lock(&g_log_mutex);
    if (g_log_path.empty()) {
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        if (docs) {
            [[NSFileManager defaultManager] createDirectoryAtPath:docs withIntermediateDirectories:YES attributes:nil error:nil];
            g_log_path = [[docs stringByAppendingPathComponent:@"executor_debug.log"] UTF8String];
        }
    }
    if (!g_log_path.empty()) {
        FILE *f = fopen(g_log_path.c_str(), "w");
        if (f) {
            fprintf(f, "=== executor debug session ===\n");
            fflush(f);
            fclose(f);
        }
    }
    g_log_ring = "=== executor debug session ===\n";
    pthread_mutex_unlock(&g_log_mutex);
}

void exec_log(const char *fmt, ...) {
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    time_t now = time(nullptr);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    char line[1100];
    snprintf(line, sizeof(line), "[%02d:%02d:%02d] %s\n",
             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec, msg);

    NSLog(@"executor | %s", msg);

    pthread_mutex_lock(&g_log_mutex);
    if (!g_log_path.empty()) {
        FILE *f = fopen(g_log_path.c_str(), "a");
        if (f) {
            fputs(line, f);
            fflush(f);
            fclose(f);
        }
    }
    g_log_ring += line;
    if (g_log_ring.size() > kMaxRingBytes) {
        g_log_ring.erase(0, g_log_ring.size() - kMaxRingBytes);
    }
    pthread_mutex_unlock(&g_log_mutex);
}

std::string exec_log_snapshot() {
    pthread_mutex_lock(&g_log_mutex);
    std::string copy = g_log_ring;
    pthread_mutex_unlock(&g_log_mutex);
    return copy;
}
