#import <Foundation/Foundation.h>
#include <cstdarg>
#include <cstdio>
#include <ctime>
#include <pthread.h>
#include <string>
#include <signal.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include "debuglog.h"

static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static std::string g_log_path;
static std::string g_log_ring;
static constexpr size_t kMaxRingBytes = 65536;
static bool g_log_file_failed = false;

void exec_log_init() {
    pthread_mutex_lock(&g_log_mutex);
    if (g_log_path.empty()) {
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        if (docs) {
            [[NSFileManager defaultManager] createDirectoryAtPath:docs withIntermediateDirectories:YES attributes:nil error:nil];
            g_log_path = [[docs stringByAppendingPathComponent:@"executor_debug.log"] UTF8String];
        }
    }
    bool file_ready = false;
    if (!g_log_path.empty()) {
        FILE *f = fopen(g_log_path.c_str(), "w");
        if (f) {
            fprintf(f, "=== executor debug session ===\n");
            fflush(f);
            fclose(f);
            file_ready = true;
        }
    }
    g_log_file_failed = !file_ready;
    g_log_ring = "=== executor debug session ===\n";
    if (!file_ready)
        g_log_ring += "ERROR: persistent debug log unavailable; using console and in-memory log only\n";
    pthread_mutex_unlock(&g_log_mutex);

    if (file_ready)
        NSLog(@"executor | debug log initialized at %s", g_log_path.c_str());
    else
        NSLog(@"executor | ERROR: persistent debug log initialization failed");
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
    bool new_file_error = false;
    if (!g_log_path.empty()) {
        FILE *f = fopen(g_log_path.c_str(), "a");
        if (f) {
            fputs(line, f);
            fflush(f);
            fclose(f);
        } else if (!g_log_file_failed) {
            g_log_file_failed = true;
            new_file_error = true;
        }
    } else if (!g_log_file_failed) {
        g_log_file_failed = true;
        new_file_error = true;
    }
    g_log_ring += line;
    if (new_file_error)
        g_log_ring += "ERROR: persistent debug log write failed; subsequent diagnostics are console/in-memory only\n";
    if (g_log_ring.size() > kMaxRingBytes) {
        g_log_ring.erase(0, g_log_ring.size() - kMaxRingBytes);
    }
    pthread_mutex_unlock(&g_log_mutex);
    if (new_file_error)
        NSLog(@"executor | ERROR: persistent debug log write failed");
}

std::string exec_log_snapshot() {
    pthread_mutex_lock(&g_log_mutex);
    std::string copy = g_log_ring;
    pthread_mutex_unlock(&g_log_mutex);
    return copy;
}

// Last-resort crash forensics: the Roblox loader has crashed inside
// public_load with no diagnostics. Capture PC/LR/SP/fault address to the
// debug log before re-raising so the default crash reporter still runs.
// Uses only async-signal-safe calls (snprintf, open, write, close).
static void exec_crash_dump(int sig, siginfo_t *info, void *uc) {
    void *pc = nullptr;
    void *lr = nullptr;
    void *sp = nullptr;
#if defined(__APPLE__) && (defined(__arm64__) || defined(__aarch64__))
    if (uc) {
        ucontext_t *u = (ucontext_t *)uc;
        pc = (void *)u->uc_mcontext->__ss.__pc;
        lr = (void *)u->uc_mcontext->__ss.__lr;
        sp = (void *)u->uc_mcontext->__ss.__sp;
    }
#endif
    void *far = info ? info->si_addr : nullptr;
    char buf[384];
    int n = snprintf(buf, sizeof(buf),
                     "CRASH sig=%d pc=%p lr=%p sp=%p fault=%p pid=%d thread=%p\n",
                     sig, pc, lr, sp, far, getpid(), (void *)pthread_self());
    if (n > 0) {
        if (!g_log_path.empty()) {
            int fd = open(g_log_path.c_str(), O_WRONLY | O_APPEND | O_CREAT, 0644);
            if (fd >= 0) {
                (void)!write(fd, buf, (size_t)n);
                close(fd);
            }
        }
        (void)!write(STDERR_FILENO, buf, (size_t)n);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

void exec_install_crash_handler() {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = exec_crash_dump;
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, nullptr);
    sigaction(SIGBUS, &sa, nullptr);
    sigaction(SIGILL, &sa, nullptr);
    sigaction(SIGABRT, &sa, nullptr);
    sigaction(SIGTRAP, &sa, nullptr);
    exec_log("crash handler installed");
}
