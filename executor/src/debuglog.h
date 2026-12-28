#pragma once
#include <string>

void exec_log_init();
void exec_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
std::string exec_log_snapshot();
void exec_install_crash_handler();
