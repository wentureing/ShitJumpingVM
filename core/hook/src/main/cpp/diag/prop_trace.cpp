// 模块 diag/prop_trace：pt_now_ms / pt_try_lock / pt_note_name / pt_emit / pt_emit_summary / hooked_system_property_get（T3 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "diag_api.h"
#include "../state/native_state.h"
#include "../log.h"

#include <sys/syscall.h>
#include <unistd.h>
#include <time.h>
#include <cstdio>
#include <cstring>
#include <string>

long long pt_now_ms() {
    struct timespec ts;
    syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

bool pt_try_lock() {
    for (int i = 0; i < 4096; i++) {
        if (__atomic_exchange_n(&pt_lock, 1, __ATOMIC_ACQUIRE) == 0) return true;
    }
    return false;
}

int pt_note_name(const char* name, long long* out_rel_ms) {
    if (name == nullptr || name[0] == '\0') return -1;
    if (g_spoofed_package_name.empty()) return -1;  // guest processes only
    if (__atomic_load_n(&pt_in_trace, __ATOMIC_RELAXED) > 0) return -1;
    if (!pt_try_lock()) return -1;
    int result = -1;
    long long now = pt_now_ms();
    if (pt_t0_ms < 0) pt_t0_ms = now;
    long long rel = now - pt_t0_ms;
    if (!pt_window_closed) {
        if (rel > PT_WINDOW_MS || pt_count >= PT_MAX_NAMES) {
            pt_window_closed = 1;
            result = -2;
        } else {
            bool seen = false;
            for (int i = 0; i < pt_count; i++) {
                if (strncmp(pt_names[i], name, PT_NAME_LEN) == 0) { seen = true; break; }
            }
            if (!seen) {
                strncpy(pt_names[pt_count], name, PT_NAME_LEN - 1);
                pt_names[pt_count][PT_NAME_LEN - 1] = '\0';
                *out_rel_ms = rel;
                result = pt_count++;
            }
        }
    }
    __atomic_store_n(&pt_lock, 0, __ATOMIC_RELEASE);
    return result;
}

void pt_emit(const char* name, long long rel_ms, const char* value, int len) {
    __atomic_add_fetch(&pt_in_trace, 1, __ATOMIC_ACQUIRE);
    char vbuf[49];
    int n = 0;
    if (value != nullptr && len > 0) {
        n = len > 48 ? 48 : len;
        memcpy(vbuf, value, (size_t)n);
    }
    vbuf[n] = '\0';
    LOGI("PropTrace: +%lldms %s -> len=%d val=%s", rel_ms, name, len, vbuf);
    __atomic_sub_fetch(&pt_in_trace, 1, __ATOMIC_RELEASE);
}

void pt_emit_summary() {
    __atomic_add_fetch(&pt_in_trace, 1, __ATOMIC_ACQUIRE);
    LOGI("PropTrace: window closed, distinct=%d", (int)pt_count);
    __atomic_sub_fetch(&pt_in_trace, 1, __ATOMIC_RELEASE);
}

int hooked_system_property_get(const char* name, char* value) {
    // PropTrace (v32): record first-seen property reads in guests.
    long long pt_rel = 0;
    int pt_slot = pt_note_name(name, &pt_rel);
    if (pt_slot == -2) pt_emit_summary();

    // Check if we have a spoofed value for this property
    if (name != nullptr && !g_property_spoofs.empty()) {
        std::string prop_name(name);
        auto it = g_property_spoofs.find(prop_name);
        if (it != g_property_spoofs.end()) {
            const std::string& spoofed = it->second;
            size_t len = spoofed.length();
            if (len > 91) len = 91; // PROP_VALUE_MAX - 1
            memcpy(value, spoofed.c_str(), len);
            value[len] = '\0';
            LOGD("property_get: %s -> %s (spoofed)", name, value);
            if (pt_slot >= 0) pt_emit(name, pt_rel, value, static_cast<int>(len));
            return static_cast<int>(len);
        }
    }

    // No spoof — call real implementation
    int r = real_system_property_get(name, value);
    if (pt_slot >= 0) pt_emit(name, pt_rel, value, r);
    return r;
}
