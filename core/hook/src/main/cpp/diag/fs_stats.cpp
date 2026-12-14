// 模块 diag/fs_stats：fs_record / fs_note（T3 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "diag_api.h"
#include "../state/native_state.h"
#include "../log.h"

#include <cstdio>
#include <mutex>

void fs_record(const char* op, const char* from, const char* to, int err) {
    std::lock_guard<std::mutex> guard(g_fs_recent_mu);
    FsRecord& r = g_fs_recent_ring.next(nullptr);
    snprintf(r.op, sizeof(r.op), "%s", op == nullptr ? "?" : op);
    snprintf(r.from, sizeof(r.from), "%s", from == nullptr ? "" : from);
    snprintf(r.to, sizeof(r.to), "%s", to == nullptr ? "" : to);
    r.err = err;
}

void fs_note(FsOpStats* st, const char* op, const char* from,
                    const char* to, int err) {
    st->total.fetch_add(1);
    bool hit = (to != nullptr);
    if (hit) st->translated.fetch_add(1);
    if (err != 0) st->fail.fetch_add(1);
    if (hit || err != 0) fs_record(op, from, to, err);
    int n = ++g_fs_logs;
    if (n <= 24) {
        if (hit) LOGD("%s: %s -> %s%s", op, from, to, err ? " (fail)" : "");
        else if (err) LOGD("%s: %s (fail errno=%d)", op, from, err);
    }
}
