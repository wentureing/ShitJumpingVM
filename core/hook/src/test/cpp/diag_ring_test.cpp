// 固定 core/diag_ring.h 的语义：reserve/publish/drain 的满、回绕、一次性 drain，
// 以及 OverwriteRing 的取模覆盖顺序。行为对照 native-hook.cpp 的 v148 / FsRecord 原实现。
#include "diag/diag_ring.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

namespace {

int g_fail = 0;
int g_pass = 0;

void expect(bool cond, const char* what) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("FAIL: %s\n", what);
    }
}

struct Ev {
    int seq = 0;
    int tag = 0;
    char note[16] = {0};
};

using Ring = nextvm::diag::DropNewRing<Ev, 4>;
using Over = nextvm::diag::OverwriteRing<Ev, 3>;

// D1: 空环——head/drained 都为 0，没有可读条目。
void d1_empty() {
    Ring r;
    expect(r.head() == 0, "D1 fresh head == 0");
    expect(r.drained() == 0, "D1 fresh drained == 0");
    expect(!r.overflowed(), "D1 fresh not overflowed");
    expect(!r.ready(0), "D1 slot 0 not ready");
}

// D2: reserve 递增序号，publish 之后 ready 才为真（未 publish 不可见）。
void d2_publish_gate() {
    Ring r;
    const int s0 = r.reserve();
    expect(s0 == 0, "D2 first reserve == 0");
    expect(!r.ready(0), "D2 unpublished slot invisible");
    r.slot(0).seq = 42;
    r.publish(0);
    expect(r.ready(0), "D2 published slot visible");
    expect(r.slot(0).seq == 42, "D2 slot payload kept");
    expect(r.head() == 1, "D2 head advanced by reserve only");
}

// D3: 满了丢新——第 Cap 次 reserve 起返回 -1，head 继续增长（对应原实现的 CAPPED）。
void d3_drop_new() {
    Ring r;
    for (int i = 0; i < 4; ++i) {
        const int s = r.reserve();
        expect(s == i, "D3 reserve in-range index");
        r.slot(s).seq = i;
        r.publish(s);
    }
    expect(r.reserve() == -1, "D3 over capacity -> dropped");
    expect(r.reserve() == -1, "D3 still dropped afterwards");
    expect(r.head() == 6, "D3 head counts drops (matches CAPPED)");
    expect(r.overflowed(), "D3 overflowed true when head > Cap");
}

// D4: drain 语义——未 ready 的槽被跳过但不阻塞推进；drained 推进到 head（一次性）。
void d4_drain_once() {
    Ring r;
    const int s0 = r.reserve();     // 预留但不 publish（模拟写入过程中提前返回）
    r.slot(s0).seq = 1;
    const int s1 = r.reserve();
    r.slot(s1).seq = 2;
    r.publish(s1);

    const int head = r.head();
    int seen = 0;
    for (int i = r.drained(); i < head && i < Ring::capacity(); ++i) {
        if (!r.ready(i)) continue;   // 与原实现一致的 continue（不是 break）
        expect(r.slot(i).seq == 2, "D4 only published entry visible");
        ++seen;
    }
    expect(seen == 1, "D4 unpublished slot skipped, not blocked");
    r.set_drained(head);
    expect(r.drained() == head, "D4 drained advanced to head");

    // 第二次读：head == drained -> 调用方据此返回 null
    expect(r.head() <= r.drained(), "D4 second drain sees nothing");
}

// D5: reset 清零（容器重启/单测复用）。
void d5_reset() {
    Ring r;
    r.slot(r.reserve()).seq = 7;
    r.publish(0);
    r.set_drained(1);
    r.reset();
    expect(r.head() == 0, "D5 reset head");
    expect(r.drained() == 0, "D5 reset drained");
    expect(!r.ready(0), "D5 reset ready flags");
}

// D6: 并发 reserve 不产生重复槽（原子性）。
// 容量取 32 > 线程数×每线程次数（16）：本用例只测"序号分配互斥"，
// 满丢新由 D3 单独固定，两者不要混在一个断言里（上一版就错在这里）。
void d6_concurrent_reserve() {
    constexpr int kSlots = 32;
    constexpr int kThreads = 4;
    constexpr int kPer = 4;
    nextvm::diag::DropNewRing<Ev, kSlots> r;
    std::atomic<int> ok{0};
    std::atomic<int> dup{0};
    std::atomic<bool> seen[kSlots];
    for (int i = 0; i < kSlots; ++i) seen[i].store(false);

    std::vector<std::thread> ts;
    for (int t = 0; t < kThreads; ++t) {
        ts.emplace_back([&r, &ok, &dup, &seen] {
            for (int i = 0; i < kPer; ++i) {
                const int s = r.reserve();
                if (s < 0) continue;
                if (seen[s].exchange(true)) dup.fetch_add(1);
                r.slot(s).tag = s;
                r.publish(s);
                ok.fetch_add(1);
            }
        });
    }
    for (auto& th : ts) th.join();

    expect(ok.load() == kThreads * kPer, "D6 all reserves succeeded (cap 32 > 16)");
    expect(dup.load() == 0, "D6 no duplicate slot index");
    expect(r.head() == kThreads * kPer, "D6 head counts every reserve");
    expect(!r.overflowed(), "D6 no overflow within capacity");
}

// O1: OverwriteRing 取模覆盖，顺序由全局 seq 决定。
void o1_overwrite() {
    Over r;
    for (int i = 0; i < 5; ++i) {
        int seq = -1;
        r.next(&seq).seq = i;
        expect(seq == i, "O1 seq increments");
    }
    expect(r.seq() == 5, "O1 total seq");
    expect(r.count() == 3, "O1 count capped at capacity");
    expect(r.at(2).seq == 2, "O1 slot 2%3 holds seq 2");
    expect(r.at(3).seq == 3, "O1 slot 3%3 holds seq 3 (overwrote 0)");
    expect(r.at(4).seq == 4, "O1 slot 4%3 holds seq 4 (overwrote 1)");
}

// O2: reset 后重新从 0 开始。
void o2_overwrite_reset() {
    Over r;
    int seq = -1;
    r.next(&seq).seq = 9;
    r.reset();
    expect(r.seq() == 0, "O2 reset seq");
    expect(r.count() == 0, "O2 reset count");
    r.next(&seq).seq = 1;
    expect(seq == 0, "O2 seq restarts at 0");
}

}  // namespace

int main() {
    d1_empty();
    d2_publish_gate();
    d3_drop_new();
    d4_drain_once();
    d5_reset();
    d6_concurrent_reserve();
    o1_overwrite();
    o2_overwrite_reset();

    std::printf("diag_ring: pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
