// 有界诊断记录缓冲（header-only，零堆分配）。
// 两种淘汰策略：DropNewRing（满了丢新，一次性 drain）与 OverwriteRing（取模覆盖）。
// 语义契约与 native-hook.cpp 里 v148 / FsRecord / JavaIoRecord 原实现逐条对齐；
// 偏差与约束见 docs/代码镜像/core/hook/cpp/core/diag/diag_ring.md。
#ifndef NEXTVM_CORE_DIAG_RING_H
#define NEXTVM_CORE_DIAG_RING_H

#include <atomic>

namespace nextvm {
namespace diag {

// 满了丢新：写入者 fetch_add 拿槽，越界即丢弃；读取者按序 drain 并推进 drained。
// 热路径只碰原子量，不加锁、不分配。
template <typename T, int Cap>
class DropNewRing {
    static_assert(Cap > 0, "Cap must be positive");

public:
    DropNewRing() { reset(); }

    // 预留一个槽；返回 -1 表示已满（本次记录丢弃）。
    int reserve() {
        const int slot = head_.fetch_add(1, std::memory_order_acq_rel);
        return (slot >= 0 && slot < Cap) ? slot : -1;
    }

    // 写槽（reserve 与 publish 之间由同一线程独占）。
    T& slot(int index) { return slots_[index]; }

    // 发布：置 ready(release)，读者 acquire 之后才能看到槽内容。
    void publish(int index) {
        if (index >= 0 && index < Cap) {
            ready_[index].store(1, std::memory_order_release);
        }
    }

    // 该槽是否已发布（读取侧用）。
    bool ready(int index) const {
        return index >= 0 && index < Cap &&
               ready_[index].load(std::memory_order_acquire) != 0;
    }

    const T& slot(int index) const { return slots_[index]; }

    int head() const { return head_.load(std::memory_order_acquire); }
    int drained() const { return drained_.load(std::memory_order_acquire); }
    void set_drained(int value) {
        drained_.store(value, std::memory_order_release);
    }
    static constexpr int capacity() { return Cap; }
    bool overflowed() const { return head() > Cap; }

    void reset() {
        head_.store(0, std::memory_order_release);
        drained_.store(0, std::memory_order_release);
        for (int i = 0; i < Cap; ++i) {
            ready_[i].store(0, std::memory_order_release);
        }
    }

private:
    // cppcheck-suppress uninitMemberVar
    // slots_ 故意不初始化：读者只读 ready_[i] 已发布的槽（见 publish/drain）。
    T slots_[Cap];
    std::atomic<int> ready_[Cap];
    std::atomic<int> head_{0};
    std::atomic<int> drained_{0};
};

// 取模覆盖：写入者拿全局自增序号，槽位 = seq % Cap；读取者按序号顺序取最近 N 条。
// 锁由调用方持有（与既有 g_fs_recent_mu / g_java_io_recent_mu 语义一致，不在模板里新增锁）。
template <typename T, int Cap>
class OverwriteRing {
    static_assert(Cap > 0, "Cap must be positive");

public:
    OverwriteRing() { reset(); }

    // 取下一个可写槽，并通过 out_seq 返回它的全局序号。
    T& next(int* out_seq) {
        const int seq = seq_.fetch_add(1, std::memory_order_acq_rel);
        if (out_seq != nullptr) *out_seq = seq;
        return slots_[seq % Cap];
    }

    int seq() const { return seq_.load(std::memory_order_acquire); }

    // 已写条数（最多 Cap）。
    int count() const {
        const int s = seq();
        return s < Cap ? s : Cap;
    }

    // 第 i 条（0 = 最旧）对应的槽。
    const T& at(int index) const { return slots_[index % Cap]; }
    T& at(int index) { return slots_[index % Cap]; }

    static constexpr int capacity() { return Cap; }

    void reset() {
        seq_.store(0, std::memory_order_release);
    }

private:
    // cppcheck-suppress uninitMemberVar
    // slots_ 故意不初始化：读者由 seq_（Overwrite）或 ready（DropNew）门控，
    // 未发布的槽永远不会被读，清零只是纯开销。
    T slots_[Cap];
    std::atomic<int> seq_{0};
};

}  // namespace diag
}  // namespace nextvm

#endif  // NEXTVM_CORE_DIAG_RING_H
