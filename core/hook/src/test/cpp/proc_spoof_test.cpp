// 固定 core/proc_spoof 的纯逻辑：/proc 路径判定、status/stat 文本变换、maps 逐行变换。
// 行为对照 native-hook.cpp 的 match_proc_spoof / build_spoofed_status / build_spoofed_stat /
// build_spoofed_maps（搬出前的实现）。
#include "proc/proc_spoof.h"

#include "path/path_spoof.h"

#include <cstdio>
#include <cstring>
#include <string>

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

using nextvm::procspoof::Kind;
using nextvm::procspoof::MatchParams;

MatchParams params(const char* path, long self_pid = 1000, long armed_pid = 0,
                   const char* pkg = "com.example.app", bool suspended = false) {
    MatchParams p;
    p.path = path;
    p.armed_pkg = pkg;
    p.armed_pid = armed_pid;
    p.self_pid = self_pid;
    p.suspended = suspended;
    return p;
}

// M1: /proc/self/<leaf> 五种叶子
void m1_self_leaves() {
    expect(nextvm::procspoof::match(params("/proc/self/cmdline")) == Kind::kCmdline,
           "M1 self cmdline");
    expect(nextvm::procspoof::match(params("/proc/self/maps")) == Kind::kMaps, "M1 self maps");
    expect(nextvm::procspoof::match(params("/proc/self/comm")) == Kind::kComm, "M1 self comm");
    expect(nextvm::procspoof::match(params("/proc/self/status")) == Kind::kStatus,
           "M1 self status");
    expect(nextvm::procspoof::match(params("/proc/self/stat")) == Kind::kStat, "M1 self stat");
}

// M2: /proc/<self_pid>/<leaf> 等价于 self
void m2_own_pid() {
    expect(nextvm::procspoof::match(params("/proc/1000/status")) == Kind::kStatus,
           "M2 own pid status");
    expect(nextvm::procspoof::match(params("/proc/1000/maps")) == Kind::kMaps, "M2 own pid maps");
}

// M3: 别人的 pid → none；armed_pid 命中 → 该 pid 也认
void m3_other_pid_and_armed() {
    expect(nextvm::procspoof::match(params("/proc/999/status")) == Kind::kNone,
           "M3 other pid -> none");
    expect(nextvm::procspoof::match(params("/proc/777/status", 1000, 777)) == Kind::kStatus,
           "M3 armed pid -> status");
    expect(nextvm::procspoof::match(params("/proc/777/status", 1000, 0)) == Kind::kNone,
           "M3 armed_pid=0 -> none");
}

// M4: suspended / 未武装 → 全 none
void m4_suspended_or_unarmed() {
    expect(nextvm::procspoof::match(params("/proc/self/maps", 1000, 0, "com.x", true)) ==
               Kind::kNone,
           "M4 suspended -> none");
    expect(nextvm::procspoof::match(params("/proc/self/maps", 1000, 0, "")) == Kind::kNone,
           "M4 empty pkg -> none");
    expect(nextvm::procspoof::match(params(nullptr)) == Kind::kNone, "M4 null path -> none");
}

// M5: task/<tid>/cmdline —— 任意 tid 都替换
void m5_task_cmdline_any_tid() {
    expect(nextvm::procspoof::match(params("/proc/1000/task/1000/cmdline")) == Kind::kCmdline,
           "M5 task main cmdline");
    expect(nextvm::procspoof::match(params("/proc/1000/task/1234/cmdline")) == Kind::kCmdline,
           "M5 task worker cmdline");
}

// M6: task/<tid>/comm|status|stat —— 只对主线程（tid == pid）
void m6_task_comm_main_only() {
    expect(nextvm::procspoof::match(params("/proc/1000/task/1000/comm")) == Kind::kComm,
           "M6 task main comm");
    expect(nextvm::procspoof::match(params("/proc/1000/task/1234/comm")) == Kind::kNone,
           "M6 task worker comm -> none");
    expect(nextvm::procspoof::match(params("/proc/1000/task/1000/stat")) == Kind::kStat,
           "M6 task main stat");
    expect(nextvm::procspoof::match(params("/proc/1000/task/1234/status")) == Kind::kNone,
           "M6 task worker status -> none");
}

// M7: 未知叶子 / 非法前缀 → none
void m7_unknown() {
    expect(nextvm::procspoof::match(params("/proc/self/environ")) == Kind::kNone,
           "M7 unknown leaf -> none");
    expect(nextvm::procspoof::match(params("/data/data/com.example.app/files/x")) == Kind::kNone,
           "M7 non-proc path -> none");
}

// S1: status 的 Name 行替换（首行 / 中间行 / 不存在）
void s1_status_text() {
    const std::string first = "Name:\tm.nextvm.app:p0\nUid:\t10399\n";
    const std::string out1 = nextvm::procspoof::patch_status_text(first, "com.example.app");
    expect(out1 == "Name:\tcom.example.app\nUid:\t10399\n", "S1 Name on first line");

    const std::string mid = "Uid:\t10399\nName:\tm.nextvm.app:p0\nTracerPid:\t0\n";
    const std::string out2 = nextvm::procspoof::patch_status_text(mid, "com.example.app");
    expect(out2 == "Uid:\t10399\nName:\tcom.example.app\nTracerPid:\t0\n",
           "S1 Name in middle");

    const std::string none = "Uid:\t10399\nTracerPid:\t0\n";
    expect(nextvm::procspoof::patch_status_text(none, "com.example.app") == none,
           "S1 no Name line -> unchanged");
}

// S2/S3: stat 的 (comm) 替换
void s2_stat_text() {
    const std::string real = "1000 (m.nextvm.app:p0) S 1 1000 1000 0 -1\n";
    const std::string out = nextvm::procspoof::patch_stat_text(real, "com.example.app");
    expect(out == "1000 (com.example.app) S 1 1000 1000 0 -1\n", "S2 replace comm");
}

void s3_stat_text_edge() {
    // comm 里含空格/括号：以**最后**一个 ')' 为界（与原实现 rfind(')') 一致）
    const std::string real = "1000 (weird (x) name) S 1\n";
    const std::string out = nextvm::procspoof::patch_stat_text(real, "pkg");
    expect(out == "1000 (pkg) S 1\n", "S3 last ')' boundary");

    const std::string no_paren = "1000 no-paren S 1\n";
    expect(nextvm::procspoof::patch_stat_text(no_paren, "pkg") == no_paren,
           "S3 no '(' -> unchanged");

    const std::string unclosed = "1000 (unclosed S 1\n";
    expect(nextvm::procspoof::patch_stat_text(unclosed, "pkg") == unclosed,
           "S3 no ')' -> unchanged");
}

// P1: maps 计数口径 —— lines = 输入行数；hidden 与"输出里出现的行数"互补
void p1_maps_counts() {
    const std::string real =
        "7f0000000000-7f0000001000 r--p 00000000 fd:00 1234 /data/app/x/base.apk\n"
        "7f0000001000-7f0000002000 r-xp 00001000 fd:00 1235 [anon:dalvik]\n"
        "7f0000002000-7f0000003000 rw-p 00002000 fd:00 1236 [heap]\n";
    const auto r = nextvm::procspoof::transform_maps_text(real, "com.example.app");
    expect(r.lines == 3, "P1 counts all input lines");
    expect(r.hidden >= 0 && r.hidden <= r.lines, "P1 hidden within range");
}

// P2: 输出必须等于逐行 transform_maps_line 的结果（不重复规则）
void p2_maps_equals_transform() {
    const std::string pkg = "com.example.app";
    const std::string real =
        "7f0000000000-7f0000001000 r--p 00000000 fd:00 1234 /data/app/x/base.apk\n"
        "7f0000001000-7f0000002000 r-xp 00001000 fd:00 1235 [anon:dalvik]\n";
    const auto r = nextvm::procspoof::transform_maps_text(real, pkg);

    std::string expected;
    int hidden = 0;
    std::size_t pos = 0;
    while (pos < real.size()) {
        std::size_t nl = real.find('\n', pos);
        std::size_t end = (nl == std::string::npos) ? real.size() : nl + 1;
        const std::string line = real.substr(pos, end - pos);
        std::string out;
        if (nextvm::spoof::transform_maps_line(pkg, line.c_str(), out)) {
            expected += out;
        } else {
            ++hidden;
        }
        pos = end;
    }
    expect(r.text == expected, "P2 text equals per-line transform");
    expect(r.hidden == hidden, "P2 hidden equals per-line count");
}

// P3: 空输入
void p3_empty() {
    const auto r = nextvm::procspoof::transform_maps_text("", "com.example.app");
    expect(r.lines == 0 && r.hidden == 0 && r.text.empty(), "P3 empty input");
}

}  // namespace

int main() {
    m1_self_leaves();
    m2_own_pid();
    m3_other_pid_and_armed();
    m4_suspended_or_unarmed();
    m5_task_cmdline_any_tid();
    m6_task_comm_main_only();
    m7_unknown();
    s1_status_text();
    s2_stat_text();
    s3_stat_text_edge();
    p1_maps_counts();
    p2_maps_equals_transform();
    p3_empty();

    std::printf("proc_spoof: pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
