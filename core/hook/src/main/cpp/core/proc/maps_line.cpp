#include "maps_line.h"

namespace nextvm {
namespace mapsline {

namespace {

unsigned hex_d(char ch) {
    if (ch >= '0' && ch <= '9') return static_cast<unsigned>(ch - '0');
    if (ch >= 'a' && ch <= 'f') return static_cast<unsigned>(ch - 'a' + 10);
    if (ch >= 'A' && ch <= 'F') return static_cast<unsigned>(ch - 'A' + 10);
    return 99u;
}

}  // namespace

bool parse(const char* line, Parsed* out) {
    if (line == nullptr || out == nullptr) return false;
    *out = Parsed();

    int k = 0;
    unsigned long start = 0;
    int start_digits = 0;
    while (line[k] != '\0' && line[k] != '-') {
        unsigned d = hex_d(line[k]);
        if (d > 15) return false;
        start = (start << 4) | d;
        start_digits++;
        k++;
    }
    if (start_digits == 0 || line[k] != '-') return false;  // 2026-12-15：非法行必须拒绝（maps_line_test bad line）
    k++;

    unsigned long end = 0;
    int end_digits = 0;
    while (line[k] != '\0' && line[k] != ' ') {
        unsigned d = hex_d(line[k]);
        if (d > 15) return false;
        end = (end << 4) | d;
        end_digits++;
        k++;
    }
    if (end_digits == 0 || line[k] != ' ') return false;
    k++;

    char perms[5] = {0, 0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        char c = line[k];
        if (c == '\0' || c == ' ') return false;
        if (c != 'r' && c != 'w' && c != 'x' && c != 'p' && c != 's' && c != '-') return false;
        perms[i] = c;
        k++;
    }
    if (line[k] != ' ' && line[k] != '\0') return false;

    // 跳过 offset / dev / inode 三个字段；剩余是 pathname（可能为空）
    int fields = 0;
    while (line[k] != '\0' && fields < 3) {
        while (line[k] == ' ') k++;
        while (line[k] != '\0' && line[k] != ' ') k++;
        fields++;
    }
    while (line[k] == ' ') k++;

    out->start = start;
    out->end = end;
    for (int i = 0; i < 5; i++) out->perms[i] = perms[i];
    out->pathname = line + k;
    return true;
}

bool is_exec(const Parsed& p) {
    return p.perms[2] == 'x' && p.end > p.start;
}

bool is_anon(const Parsed& p) {
    return p.pathname[0] == '\0' || p.pathname[0] == '[';
}

}  // namespace mapsline
}  // namespace nextvm
