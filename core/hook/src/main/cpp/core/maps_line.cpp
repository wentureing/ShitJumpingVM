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
    while (line[k] != '\0' && line[k] != '-') {
        unsigned d = hex_d(line[k++]);
        if (d > 15) break;
        start = (start << 4) | d;
    }

    unsigned long end = 0;
    if (line[k] == '-') {
        k++;
        while (line[k] != '\0' && line[k] != ' ') {
            unsigned d = hex_d(line[k++]);
            if (d > 15) break;
            end = (end << 4) | d;
        }
    }

    if (line[k] == ' ') k++;
    char perms[5] = {0, 0, 0, 0, 0};
    int pi = 0;
    while (pi < 4 && line[k] != '\0' && line[k] != ' ') perms[pi++] = line[k++];
    perms[pi] = '\0';
    if (pi != 4) return false;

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
