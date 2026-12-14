// host 侧向量测试：直接编译 core/diag_path.cpp（不需要 Android SDK/NDK）。
//
// 固定的是"哪条路径永不翻译"这条判定 —— 误判会让 guest 数据也被豁免翻译
// （隔离直接失效），是本项目里后果最严重的一类回归。
//
// 用法：diag_path_test <diag_path_vectors.tsv>
// 向量格式：path<TAB>csvRoots<TAB>markerCsv<TAB>expectKind
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "path/diag_path.h"

namespace {

std::vector<std::string> splitTabs(const std::string& line) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : line) {
        if (c == '\t') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

std::vector<std::string> splitCommas(const std::string& s) {
    std::vector<std::string> out;
    if (s.empty() || s == "-") return out;
    std::string cur;
    for (char c : s) {
        if (c == ',') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

const char* norm(const std::string& s) {
    static const char* kEmpty = "";
    return s.empty() ? kEmpty : s.c_str();
}

int run(const char* tsvPath) {
    std::ifstream in(tsvPath);
    if (!in) {
        std::cerr << "cannot open " << tsvPath << "\n";
        return 2;
    }

    int total = 0;
    int failed = 0;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        const auto f = splitTabs(line);
        if (f.size() != 4) {
            std::cerr << "bad vector (want 4 cols): " << line << "\n";
            ++failed;
            continue;
        }
        ++total;

        // roots
        char arena[nextvm::diag::kMaxRoots * nextvm::diag::kMaxRootLen];
        nextvm::diag::Roots roots;
        nextvm::diag::parse_roots(norm(f[1]), arena, sizeof(arena), &roots);

        // markers
        const auto markers = splitCommas(f[2]);
        std::vector<const char*> markerPtrs;
        markerPtrs.reserve(markers.size());
        for (const auto& m : markers) markerPtrs.push_back(m.c_str());

        const auto got = nextvm::diag::classify(
                norm(f[0]), &roots, markerPtrs.empty() ? nullptr : markerPtrs.data(),
                static_cast<int>(markerPtrs.size()));

        if (nextvm::diag::kind_name(got) != f[3]) {
            std::cerr << "FAIL  path=" << f[0] << "\n       want=" << f[3]
                      << " got=" << nextvm::diag::kind_name(got) << "\n";
            ++failed;
        }
    }

    std::cout << "diag_path: " << (total - failed) << "/" << total << " passed\n";
    return failed == 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: diag_path_test <vectors.tsv>\n";
        return 2;
    }
    return run(argv[1]);
}
