#include "diag_path.h"

#include <cstring>

namespace nextvm {
namespace diag {

namespace {

bool ends_with_slash(const char* s, size_t len) {
    return len > 0 && s[len - 1] == '/';
}

/** 前缀命中：要求 path 以 root 开头（root 已含结尾 '/'，天然防止 filesX 误命中）。 */
bool prefix_hit(const char* path, const char* root, size_t rootLen) {
    if (root == nullptr || rootLen == 0) return false;
    return std::strncmp(path, root, rootLen) == 0;
}

bool marker_hit(const char* path, const char* const* markers, int n) {
    if (markers == nullptr) return false;
    for (int i = 0; i < n; ++i) {
        const char* m = markers[i];
        if (m != nullptr && std::strstr(path, m) != nullptr) return true;
    }
    return false;
}

}  // namespace

int parse_roots(const char* csv, char* arena, size_t arenaSize, Roots* out) {
    if (out == nullptr) return 0;
    out->count = 0;
    if (csv == nullptr || arena == nullptr) return 0;

    size_t used = 0;
    const char* p = csv;
    while (*p != '\0' && out->count < kMaxRoots) {
        const char* comma = std::strchr(p, ',');
        const size_t len = comma != nullptr ? static_cast<size_t>(comma - p) : std::strlen(p);
        if (len > 0 && len < kMaxRootLen && ends_with_slash(p, len) && used + len + 1 <= arenaSize) {
            char* dst = arena + used;
            std::memcpy(dst, p, len);
            dst[len] = '\0';
            out->roots[out->count] = dst;
            out->lens[out->count] = len;
            out->count = static_cast<uint8_t>(out->count + 1);
            used += len + 1;
        }
        if (comma == nullptr) break;
        p = comma + 1;
    }
    return out->count;
}

DiagPathKind classify(const char* path, const Roots* roots, const char* const* markers, int markerCount) {
    if (path == nullptr || path[0] == '\0') return DiagPathKind::kNone;

    if (roots != nullptr && roots->count > 0) {
        for (uint8_t i = 0; i < roots->count; ++i) {
            if (prefix_hit(path, roots->roots[i], roots->lens[i])) return DiagPathKind::kNoTranslate;
        }
    }
    if (marker_hit(path, markers, markerCount)) return DiagPathKind::kCountOnly;
    return DiagPathKind::kNone;
}

const char* kind_name(DiagPathKind k) {
    switch (k) {
        case DiagPathKind::kNone: return "none";
        case DiagPathKind::kCountOnly: return "count-only";
        case DiagPathKind::kNoTranslate: return "no-translate";
    }
    return "?";
}

}  // namespace diag
}  // namespace nextvm
