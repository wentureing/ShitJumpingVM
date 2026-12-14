#include "lib_name.h"

#include <cstdio>
#include <cstring>

namespace nextvm {
namespace libname {

void basename_of(const char* path, char* out, size_t cap) {
    if (out == nullptr || cap == 0) return;
    out[0] = '\0';
    if (path == nullptr) return;

    const char* bang = std::strstr(path, "!/");   // APK 内路径：只取 "!/" 之后
    const char* s = (bang != nullptr) ? bang + 2 : path;
    const char* slash = std::strrchr(s, '/');
    const char* name = (slash != nullptr) ? slash + 1 : s;
    std::snprintf(out, cap, "%s", name);
}

bool tail_match(const char* dlpi_name, const char* want_basename) {
    if (dlpi_name == nullptr || want_basename == nullptr) return false;
    const size_t n = std::strlen(dlpi_name);
    const size_t w = std::strlen(want_basename);
    if (w == 0 || n <= w) return false;
    if (std::strcmp(dlpi_name + (n - w), want_basename) != 0) return false;
    return dlpi_name[n - w - 1] == '/';
}

}  // namespace libname
}  // namespace nextvm
