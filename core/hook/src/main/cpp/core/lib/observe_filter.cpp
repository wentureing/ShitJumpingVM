#include "observe_filter.h"

#include "lib_filter.h"

namespace nextvm {
namespace observe {

bool caller_is_observe_lib(const char* caller_basename, const char* allow_libs_csv) {
    if (caller_basename == nullptr || allow_libs_csv == nullptr) return false;
    if (allow_libs_csv[0] == '\0') return false;
    return nextvm::libfilter::list_matches(allow_libs_csv, caller_basename);
}

bool path_is_observe(const char* path, const char* allow_paths_csv) {
    if (path == nullptr || allow_paths_csv == nullptr) return false;
    if (allow_paths_csv[0] == '\0') return false;
    return nextvm::libfilter::list_matches(allow_paths_csv, path);
}

}  // namespace observe
}  // namespace nextvm
