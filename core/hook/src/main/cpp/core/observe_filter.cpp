#include "observe_filter.h"

#include "lib_filter.h"

namespace nextvm {
namespace observe {

bool caller_is_observe_lib(const char* caller_basename, const char* allow_libs_csv) {
    if (caller_basename == nullptr || allow_libs_csv == nullptr) return false;
    if (allow_libs_csv[0] == '\0') return false;
    return nextvm::libfilter::list_matches(allow_libs_csv, caller_basename);
}

}  // namespace observe
}  // namespace nextvm
