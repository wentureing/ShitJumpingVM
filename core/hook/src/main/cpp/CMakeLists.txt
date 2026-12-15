cmake_minimum_required(VERSION 3.22)
project(nextvm-native-hook LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Visibility: only export JNI functions
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)

# Main hook library — outputs libnextvm-native.so to match System.loadLibrary("nextvm-native")
add_library(nextvm-native SHARED
    native-hook.cpp
    core/path/path_rules.cpp
    core/path/gateway.cpp
    core/path/path_pattern.cpp
    core/path/path_spoof.cpp
    core/lib/lib_filter.cpp
    core/path/diag_path.cpp
    core/lib/got_patch.cpp
    core/proc/proc_spoof.cpp
    core/lib/lib_name.cpp
    core/lib/observe_filter.cpp
    core/proc/maps_line.cpp
    # ---- 骨架（T0）：目录与文件占位，实现按 T3–T9 批次搬迁 ----
    # 设计：docs/设计/设计-native目录化与模块化-20261214.md
    state/native_state.cpp
    bridge/bridge_common.cpp
    bridge/jni_selfcheck.cpp
    bridge/bridge_redirect.cpp
    bridge/bridge_seccomp.cpp
    bridge/bridge_java_io.cpp
    bridge/bridge_install.cpp
    hooks/io_hooks.cpp
    hooks/fs_hooks.cpp
    hooks/loader_hooks.cpp
    hooks/proc_hooks.cpp
    hooks/net_hooks.cpp
    install/plt_install.cpp
    install/late_patch.cpp
    install/runtime_load.cpp
    procspoof/spoof_content.cpp
    procspoof/spoof_fd.cpp
    path/redirect.cpp
    seccomp/seccomp_core.cpp
    seccomp/filter/filter_install.cpp
    seccomp/filter/filter_attr.cpp
    seccomp/handler/sc_handle.cpp
    seccomp/handler/sc_serve_maps.cpp
    seccomp/handler/sc_serve_notif.cpp
    seccomp/handler/sc_v91.cpp
    seccomp/arm/sc_arm.cpp
    seccomp/arm/sc_supervisor.cpp
    seccomp/arm/sc_watchdog.cpp
    seccomp/segvw/segvw.cpp
    seccomp/notify/notify_util.cpp
    javaio/refs.cpp
    javaio/linux_hooks.cpp
    javaio/ufs_hooks.cpp
    javaio/install.cpp
    javaio/nio2_hooks.cpp
    diag/prop_trace.cpp
    diag/libc_trace.cpp
    diag/observe.cpp
    diag/fs_stats.cpp
    diag/hook_stats.cpp
)

# Link against Android log + dynamic linker
target_link_libraries(nextvm-native
    log     # __android_log_print
    dl      # dlsym, dlopen
)

# Compiler flags
target_compile_options(nextvm-native PRIVATE
    -Wall
    -Wextra
    -Werror=return-type
    -fno-exceptions
    -fno-rtti
    -O2
)

# 16KB page alignment for Android 15+ (CRITICAL)
target_link_options(nextvm-native PRIVATE
    -Wl,-z,max-page-size=16384
)
