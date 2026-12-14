// 模块 install/：GOT/PLT 安装 · 延迟 patch · Runtime.nativeLoad hook 对外声明（T4）。
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §2
#ifndef NEXTVM_INSTALL_API_H
#define NEXTVM_INSTALL_API_H

#include <cstddef>
#include <jni.h>
#include <link.h>

// ---- install/plt_install.cpp ----
bool install_plt_hooks();
int install_hooks_callback(struct dl_phdr_info* info, size_t size, void* data);
bool patch_library_got(uintptr_t base_addr, const char* lib_name,
                       const ElfW(Dyn)* dynamic, const char* only_symbol = nullptr);

// ---- install/late_patch.cpp ----
enum class JustLoadedResult { kPatched, kLocked, kNotFound };
void patch_newly_loaded_libraries();
JustLoadedResult patch_just_loaded(const char* filename);
void repatch_loaded_libs();
void request_patch_pass();
void start_patch_thread_once();
bool is_graphics_load(const char* filename);
bool should_request_pass_for(const char* dlopen_name);

// ---- install/runtime_load.cpp ----
bool installNativeLoadHook(JNIEnv* env);

#endif  // NEXTVM_INSTALL_API_H
