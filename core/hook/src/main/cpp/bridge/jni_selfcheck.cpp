// 模块 bridge/jni_selfcheck：JNI 导出符号自检（防止「漏 extern "C" / 缺 JNIEXPORT / 名字写错」的沉默失效）。
// nativeInit 里一次性 dlsym 自己的 .so，缺哪个就 LOGE 哪个；同时打印 resolved 计数。
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §6.5
#include "bridge_api.h"
#include "../log.h"

#include <dlfcn.h>

namespace {

const char* const kExpectedExports[] = {
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeInit",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeGetFsStats",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeGetHookStats",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativePatchNewlyLoaded",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeSetLibAllow",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeSetDiagRoots",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeSetLoadMonitor",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeGetFsRecent",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeResetFsStats",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeAddPathRedirection",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeRemovePathRedirection",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeClearPathRedirections",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeSpoofProcSelf",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeSetProcSpoofSuspended",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeReadRealMaps",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeSetProcessName",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeArmSeccompDiag",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeDumpConnectProbe",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeSpoofSystemProperty",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeHidePath",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeUnhidePath",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeCleanup",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeSetHostDataPrefix",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeSetVirtualDataRoot",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeGetRedirectCount",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeGetPropertySpoofCount",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeIsInitialized",
    "Java_com_nextvm_core_hook_NativeHookBridge_nativeInstallRuntimeLoadHook",
    "Java_com_nextvm_core_hook_JavaIoHooks_nativeInstall",
    "Java_com_nextvm_core_hook_JavaIoHooks_nativeGetStats",
    "Java_com_nextvm_core_hook_JavaIoHooks_nativeResetStats",
    "Java_com_nextvm_core_hook_JavaIoHooks_nativeGetRecent",
    "Java_com_nextvm_core_hook_JavaIoHooks_nativeClearRecent",
};

}  // namespace

void jni_selfcheck() {
    // RTLD_NOLOAD：只取已加载库的 handle（System.loadLibrary 已加载它）。
    // 注意：不调用 dlclose —— RTLD_NOLOAD 并不增加引用计数，dlclose 可能把本库卸掉。
    void* self = dlopen("libnextvm-native.so", RTLD_NOLOAD | RTLD_NOW);
    if (self == nullptr) {
        LOGW("jni-selfcheck: cannot open own handle (%s)", dlerror());
        return;
    }
    int total = 0;
    int ok = 0;
    for (const char* name : kExpectedExports) {
        ++total;
        if (dlsym(self, name) != nullptr) {
            ++ok;
        } else {
            LOGE("jni-selfcheck: MISSING export %s", name);
        }
    }
    LOGI("jni-selfcheck: %d/%d JNI exports resolved", ok, total);
}
