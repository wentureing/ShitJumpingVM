// 模块 log：native 侧日志宏（与原 native-hook.cpp 顶部的定义逐字一致）。
#ifndef NEXTVM_NATIVE_LOG_H
#define NEXTVM_NATIVE_LOG_H

#include <android/log.h>

#define LOG_TAG "NextVM-Native"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// JNI 导出首次调用日志（每函数只打一次；每次调用仅一次 bool 判断，不是热路径）。
// 目的：产物里能确认「哪个 JNI 方法真的被 Kotlin 调到了」，防沉默失效。
#define JNI_ENTRY_ONCE(tag)                          \
    do {                                             \
        static bool once_ = false;                   \
        if (!once_) {                                \
            once_ = true;                            \
            LOGI("jni: %s called", tag);             \
        }                                            \
    } while (0)

#endif  // NEXTVM_NATIVE_LOG_H
