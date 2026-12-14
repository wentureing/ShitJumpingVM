// 模块 log：native 侧日志宏（与原 native-hook.cpp 顶部的定义逐字一致）。
#ifndef NEXTVM_NATIVE_LOG_H
#define NEXTVM_NATIVE_LOG_H

#include <android/log.h>

#define LOG_TAG "NextVM-Native"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

#endif  // NEXTVM_NATIVE_LOG_H
