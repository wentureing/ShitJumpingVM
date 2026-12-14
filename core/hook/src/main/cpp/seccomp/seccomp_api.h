// 模块 seccomp/：seccomp（USR_NOTIF + SIGSYS）—— 三级目录：filter/handler/arm/segvw/notify
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §2（对外声明在对应搬迁批次逐个填入）
#ifndef NEXTVM_SECCOMP_API_H
#define NEXTVM_SECCOMP_API_H

// ---- 目前在 native-hook.cpp 的 seccomp 入口（T8 才搬实现）----
#ifdef __cplusplus
extern "C" {
#endif
void sc_refresh_modules();
#ifdef __cplusplus
}
#endif
#endif  // NEXTVM_SECCOMP_API_H
