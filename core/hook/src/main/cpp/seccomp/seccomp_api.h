// 模块 seccomp/：seccomp（USR_NOTIF + SIGSYS）—— 三级目录：filter/handler/arm/segvw/notify
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §2（对外声明在对应搬迁批次逐个填入）
#ifndef NEXTVM_SECCOMP_API_H
#define NEXTVM_SECCOMP_API_H

#ifdef __cplusplus
extern "C" {
#endif
void sc_refresh_modules();
#ifdef __cplusplus
}
#endif

// T8：arm 入口（定义在 seccomp/seccomp_core.cpp 全局作用域；nativeArmSeccompDiag 调用）
int sc_arm(const char* log_path);

#endif  // NEXTVM_SECCOMP_API_H
