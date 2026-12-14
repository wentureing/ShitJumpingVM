// 模块 bridge/：JNI 门面（33 个 Java_* 导出归一；只做参数转换 + 调子系统）
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §2 / §6.5
#ifndef NEXTVM_BRIDGE_API_H
#define NEXTVM_BRIDGE_API_H

// JNI 导出符号自检（nativeInit 里调一次）：用 RTLD_NOLOAD 拿自己的 handle，
// 逐个 dlsym 已知导出名 → 缺哪个直接 LOGE（防「漏 extern \"C\" / visibility」的沉默失效）。
// 定义在 bridge/jni_selfcheck.cpp。
void jni_selfcheck();

#endif  // NEXTVM_BRIDGE_API_H
