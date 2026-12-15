// 模块 javaio/nio2_hooks（2026-12-15 骨架；**未接入** install.cpp —— 不注册 RegisterNatives，行为零变化）
//
// 目标：NIO2（java.nio.file，API 26+）的 native 层 sun.nio.fs.UnixNativeDispatcher 最小集。
// 签名对照 AOSP：tools/tmp/libcore-src/ojluni/src/main/java/sun/nio/fs/UnixNativeDispatcher.java
// 特点：全部走 long pathAddress（NativeBuffer 里的 C 字符串地址），不是 jstring；
//       输出参数是 Java 对象（UnixFileAttributes / UnixFileStoreAttributes）。
// TODO(2026-12-15)：接入前先确认 NativeBuffer 地址读取方式（(*char)address）与错误契约（UnixException）。
//
// 路线约定（2026-12-15 讨论）：NIO2 **优先考虑 Java 入口层 hook**（Path.of / Paths.get /
// FileChannel.open / FileSystemProvider —— 社区 StorageRedirect 的做法），而不是本文件的
// UnixNativeDispatcher native 层（long pathAddress + UnixFileAttributes 出参，成本高面大）。
// 本骨架仅作 native 路线的最小备份，未接入 install.cpp。
#include "javaio_api.h"
#include "../state/native_state.h"
#include "../log.h"

// TODO: open0(long pathAddress, int flags, int mode) -> int fd
jint hooked_nio2_open0(JNIEnv* env, jclass, jlong pathAddress, jint flags, jint mode) {
    (void)env; (void)pathAddress; (void)flags; (void)mode;
    return -1;
}

// TODO: stat1(long pathAddress) -> int（size/属性探测；返回 0 或属性位掩码，见 AOSP stat1）
jint hooked_nio2_stat1(JNIEnv* env, jclass, jlong pathAddress) {
    (void)env; (void)pathAddress;
    return 0;
}

// TODO: lstat0(long pathAddress, UnixFileAttributes attrs) -> void（写 attrs 对象）
void hooked_nio2_lstat0(JNIEnv* env, jclass, jlong pathAddress, jobject attrs) {
    (void)env; (void)pathAddress; (void)attrs;
}

// TODO: mkdir0(long pathAddress, int mode) -> void
void hooked_nio2_mkdir0(JNIEnv* env, jclass, jlong pathAddress, jint mode) {
    (void)env; (void)pathAddress; (void)mode;
}

// TODO: unlink0(long pathAddress) -> void
void hooked_nio2_unlink0(JNIEnv* env, jclass, jlong pathAddress) {
    (void)env; (void)pathAddress;
}

// TODO: readlink0(long pathAddress) -> byte[]（成功返回目标字节数组；失败抛 UnixException）
jbyteArray hooked_nio2_readlink0(JNIEnv* env, jclass, jlong pathAddress) {
    (void)env; (void)pathAddress;
    return nullptr;
}
