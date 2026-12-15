// 模块 javaio/install（T7 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "javaio_api.h"
#include "../state/native_state.h"
#include "../log.h"
#include "../path/path_api.h"

#include <cstdio>
#include <cstring>
#include <string>

bool install_java_io_hooks(JNIEnv* env, bool translate) {
    java_io_ensure_real();
    g_java_io_translate.store(translate);

    jclass cls = env->FindClass("libcore/io/Linux");
    if (cls == nullptr) {
        LOGE("installJavaIoHooks: cannot find libcore/io/Linux");
        if (env->ExceptionCheck()) env->ExceptionClear();
        return false;
    }

    JNINativeMethod methods[] = {
        {const_cast<char*>("open"),
         const_cast<char*>("(Ljava/lang/String;II)Ljava/io/FileDescriptor;"),
         reinterpret_cast<void*>(hooked_java_linux_open)},
        {const_cast<char*>("access"),
         const_cast<char*>("(Ljava/lang/String;I)Z"),
         reinterpret_cast<void*>(hooked_java_linux_access)},
        // Java 层文件系统写/列举（系统库不在 GOT patch 范围，只能在这里拦）
        {const_cast<char*>("mkdir"),
         const_cast<char*>("(Ljava/lang/String;I)V"),
         reinterpret_cast<void*>(hooked_java_linux_mkdir)},
        {const_cast<char*>("unlink"),
         const_cast<char*>("(Ljava/lang/String;)V"),
         reinterpret_cast<void*>(hooked_java_linux_unlink)},
        // 2026-12-15：File.delete() 走 Libcore.os.remove → Linux.remove（AOSP libcore 无 delete0）
        {const_cast<char*>("remove"),
         const_cast<char*>("(Ljava/lang/String;)V"),
         reinterpret_cast<void*>(hooked_java_linux_remove)},
        // 2026-12-15：对照 AOSP libcore/io/Linux.java 补齐的路径型方法
        {const_cast<char*>("chmod"),
         const_cast<char*>("(Ljava/lang/String;I)V"),
         reinterpret_cast<void*>(hooked_java_linux_chmod)},
        {const_cast<char*>("link"),
         const_cast<char*>("(Ljava/lang/String;Ljava/lang/String;)V"),
         reinterpret_cast<void*>(hooked_java_linux_link)},
        {const_cast<char*>("symlink"),
         const_cast<char*>("(Ljava/lang/String;Ljava/lang/String;)V"),
         reinterpret_cast<void*>(hooked_java_linux_symlink)},
        {const_cast<char*>("readlink"),
         const_cast<char*>("(Ljava/lang/String;)Ljava/lang/String;"),
         reinterpret_cast<void*>(hooked_java_linux_readlink)},
        {const_cast<char*>("rename"),
         const_cast<char*>("(Ljava/lang/String;Ljava/lang/String;)V"),
         reinterpret_cast<void*>(hooked_java_linux_rename)},
        {const_cast<char*>("stat"),
         const_cast<char*>("(Ljava/lang/String;)Landroid/system/StructStat;"),
         reinterpret_cast<void*>(hooked_java_linux_stat)},
        {const_cast<char*>("lstat"),
         const_cast<char*>("(Ljava/lang/String;)Landroid/system/StructStat;"),
         reinterpret_cast<void*>(hooked_java_linux_lstat)},
        {const_cast<char*>("fstat"),
         const_cast<char*>("(Ljava/io/FileDescriptor;)Landroid/system/StructStat;"),
         reinterpret_cast<void*>(hooked_java_linux_fstat)},
    };

    // 逐个注册：批量 RegisterNatives 是全或无，失败时无法定位是哪个方法/什么异常。
    // 任何一个失败都打出来（含 ExceptionDescribe），并继续注册其余方法。
    const int kMethodCount = static_cast<int>(sizeof(methods) / sizeof(methods[0]));
    int registered = 0;
    for (int i = 0; i < kMethodCount; ++i) {
        jint one = env->RegisterNatives(cls, &methods[i], 1);
        if (one == JNI_OK) {
            registered++;
            LOGI("installJavaIoHooks: registered %s %s",
                 methods[i].name, methods[i].signature);
        } else {
            LOGE("installJavaIoHooks: FAILED %s %s code=%d",
                 methods[i].name, methods[i].signature, one);
            if (env->ExceptionCheck()) {
                env->ExceptionDescribe();
                env->ExceptionClear();
            }
        }
    }
    LOGI("installJavaIoHooks: %d/%d registered (translate=%d)",
         registered, kMethodCount, translate ? 1 : 0);
    const bool allOk = (registered == kMethodCount);
    env->DeleteLocalRef(cls);
    // ===== java.io.UnixFileSystem：File.listFiles / mkdirs / createNewFile 的真正底层 =====
    // 实测 dexdump：这三个都是 native 方法，且 File 不走 libcore.io.Linux。
    {
        jclass ufs = find_class_via_forname(env, "java/io/UnixFileSystem");
        if (ufs == nullptr) {
            LOGE("installJavaIoHooks: UnixFileSystem class not found");
        } else {
            JNINativeMethod ufsMethods[] = {
                {const_cast<char*>("list0"),
                 const_cast<char*>("(Ljava/io/File;)[Ljava/lang/String;"),
                 reinterpret_cast<void*>(hooked_ufs_list0)},
                {const_cast<char*>("createDirectory0"),
                 const_cast<char*>("(Ljava/io/File;)Z"),
                 reinterpret_cast<void*>(hooked_ufs_createDirectory0)},
                {const_cast<char*>("createFileExclusively0"),
                 const_cast<char*>("(Ljava/lang/String;)Z"),
                 reinterpret_cast<void*>(hooked_ufs_createFileExclusively0)},
                {const_cast<char*>("getBooleanAttributes0"),
                 const_cast<char*>("(Ljava/lang/String;)I"),
                 reinterpret_cast<void*>(hooked_ufs_getBooleanAttributes0)},
                {const_cast<char*>("getLastModifiedTime0"),
                 const_cast<char*>("(Ljava/io/File;)J"),
                 reinterpret_cast<void*>(hooked_ufs_getLastModifiedTime0)},
                {const_cast<char*>("setLastModifiedTime0"),
                 const_cast<char*>("(Ljava/io/File;J)Z"),
                 reinterpret_cast<void*>(hooked_ufs_setLastModifiedTime0)},
                {const_cast<char*>("setReadOnly0"),
                 const_cast<char*>("(Ljava/io/File;)Z"),
                 reinterpret_cast<void*>(hooked_ufs_setReadOnly0)},
                {const_cast<char*>("canonicalize0"),
                 const_cast<char*>("(Ljava/lang/String;Z)Ljava/lang/String;"),
                 reinterpret_cast<void*>(hooked_ufs_canonicalize0)},
                // 2026-12-15：对照 AOSP libcore UnixFileSystem.java —— 没有 delete0（File.delete 走
                // Libcore.os.remove → Linux.remove）；磁盘用量 native 名是 getSpace0。
                {const_cast<char*>("setPermission0"),
                 const_cast<char*>("(Ljava/io/File;IZZ)Z"),
                 reinterpret_cast<void*>(hooked_ufs_setPermission0)},
                {const_cast<char*>("getSpace0"),
                 const_cast<char*>("(Ljava/io/File;I)J"),
                 reinterpret_cast<void*>(hooked_ufs_getSpace)},
            };
            const int n = static_cast<int>(sizeof(ufsMethods) / sizeof(ufsMethods[0]));
            for (int i = 0; i < n; ++i) {
                jint one = env->RegisterNatives(ufs, &ufsMethods[i], 1);
                if (one == JNI_OK) {
                    LOGI("installJavaIoHooks: ufs registered %s %s",
                         ufsMethods[i].name, ufsMethods[i].signature);
                } else {
                    LOGE("installJavaIoHooks: ufs FAILED %s %s code=%d",
                         ufsMethods[i].name, ufsMethods[i].signature, one);
                    if (env->ExceptionCheck()) {
                        env->ExceptionDescribe();
                        env->ExceptionClear();
                    }
                }
            }
            env->DeleteLocalRef(ufs);
        }
    }

    if (!allOk) {
        LOGE("installJavaIoHooks: only %d/%d registered", registered, kMethodCount);
        return false;
    }
    LOGI("installJavaIoHooks: SUCCESS (translate=%d)", translate ? 1 : 0);
    return true;
}
