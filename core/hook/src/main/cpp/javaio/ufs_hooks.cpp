// 模块 javaio/ufs_hooks（T7 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "javaio_api.h"
#include "../state/native_state.h"
#include "../log.h"
#include "../path/path_api.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/statvfs.h>

jstring ufs_get_path(JNIEnv* env, jobject file) {
    if (file == nullptr) return nullptr;
    jclass fileCls = env->GetObjectClass(file);
    if (fileCls == nullptr) return nullptr;
    jmethodID getPath = env->GetMethodID(fileCls, "getPath", "()Ljava/lang/String;");
    env->DeleteLocalRef(fileCls);
    if (getPath == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }
    jstring p = static_cast<jstring>(env->CallObjectMethod(file, getPath));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return nullptr; }
    return p;
}

std::string canonicalize_logically(const std::string& p) {
    if (p.empty() || p[0] != '/') return p;   // 相对路径原样返回
    std::vector<std::string> segs;
    size_t i = 1;
    while (i <= p.size()) {
        size_t j = p.find('/', i);
        std::string seg = p.substr(i, (j == std::string::npos ? p.size() : j) - i);
        if (seg == "." || seg.empty()) {
            // 跳过
        } else if (seg == "..") {
            if (!segs.empty()) segs.pop_back();
        } else {
            segs.push_back(seg);
        }
        if (j == std::string::npos) break;
        i = j + 1;
    }
    std::string out;
    for (const auto& s : segs) {
        out += "/";
        out += s;
    }
    return out.empty() ? std::string("/") : out;
}

jstring hooked_ufs_canonicalize0(JNIEnv* env, jclass, jstring jpath, jboolean /*ignore*/) {
    if (jpath == nullptr) return nullptr;

    // 先拿「未翻译的原始输入」—— 合成路径要原样返回它的规范化形式。
    const char* rawChars = env->GetStringUTFChars(jpath, nullptr);
    if (rawChars == nullptr) return nullptr;
    std::string raw(rawChars);
    env->ReleaseStringUTFChars(jpath, rawChars);

    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    if (real.empty()) return jpath;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    if (translated) {
        // 合成路径分支：**绝不返回沙箱路径，也不抛异常**。
        //
        // 两条都不能做：
        //   * 返回 realpath 结果 -> 那是 <sandbox>/... 直接暴露沙箱
        //   * 失败抛 IOException   -> StorageManager.fixupAppDir 等调用方会报错
        //     （实测日志：Failed to get canonical path for
        //       /storage/emulated/0/Android/data/com.nextvm.app/files/logs）
        //
        // 返回「逻辑规范化后的原始路径」：与 realpath 结果同形、实际不存在、不泄露。
        std::string canonical = canonicalize_logically(raw);
        LOGI("ufs-alias canonicalize0 [synth]: %s -> %s", raw.c_str(), canonical.c_str());
        return env->NewStringUTF(canonical.c_str());
    }

    // 非合成路径：保持 AOSP 语义（realpath 失败抛 IOException）
    char buf[PATH_MAX];
    const char* got = ::realpath(real.c_str(), buf);
    if (got == nullptr) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("canonicalize0", real.c_str(), err, 0);
        java_io_throw_ioexception(env, real.c_str(), err);
        return nullptr;
    }
    return env->NewStringUTF(buf);
}

jobjectArray hooked_ufs_list0(JNIEnv* env, jclass, jobject file) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return nullptr;

    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return nullptr;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    DIR* d = (real_opendir != nullptr) ? real_opendir(real.c_str()) : ::opendir(real.c_str());
    if (d == nullptr) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("list0", real.c_str(), err, 0);
        // AOSP 的 list0 失败返回 null（File.list/listFiles 随后返回 null）
        return nullptr;
    }

    std::vector<std::string> names;
    for (;;) {
        errno = 0;
        struct dirent64* e = readdir64(d);   // AOSP 用 readdir64；用 readdir 会在 64 位上有 ABI 不匹配
        if (e == nullptr) {
            // readdir 返回 null 有两种情况：遍历结束（errno 不动/为 0），或出错。
            // 旧实现直接 break，把错误当成「目录为空」—— 这是「文件在但列表空」的
            // 一个可疑根因，所以这里必须把 errno 打出来。
            if (errno != 0) {
                int rd_err = errno;
                LOGE("ufs list0: readdir err=%d (%s) on %s", rd_err, strerror(rd_err), real.c_str());
                g_java_io_fs_fail.fetch_add(1);
                java_io_record("list0", real.c_str(), rd_err, 0);
            }
            break;
        }
        const char* n = e->d_name;
        if (n == nullptr) continue;
        if (strcmp(n, ".") == 0 || strcmp(n, "..") == 0) continue;
        names.emplace_back(n);
    }
    closedir(d);

    jclass strCls = env->FindClass("java/lang/String");
    if (strCls == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }
    jobjectArray arr = env->NewObjectArray(static_cast<jsize>(names.size()), strCls, nullptr);
    env->DeleteLocalRef(strCls);
    if (arr == nullptr) return nullptr;
    for (size_t k = 0; k < names.size(); ++k) {
        jstring s = env->NewStringUTF(names[k].c_str());
        if (s != nullptr) {
            env->SetObjectArrayElement(arr, static_cast<jsize>(k), s);
            env->DeleteLocalRef(s);
        }
    }
    if (translated) java_io_record("list0", real.c_str(), 0, 0);
    // 诊断：list0 是 File.listFiles 的唯一入口，必须能看到它拿到的路径和结果数。
    // 之前 java_io_record 只记「命中翻译」与「失败」，成功的 list0 完全不可见，
    // 导致「via 看不见离线页面」无法区分是「没列举」还是「列举为空」。
    LOGI("ufs list0%s: %s -> %zu entries%s", translated ? " [xlat]" : "",
         real.c_str(), names.size(), names.empty() ? " (EMPTY)" : "");
    return arr;
}

jboolean hooked_ufs_createDirectory0(JNIEnv* env, jclass, jobject file) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return JNI_FALSE;

    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return JNI_FALSE;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    int r;
    do {
        // AOSP: UnixFileSystem_md.c 用 mkdir(path, 0777)；umask 会再裁剪
        r = (real_mkdir != nullptr) ? real_mkdir(real.c_str(), 0777)
                                    : ::mkdir(real.c_str(), 0777);
    } while (r == -1 && errno == EINTR);

    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("createDirectory0", real.c_str(), err, 0);
        return JNI_FALSE;   // AOSP: 失败返回 false，不抛异常
    }
    if (translated) java_io_record("createDirectory0", real.c_str(), 0, 0);
    return JNI_TRUE;
}

jboolean hooked_ufs_createFileExclusively0(JNIEnv* env, jclass, jstring jpath) {
    if (jpath == nullptr) return JNI_FALSE;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    if (real.empty()) return JNI_FALSE;

    // AOSP: if (strcmp(path, "/")) —— 根目录直接跳过，不尝试创建
    if (real == "/") return JNI_FALSE;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    int fd;
    do {
        fd = ::open(real.c_str(), O_RDWR | O_CREAT | O_EXCL, 0666);
    } while (fd == -1 && errno == EINTR);

    if (fd == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("createFileExclusively0", real.c_str(), err, 0);
        // AOSP: if (errno != EEXIST) JNU_ThrowIOExceptionWithLastError
        // 即 EEXIST 静默返回 false，其余失败要抛 IOException
        if (err != EEXIST) {
            java_io_throw_ioexception(env, real.c_str(), err);
        }
        return JNI_FALSE;
    }
    // AOSP: if (close(fd) == -1) JNU_ThrowIOExceptionWithLastError
    if (::close(fd) == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("createFileExclusively0", real.c_str(), err, 0);
        java_io_throw_ioexception(env, real.c_str(), err);
        return JNI_FALSE;
    }
    if (translated) java_io_record("createFileExclusively0", real.c_str(), 0, 0);
    return JNI_TRUE;
}

jint hooked_ufs_getBooleanAttributes0(JNIEnv* env, jclass, jstring jpath) {
    if (jpath == nullptr) return 0;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    if (real.empty()) return 0;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    struct stat st;
    int r;
    do {
        r = (real_stat != nullptr) ? real_stat(real.c_str(), &st) : ::stat(real.c_str(), &st);
    } while (r == -1 && errno == EINTR);

    if (r == -1) {
        int err = errno;
        // ENOENT / ENOTDIR 是"正常的不存在"，不算失败，也别刷环形缓冲
        if (err != ENOENT && err != ENOTDIR) {
            g_java_io_fs_fail.fetch_add(1);
            java_io_record("getBooleanAttributes0", real.c_str(), err, 0);
        }
        return 0;
    }

    int attrs = 0x01;                                   // BA_EXISTS
    if (S_ISREG(st.st_mode)) attrs |= 0x02;              // BA_REGULAR
    if (S_ISDIR(st.st_mode)) attrs |= 0x04;              // BA_DIRECTORY
    // AOSP 的 getBooleanAttributes0 只返回 EXISTS | REGULAR | DIRECTORY，
    // 不返回 BA_HIDDEN —— File.isHidden() 在 Java 层用 getName().startsWith(".") 判断。
    // 这里曾错误地加了 0x08，会让 File.isHidden() 看到错误结果。
    if (translated) java_io_record("getBooleanAttributes0", real.c_str(), 0, attrs);
    return static_cast<jint>(attrs);
}

jlong hooked_ufs_getLastModifiedTime0(JNIEnv* env, jclass, jobject file) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return 0;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return 0;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    struct stat st;
    int r;
    do {
        r = (real_stat != nullptr) ? real_stat(real.c_str(), &st) : ::stat(real.c_str(), &st);
    } while (r == -1 && errno == EINTR);

    if (r == -1) {
        return 0;   // AOSP: 失败返回 0，不抛
    }
    jlong ms = static_cast<jlong>(st.st_mtim.tv_sec) * 1000
             + static_cast<jlong>(st.st_mtim.tv_nsec) / 1000000;
    if (translated) java_io_record("getLastModifiedTime0", real.c_str(), 0, 0);
    return ms;
}

jboolean hooked_ufs_setLastModifiedTime0(JNIEnv* env, jclass, jobject file, jlong time) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return JNI_FALSE;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return JNI_FALSE;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    struct stat st;
    if ((real_stat != nullptr ? real_stat(real.c_str(), &st) : ::stat(real.c_str(), &st)) != 0) {
        return JNI_FALSE;
    }
    struct timeval tv[2];
    tv[0].tv_sec = st.st_atim.tv_sec;          // 保留 atime
    tv[0].tv_usec = st.st_atim.tv_nsec / 1000;
    tv[1].tv_sec = static_cast<time_t>(time / 1000);
    tv[1].tv_usec = static_cast<suseconds_t>((time % 1000) * 1000);
    if (::utimes(real.c_str(), tv) != 0) {
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("setLastModifiedTime0", real.c_str(), errno, 0);
        return JNI_FALSE;
    }
    if (translated) java_io_record("setLastModifiedTime0", real.c_str(), 0, 0);
    return JNI_TRUE;
}

jboolean hooked_ufs_setReadOnly0(JNIEnv* env, jclass, jobject file) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return JNI_FALSE;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return JNI_FALSE;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    struct stat st;
    if ((real_stat != nullptr ? real_stat(real.c_str(), &st) : ::stat(real.c_str(), &st)) != 0) {
        return JNI_FALSE;
    }
    mode_t mode = st.st_mode & ~(S_IWUSR | S_IWGRP | S_IWOTH);
    if (::chmod(real.c_str(), mode) != 0) {
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("setReadOnly0", real.c_str(), errno, 0);
        return JNI_FALSE;
    }
    if (translated) java_io_record("setReadOnly0", real.c_str(), 0, 0);
    return JNI_TRUE;
}

// ===== 2026-12-15：W41 实测缺失的 3 个 UnixFileSystem native 方法（骨架已填内容） =====

jboolean hooked_ufs_delete0(JNIEnv* env, jclass, jobject file) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return JNI_FALSE;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return JNI_FALSE;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    int r = (real_unlink != nullptr) ? real_unlink(real.c_str()) : ::unlink(real.c_str());
    if (r != 0) {
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("delete0", real.c_str(), errno, 0);
        return JNI_FALSE;
    }
    if (translated) java_io_record("delete0", real.c_str(), 0, 0);
    return JNI_TRUE;
}

jboolean hooked_ufs_setPermission0(JNIEnv* env, jclass, jobject file, jint mode,
                                   jboolean /*ownerOnly*/, jboolean /*override*/) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return JNI_FALSE;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return JNI_FALSE;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    if (::chmod(real.c_str(), static_cast<mode_t>(mode & 07777)) != 0) {
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("setPermission0", real.c_str(), errno, 0);
        return JNI_FALSE;
    }
    if (translated) java_io_record("setPermission0", real.c_str(), 0, 0);
    return JNI_TRUE;
}

jlong hooked_ufs_getSpace(JNIEnv* env, jclass, jobject file, jint kind) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return 0;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return 0;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    struct statvfs st;
    if (::statvfs(real.c_str(), &st) != 0) {
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("getSpace", real.c_str(), errno, 0);
        return 0;
    }
    unsigned long long blocks = 0;
    if (kind == 0) blocks = st.f_blocks;
    else if (kind == 1) blocks = st.f_bfree;
    else blocks = st.f_bavail;
    return static_cast<jlong>(blocks * static_cast<unsigned long long>(st.f_frsize));
}
