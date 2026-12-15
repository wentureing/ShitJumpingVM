// 模块 javaio/linux_hooks（T7 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "javaio_api.h"
#include "../state/native_state.h"
#include "../log.h"
#include "../path/path_api.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <limits.h>

jobject hooked_java_linux_open(JNIEnv* env, jclass, jstring path,
                                      jint flags, jint mode) {
    if (path == nullptr) {
        // AOSP 抛 NullPointerException；绝不能返回 null ——
        // IoUtils.canOpenReadOnly 会对返回值调 Os.close()，close(null) 在
        // BlockGuardOs 里触发 fd.isSocket$() -> NPE -> FATAL EXCEPTION: main。
        java_io_throw_npe(env, "open: path == null");
        return nullptr;
    }
    std::string real;
    bool translated = false;
    java_io_resolve(env, path, &real, &translated);
    if (real.empty()) {
        // 同上：必须抛 ErrnoException 让调用方 catch，而不是返回 null
        java_io_throw_errno(env, "open", EINVAL, "");
        return nullptr;
    }

    // 容器自己的诊断文件：单独计数，既不计入 total（否则指标里混入日志自身写入），
    // 也不占日志配额（否则会把真正想看的 guest 访问挤掉）
    if (is_container_diag_path(real)) {
        g_java_io_diag_open.fetch_add(1);
    } else {
        g_java_io_open_total.fetch_add(1);
        int n = ++g_java_io_open_logs;
        if (n <= 200) {
            LOGI("JavaIo open%s: %s (flags=0x%x)",
                 translated ? " [xlat]" : "", real.c_str(),
                 static_cast<unsigned>(flags));
        }
    }

    // v148：与 AOSP 一致 —— EINTR 重试
    int fd;
    do {
        fd = ::open(real.c_str(), flags, mode);
    } while (fd == -1 && errno == EINTR);

    if (fd == -1) {
        int err = errno;
        g_java_io_open_fail.fetch_add(1);
        java_io_record("open", real.c_str(), err, flags);
        // v148：抛 ErrnoException（AOSP 行为），而不是 FileNotFoundException
        java_io_throw_errno(env, "open", err, real.c_str());
        return nullptr;
    }
    if (translated) {
        java_io_record("open", real.c_str(), 0, flags);
    }
    return java_io_make_fd(env, fd);
}

jboolean hooked_java_linux_access(JNIEnv* env, jclass, jstring path, jint mode) {
    if (path == nullptr) {
        java_io_throw_npe(env, "access: path == null");
        return JNI_FALSE;
    }
    std::string real;
    bool translated = false;
    java_io_resolve(env, path, &real, &translated);
    if (real.empty()) {
        java_io_throw_errno(env, "access", EINVAL, "");
        return JNI_FALSE;
    }

    int rc;
    do {
        rc = ::access(real.c_str(), mode);
    } while (rc == -1 && errno == EINTR);

    if (rc == -1) {
        int err = errno;
        if (translated) {
            java_io_record("access", real.c_str(), err, mode);
        }
        // v148：AOSP 的 Linux.access 失败时抛 ErrnoException（不是返回 false）
        java_io_throw_errno(env, "access", err, real.c_str());
        return JNI_FALSE;
    }
    return JNI_TRUE;
}

void hooked_java_linux_mkdir(JNIEnv* env, jclass, jstring path, jint mode) {
    if (path == nullptr) { java_io_throw_npe(env, "path == null"); return; }
    std::string real;
    bool translated = false;
    java_io_resolve(env, path, &real, &translated);
    if (real.empty()) return;
    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);
    int r;
    do {
        r = (real_mkdir != nullptr) ? real_mkdir(real.c_str(), static_cast<mode_t>(mode))
                                    : ::mkdir(real.c_str(), static_cast<mode_t>(mode));
    } while (r == -1 && errno == EINTR);
    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("mkdir", real.c_str(), err, mode);
        java_io_throw_errno(env, "mkdir", err, real.c_str());
    }
}

void hooked_java_linux_unlink(JNIEnv* env, jclass, jstring path) {
    if (path == nullptr) { java_io_throw_npe(env, "pathname == null"); return; }
    std::string real;
    bool translated = false;
    java_io_resolve(env, path, &real, &translated);
    if (real.empty()) return;
    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);
    int r;
    do {
        r = (real_unlink != nullptr) ? real_unlink(real.c_str()) : ::unlink(real.c_str());
    } while (r == -1 && errno == EINTR);
    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("unlink", real.c_str(), err, 0);
        java_io_throw_errno(env, "unlink", err, real.c_str());
    }
}

void hooked_java_linux_remove(JNIEnv* env, jclass, jstring path) {
    if (path == nullptr) { java_io_throw_npe(env, "path == null"); return; }
    std::string real;
    bool translated = false;
    java_io_resolve(env, path, &real, &translated);
    if (real.empty()) return;
    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);
    int r;
    do {
        r = ::remove(real.c_str());
    } while (r == -1 && errno == EINTR);
    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("remove", real.c_str(), err, 0);
        java_io_throw_errno(env, "remove", err, real.c_str());
    }
}

void hooked_java_linux_chmod(JNIEnv* env, jclass, jstring path, jint mode) {
    if (path == nullptr) { java_io_throw_npe(env, "path == null"); return; }
    std::string real;
    bool translated = false;
    java_io_resolve(env, path, &real, &translated);
    if (real.empty()) return;
    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);
    int r;
    do {
        r = ::chmod(real.c_str(), static_cast<mode_t>(mode));
    } while (r == -1 && errno == EINTR);
    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("chmod", real.c_str(), err, 0);
        java_io_throw_errno(env, "chmod", err, real.c_str());
    }
}

static void java_io_link_common(JNIEnv* env, jstring oldPath, jstring newPath, bool symbolic) {
    if (oldPath == nullptr || newPath == nullptr) {
        java_io_throw_npe(env, "oldPath/newPath == null");
        return;
    }
    std::string oldR, newR;
    bool t1 = false, t2 = false;
    java_io_resolve(env, oldPath, &oldR, &t1);
    java_io_resolve(env, newPath, &newR, &t2);
    if (oldR.empty() || newR.empty()) return;
    g_java_io_fs_total.fetch_add(1);
    if (t1 || t2) g_java_io_fs_translated.fetch_add(1);
    int r;
    do {
        r = symbolic ? ::symlink(oldR.c_str(), newR.c_str())
                     : ::link(oldR.c_str(), newR.c_str());
    } while (r == -1 && errno == EINTR);
    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record(symbolic ? "symlink" : "link", newR.c_str(), err, 0);
        java_io_throw_errno(env, symbolic ? "symlink" : "link", err, newR.c_str());
    }
}

void hooked_java_linux_link(JNIEnv* env, jclass, jstring oldPath, jstring newPath) {
    java_io_link_common(env, oldPath, newPath, false);
}

void hooked_java_linux_symlink(JNIEnv* env, jclass, jstring oldPath, jstring newPath) {
    java_io_link_common(env, oldPath, newPath, true);
}

jstring hooked_java_linux_readlink(JNIEnv* env, jclass, jstring path) {
    if (path == nullptr) { java_io_throw_npe(env, "path == null"); return nullptr; }
    std::string real;
    bool translated = false;
    java_io_resolve(env, path, &real, &translated);
    if (real.empty()) return nullptr;
    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);
    char buf[PATH_MAX];
    ssize_t n = ::readlink(real.c_str(), buf, sizeof(buf) - 1);
    if (n < 0) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("readlink", real.c_str(), err, 0);
        java_io_throw_errno(env, "readlink", err, real.c_str());
        return nullptr;
    }
    buf[n] = '\0';
    return env->NewStringUTF(buf);
}

void hooked_java_linux_rename(JNIEnv* env, jclass, jstring oldPath, jstring newPath) {
    if (oldPath == nullptr || newPath == nullptr) {
        java_io_throw_npe(env, "oldPath/newPath == null");
        return;
    }
    std::string realOld, realNew;
    bool tOld = false, tNew = false;
    java_io_resolve(env, oldPath, &realOld, &tOld);
    java_io_resolve(env, newPath, &realNew, &tNew);
    if (realOld.empty() || realNew.empty()) return;
    g_java_io_fs_total.fetch_add(1);
    if (tOld || tNew) g_java_io_fs_translated.fetch_add(1);
    int r;
    do {
        r = (real_rename != nullptr) ? real_rename(realOld.c_str(), realNew.c_str())
                                     : ::rename(realOld.c_str(), realNew.c_str());
    } while (r == -1 && errno == EINTR);
    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("rename", realOld.c_str(), err, 0);
        java_io_throw_errno(env, "rename", err, realOld.c_str());
    }
}

jobject hooked_java_linux_fstat(JNIEnv* env, jclass, jobject jfd) {
    int fd = java_io_get_fd(env, jfd);
    if (fd < 0) {
        java_io_throw_errno(env, "fstat", EBADF, "");
        return nullptr;
    }
    g_java_io_fs_total.fetch_add(1);

    struct stat st;
    int r;
    do {
        r = ::fstat(fd, &st);
    } while (r == -1 && errno == EINTR);

    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("fstat", "(fd)", err, 0);
        java_io_throw_errno(env, "fstat", err, "");
        return nullptr;
    }
    jobject obj = java_io_make_struct_stat(env, st);
    if (obj != nullptr) {
        LOGI("ufs-alias fstat: fd=%d -> size=%lld mode=0%o", fd,
             static_cast<long long>(st.st_size),
             static_cast<unsigned>(st.st_mode & 07777));
    }
    return obj;
}

jobject hooked_java_linux_stat(JNIEnv* env, jclass, jstring jpath) {
    return java_io_stat_impl(env, jpath, 1);   // 跟随符号链接
}

jobject hooked_java_linux_lstat(JNIEnv* env, jclass, jstring jpath) {
    return java_io_stat_impl(env, jpath, 0);   // 不跟随
}
