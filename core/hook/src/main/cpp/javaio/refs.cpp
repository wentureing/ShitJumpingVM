// 模块 javaio/refs（T7 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "javaio_api.h"
#include "../state/native_state.h"
#include "../log.h"
#include "../path/path_api.h"
#include "../core/diag/diag_channels.inc"

#include <cstdio>
#include <cstring>
#include <string>
#include <mutex>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

jclass find_class_via_forname(JNIEnv* env, const char* slashName) {
    jclass local = env->FindClass(slashName);
    if (local != nullptr) return local;
    if (env->ExceptionCheck()) env->ExceptionClear();

    // Class.forName 用调用者(Class 本身, boot loader)的 ClassLoader -> 能拿到 boot classpath 类
    jclass classCls = env->FindClass("java/lang/Class");
    if (classCls == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }
    jmethodID forName = env->GetStaticMethodID(
        classCls, "forName", "(Ljava/lang/String;)Ljava/lang/Class;");
    if (forName == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(classCls);
        return nullptr;
    }
    std::string dotted(slashName);
    for (auto& c : dotted) if (c == '/') c = '.';
    jstring jname = env->NewStringUTF(dotted.c_str());
    jobject cls = env->CallStaticObjectMethod(classCls, forName, jname);
    env->DeleteLocalRef(jname);
    env->DeleteLocalRef(classCls);
    if (env->ExceptionCheck()) env->ExceptionClear();
    return static_cast<jclass>(cls);
}

bool java_io_refs(JNIEnv* env) {
    if (g_java_io_refs_ready.load()) return true;

    if (g_fd_class == nullptr) {
        jclass local = env->FindClass("java/io/FileDescriptor");
        if (local != nullptr) {
            g_fd_class = static_cast<jclass>(env->NewGlobalRef(local));
            env->DeleteLocalRef(local);
            if (g_fd_class != nullptr) {
                g_fd_ctor = env->GetMethodID(g_fd_class, "<init>", "()V");
                g_fd_set_int = env->GetMethodID(g_fd_class, "setInt$", "(I)V");
            }
        } else if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }

    if (g_errno_class == nullptr) {
        // 关键：现代 Android 的 ErrnoException 在 android.system 包，不是 libcore.io！
        // 实测设备 dex：Class descriptor = 'Landroid/system/ErrnoException;'
        //                flags = PUBLIC FINAL, <init>(String,int)
        // 从 v141 到上一版，这里一直写的是 libcore/io/ErrnoException -> 永远拿不到
        // -> 永远 fallback 到 FileNotFoundException -> File.exists() 的
        //    UnixFileSystem.checkAccess（只 catch ErrnoException）捕获不到 -> FATAL。
        // 这是 v147 以来"开了 javaIo 就崩"的最终根因。
        jclass local = find_class_via_forname(env, "android/system/ErrnoException");
        if (local == nullptr) {
            // 兼容旧版本（Android 8 及更早用 libcore.io.ErrnoException）
            local = find_class_via_forname(env, "libcore/io/ErrnoException");
        }
        if (local != nullptr) {
            g_errno_class = static_cast<jclass>(env->NewGlobalRef(local));
            env->DeleteLocalRef(local);
            if (g_errno_class != nullptr) {
                // ErrnoException(String functionName, int errno)
                g_errno_ctor = env->GetMethodID(
                    g_errno_class, "<init>", "(Ljava/lang/String;I)V");
            }
        } else if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }

    // 兜底：ErrnoException 拿不到时退回 FileNotFoundException，绝不让 hook 变成崩溃源
    if (g_nfe_class == nullptr) {
        jclass local = env->FindClass("java/io/FileNotFoundException");
        if (local != nullptr) {
            g_nfe_class = static_cast<jclass>(env->NewGlobalRef(local));
            env->DeleteLocalRef(local);
            if (g_nfe_class != nullptr) {
                g_nfe_ctor = env->GetMethodID(g_nfe_class, "<init>", "(Ljava/lang/String;)V");
            }
        } else if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }

    // 关键：必须把 ErrnoException 也算进 ok。否则它解析失败时 refs_ready 仍会被置 true，
    // 之后永远 fallback 到 FileNotFoundException -> File.exists() 的 checkAccess 捕获不到 -> 崩溃。
    bool ok = (g_fd_class != nullptr && g_fd_ctor != nullptr && g_fd_set_int != nullptr &&
               g_errno_class != nullptr && g_errno_ctor != nullptr);
    if (ok) g_java_io_refs_ready.store(true);
    return ok;
}

void java_io_throw_errno(JNIEnv* env, const char* functionName, int err,
                                const char* path) {
    java_io_refs(env);
    if (g_errno_class != nullptr && g_errno_ctor != nullptr) {
        jstring name = env->NewStringUTF(functionName);
        jobject exc = env->NewObject(g_errno_class, g_errno_ctor, name, err);
        env->DeleteLocalRef(name);
        if (exc != nullptr) {
            env->Throw(static_cast<jthrowable>(exc));
            env->DeleteLocalRef(exc);
            return;
        }
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
    // ===== 只允许抛 ErrnoException（AOSP 语义） =====
    // 绝不抛 FileNotFoundException：UnixFileSystem.checkAccess 只 catch ErrnoException，
    // 别的异常会直接逃逸，把 File.exists() 的调用线程打成 FATAL。
    // 万一 ErrnoException 仍然拿不到，宁可不抛（调用方看到失败值），也不要抛错类型。
    LOGI("java_io_throw_errno: ErrnoException unavailable (errno=%d path=%s)",
         err, path == nullptr ? "" : path);
}

void java_io_throw_npe(JNIEnv* env, const char* msg) {
    jclass npe = env->FindClass("java/lang/NullPointerException");
    if (npe != nullptr) {
        env->ThrowNew(npe, msg);
        env->DeleteLocalRef(npe);
    }
}

void java_io_throw_ioexception(JNIEnv* env, const char* path, int err) {
    jclass cls = find_class_via_forname(env, "java/io/IOException");
    if (cls == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return;
    }
    const char* reason = (err != 0) ? strerror(err) : nullptr;
    std::string msg;
    if (path != nullptr) msg.append(path);
    if (reason != nullptr) {
        if (!msg.empty()) msg.append(": ");
        msg.append(reason);
    }
    jmethodID ctor = env->GetMethodID(cls, "<init>", "(Ljava/lang/String;)V");
    if (ctor != nullptr) {
        jstring jmsg = env->NewStringUTF(msg.c_str());
        jobject exc = env->NewObject(cls, ctor, jmsg);
        if (jmsg != nullptr) env->DeleteLocalRef(jmsg);
        if (exc != nullptr) {
            env->Throw(static_cast<jthrowable>(exc));
            env->DeleteLocalRef(exc);
        }
    } else if (env->ExceptionCheck()) {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(cls);
}

void java_io_record(const char* op, const char* path, int err, int flags) {
    std::lock_guard<std::mutex> guard(g_java_io_recent_mu);
    JavaIoRecord& r = g_java_io_recent_ring.next(nullptr);
    snprintf(r.path, sizeof(r.path), "%s", path == nullptr ? "" : path);
    snprintf(r.op, sizeof(r.op), "%s", op == nullptr ? "?" : op);
    r.err = err;
    r.flags = flags;
}

jobject java_io_make_fd(JNIEnv* env, int fd) {
    if (!java_io_refs(env)) return nullptr;
    jobject obj = env->NewObject(g_fd_class, g_fd_ctor);
    if (obj != nullptr) {
        env->CallVoidMethod(obj, g_fd_set_int, fd);
    }
    return obj;
}

void java_io_resolve(JNIEnv* env, jstring path, std::string* out,
                            bool* translated) {
    *translated = false;
    const char* raw = env->GetStringUTFChars(path, nullptr);
    if (raw == nullptr) {
        out->clear();
        return;
    }
    if (g_java_io_translate.load()) {
        std::string redirected = redirect_path(raw);
        if (!redirected.empty()) {
            g_java_io_translated.fetch_add(1);
            *out = redirected;
            *translated = true;
        } else {
            *out = raw;
        }
    } else {
        *out = raw;
    }
    env->ReleaseStringUTFChars(path, raw);
}

void java_io_ensure_real() {
    if (real_mkdir == nullptr) real_mkdir = (orig_mkdir_t)dlsym(RTLD_DEFAULT, "mkdir");
    if (real_unlink == nullptr) real_unlink = (orig_unlink_t)dlsym(RTLD_DEFAULT, "unlink");
    if (real_rename == nullptr) real_rename = (orig_rename_t)dlsym(RTLD_DEFAULT, "rename");
    if (real_opendir == nullptr) real_opendir = (orig_opendir_t)dlsym(RTLD_DEFAULT, "opendir");
}

jobject java_io_make_struct_stat(JNIEnv* env, const struct stat& st) {
    jclass statCls = find_class_via_forname(env, "android/system/StructStat");
    if (statCls == nullptr) return nullptr;
    jmethodID statCtor = env->GetMethodID(
        statCls, "<init>",
        "(JJIJIIJJLandroid/system/StructTimespec;Landroid/system/StructTimespec;"
        "Landroid/system/StructTimespec;JJ)V");
    if (statCtor == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(statCls);
        return nullptr;
    }

    jclass tsCls = find_class_via_forname(env, "android/system/StructTimespec");
    jmethodID tsCtor = (tsCls != nullptr) ? env->GetMethodID(tsCls, "<init>", "(JJ)V") : nullptr;
    if (tsCtor == nullptr && env->ExceptionCheck()) env->ExceptionClear();

    jobject atim = nullptr, mtim = nullptr, ctim = nullptr;
    if (tsCls != nullptr && tsCtor != nullptr) {
        atim = env->NewObject(tsCls, tsCtor,
                              static_cast<jlong>(st.st_atim.tv_sec),
                              static_cast<jlong>(st.st_atim.tv_nsec));
        mtim = env->NewObject(tsCls, tsCtor,
                              static_cast<jlong>(st.st_mtim.tv_sec),
                              static_cast<jlong>(st.st_mtim.tv_nsec));
        ctim = env->NewObject(tsCls, tsCtor,
                              static_cast<jlong>(st.st_ctim.tv_sec),
                              static_cast<jlong>(st.st_ctim.tv_nsec));
    }

    jobject out = env->NewObject(
        statCls, statCtor,
        static_cast<jlong>(st.st_dev), static_cast<jlong>(st.st_ino),
        static_cast<jint>(st.st_mode), static_cast<jlong>(st.st_nlink),
        static_cast<jint>(st.st_uid), static_cast<jint>(st.st_gid),
        static_cast<jlong>(st.st_rdev), static_cast<jlong>(st.st_size),
        atim, mtim, ctim,
        static_cast<jlong>(st.st_blksize), static_cast<jlong>(st.st_blocks));

    if (atim != nullptr) env->DeleteLocalRef(atim);
    if (mtim != nullptr) env->DeleteLocalRef(mtim);
    if (ctim != nullptr) env->DeleteLocalRef(ctim);
    if (tsCls != nullptr) env->DeleteLocalRef(tsCls);
    env->DeleteLocalRef(statCls);
    return out;
}

int java_io_get_fd(JNIEnv* env, jobject jfd) {
    if (jfd == nullptr) return -1;
    jclass cls = env->GetObjectClass(jfd);
    if (cls == nullptr) return -1;
    jfieldID fid = env->GetFieldID(cls, "descriptor", "I");
    if (fid == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(cls);
        return -1;
    }
    jint fd = env->GetIntField(jfd, fid);
    env->DeleteLocalRef(cls);
    return static_cast<int>(fd);
}

jobject java_io_stat_impl(JNIEnv* env, jstring jpath, int mode) {
    if (jpath == nullptr) {
        java_io_throw_npe(env, "path == null");
        return nullptr;
    }
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    if (real.empty()) {
        java_io_throw_errno(env, "stat", EINVAL, "");
        return nullptr;
    }

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    struct stat st;
    int r;
    do {
        if (mode == 0 && real_lstat != nullptr) {
            r = real_lstat(real.c_str(), &st);
        } else if (real_stat != nullptr) {
            r = real_stat(real.c_str(), &st);
        } else {
            r = ::stat(real.c_str(), &st);
        }
    } while (r == -1 && errno == EINTR);

    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("stat", real.c_str(), err, 0);
        java_io_throw_errno(env, "stat", err, real.c_str());
        return nullptr;
    }

    jobject obj = java_io_make_struct_stat(env, st);
    if (obj != nullptr) {
        LOGI("ufs-alias stat%s: %s -> size=%lld mode=0%o", translated ? " [xlat]" : "",
             real.c_str(), static_cast<long long>(st.st_size),
             static_cast<unsigned>(st.st_mode & 07777));
    } else {
        LOGE("stat: makeStructStat failed for %s", real.c_str());
    }
    return obj;
}

bool marker_list_hit(const std::string& p, const char* const* arr, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        const char* m = arr[i];
        if (m != nullptr && p.find(m) != std::string::npos) return true;
    }
    return false;
}

bool is_container_diag_path(const std::string& p) {
    return marker_list_hit(p, kDiagMarkersShared, sizeof(kDiagMarkersShared) / sizeof(kDiagMarkersShared[0])) ||
           marker_list_hit(p, kDiagMarkersKotlinOnly, sizeof(kDiagMarkersKotlinOnly) / sizeof(kDiagMarkersKotlinOnly[0])) ||
           marker_list_hit(p, kDiagMarkersCppOnly, sizeof(kDiagMarkersCppOnly) / sizeof(kDiagMarkersCppOnly[0]));
}
