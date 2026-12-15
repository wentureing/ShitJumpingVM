// 模块 javaio/：Java 层 I/O 重定向（v148）对外声明（T7）。
// 定义在 refs.cpp / linux_hooks.cpp / ufs_hooks.cpp / install.cpp；设计见
// docs/设计/设计-native目录化与模块化-20261214.md §2
#ifndef NEXTVM_JAVAIO_API_H
#define NEXTVM_JAVAIO_API_H

#include <string>
#include <sys/stat.h>
#include <jni.h>

bool install_java_io_hooks(JNIEnv* env, bool translate);
void java_io_ensure_real();

// ---- javaio/linux_hooks.cpp（RegisterNatives 的 libcore.io.Linux 入口）----
jobject hooked_java_linux_open(JNIEnv* env, jclass, jstring path, jint flags, jint mode);
jboolean hooked_java_linux_access(JNIEnv* env, jclass, jstring path, jint mode);
void hooked_java_linux_mkdir(JNIEnv* env, jclass, jstring path, jint mode);
void hooked_java_linux_unlink(JNIEnv* env, jclass, jstring path);
void hooked_java_linux_remove(JNIEnv* env, jclass, jstring path);
// 2026-12-15：对照 AOSP libcore/io/Linux.java 补的路径型方法
void hooked_java_linux_chmod(JNIEnv* env, jclass, jstring path, jint mode);
void hooked_java_linux_link(JNIEnv* env, jclass, jstring oldPath, jstring newPath);
void hooked_java_linux_symlink(JNIEnv* env, jclass, jstring oldPath, jstring newPath);
jstring hooked_java_linux_readlink(JNIEnv* env, jclass, jstring path);
void hooked_java_linux_rename(JNIEnv* env, jclass, jstring oldPath, jstring newPath);
jobject hooked_java_linux_fstat(JNIEnv* env, jclass, jobject jfd);
jobject hooked_java_linux_stat(JNIEnv* env, jclass, jstring jpath);
jobject hooked_java_linux_lstat(JNIEnv* env, jclass, jstring jpath);

// ---- javaio/ufs_hooks.cpp（RegisterNatives 的 java.io.UnixFileSystem 入口）----
jstring hooked_ufs_canonicalize0(JNIEnv* env, jclass, jstring jpath, jboolean ignore);
jobjectArray hooked_ufs_list0(JNIEnv* env, jclass, jobject file);
jboolean hooked_ufs_createDirectory0(JNIEnv* env, jclass, jobject file);
jboolean hooked_ufs_createFileExclusively0(JNIEnv* env, jclass, jstring jpath);
jint hooked_ufs_getBooleanAttributes0(JNIEnv* env, jclass, jstring jpath);
jlong hooked_ufs_getLastModifiedTime0(JNIEnv* env, jclass, jobject file);
jboolean hooked_ufs_setLastModifiedTime0(JNIEnv* env, jclass, jobject file, jlong time);
jboolean hooked_ufs_setReadOnly0(JNIEnv* env, jclass, jobject file);
// 2026-12-15 骨架（W41 实测缺口）：delete0 / setPermission0 / getSpace
jboolean hooked_ufs_delete0(JNIEnv* env, jclass, jobject file);
jboolean hooked_ufs_setPermission0(JNIEnv* env, jclass, jobject file, jint mode, jboolean ownerOnly, jboolean override);
jlong hooked_ufs_getSpace(JNIEnv* env, jclass, jobject file, jint kind);

jclass find_class_via_forname(JNIEnv* env, const char* slashName);
void java_io_throw_errno(JNIEnv* env, const char* functionName, int err, const char* path);
void java_io_throw_ioexception(JNIEnv* env, const char* path, int err);
void java_io_throw_npe(JNIEnv* env, const char* msg);
void java_io_record(const char* op, const char* path, int err, int flags);
jobject java_io_make_fd(JNIEnv* env, int fd);
void java_io_resolve(JNIEnv* env, jstring path, std::string* out, bool* translated);
jobject java_io_make_struct_stat(JNIEnv* env, const struct stat& st);
jobject java_io_stat_impl(JNIEnv* env, jstring jpath, int mode);
int java_io_get_fd(JNIEnv* env, jobject jfd);
bool is_container_diag_path(const std::string& p);

#endif  // NEXTVM_JAVAIO_API_H

// 2026-12-15 NIO2 骨架（未接入 / 不注册）：见 nio2_hooks.cpp
jint hooked_nio2_open0(JNIEnv* env, jclass, jlong pathAddress, jint flags, jint mode);
jint hooked_nio2_stat1(JNIEnv* env, jclass, jlong pathAddress);
void hooked_nio2_lstat0(JNIEnv* env, jclass, jlong pathAddress, jobject attrs);
void hooked_nio2_mkdir0(JNIEnv* env, jclass, jlong pathAddress, jint mode);
void hooked_nio2_unlink0(JNIEnv* env, jclass, jlong pathAddress);
jbyteArray hooked_nio2_readlink0(JNIEnv* env, jclass, jlong pathAddress);
