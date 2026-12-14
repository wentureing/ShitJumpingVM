// 模块 hooks/：libc 入口（E 类）对外声明 + 供 install 安装的 hook 表使用的符号。
// T4：hooked_* 声明化（定义仍在 native-hook.cpp，T5 搬进 hooks/*.cpp）。
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §2
#ifndef NEXTVM_HOOKS_API_H
#define NEXTVM_HOOKS_API_H

#include <android/dlext.h>
#include <cstddef>
#include <cstdio>
#include <dirent.h>
#include <link.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>

int hooked_open(const char* path, int flags, ...);
int hooked_openat(int dirfd, const char* path, int flags, ...);
int hooked_access(const char* path, int mode);
int hooked_stat(const char* path, struct stat* buf);
int hooked_lstat(const char* path, struct stat* buf);
ssize_t hooked_readlink(const char* path, char* buf, size_t bufsiz);
FILE* hooked_fopen(const char* path, const char* mode);
void* hooked_dlopen(const char* filename, int flags);
void* hooked_android_dlopen_ext(const char* filename, int flags,
                                       const android_dlextinfo* extinfo);
void* hooked_loader_android_dlopen_ext(
    const char* filename, int flags, const android_dlextinfo* extinfo,
    const void* caller_addr);
int hooked_dl_iterate_phdr(int (*callback)(struct dl_phdr_info*, size_t, void*),
                                  void* data);
long hooked_ptrace(int request, ...);
long hooked_syscall(long number, ...);
pid_t hooked_fork();
DIR* hooked_opendir(const char* path);
int hooked_mkdir(const char* path, mode_t mode);
int hooked_mkdirat(int dirfd, const char* path, mode_t mode);
int hooked_unlink(const char* path);
int hooked_unlinkat(int dirfd, const char* path, int flags);
int hooked_rename(const char* oldpath, const char* newpath);
void* hooked_mmap(void* addr, size_t length, int prot, int flags,
                         int fd, off_t offset);
int hooked_mprotect(void* addr, size_t length, int prot);
int hooked_connect(int sockfd, const struct sockaddr* addr,
                          socklen_t addrlen);
int hooked_getaddrinfo(const char* node, const char* service,
                              const struct addrinfo* hints,
                              struct addrinfo** res);

// ---- proc_hooks.cpp：tid 槽（seccomp 也调用）----
struct NvTidSlot;
NvTidSlot* nv_tid_acquire(NvTidSlot* table);
void nv_tid_release(NvTidSlot* s);
extern "C" long nv_seccomp_svc(long nr, long a0, long a1, long a2, long a3);
extern "C" char nv_seccomp_svc_point;

#endif  // NEXTVM_HOOKS_API_H
