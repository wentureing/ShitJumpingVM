// 模块 path/：路径隐藏 / 重定向（全局状态绑定的薄包装；纯逻辑在 core/path/）。
// T5：声明化（定义仍在 native-hook.cpp，T6 搬入 path/redirect.cpp）。
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §2
#ifndef NEXTVM_PATH_API_H
#define NEXTVM_PATH_API_H

#include <string>

bool is_path_hidden(const char* path);
std::string redirect_path(const char* path);
bool is_proc_self_path(const char* path);

#endif  // NEXTVM_PATH_API_H
