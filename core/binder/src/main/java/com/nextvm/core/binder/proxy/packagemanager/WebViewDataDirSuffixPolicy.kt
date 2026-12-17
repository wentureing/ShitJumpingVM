package com.nextvm.core.binder.proxy.packagemanager

/**
 * WebView 数据目录后缀骨架（2026-12-17，D11）：WebViewFactory.getDataDirectorySuffix() 容器 = null
 * （Gaia = 包名）——根因是 getDataDir() 是容器路径；目标：对 WebView 返回合成路径 /data/user/0/<guest>。
 * 骨架：占位，未接线。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/WebViewDataDirSuffixPolicy.md
 */
object WebViewDataDirSuffixPolicy {

    /** TODO(2026-12-17): 合成 guest 形状 dataDir；当前占位返回 null（未实现）。 */
    fun syntheticDataDir(packageName: String): String? = null
}
