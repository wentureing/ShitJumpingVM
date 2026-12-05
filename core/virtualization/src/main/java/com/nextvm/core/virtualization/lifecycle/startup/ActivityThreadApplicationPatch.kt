package com.nextvm.core.virtualization.lifecycle.startup

import android.app.Application
import com.nextvm.core.virtualization.diag.fieldOf
import com.nextvm.core.virtualization.lifecycle.GuestBreadcrumb

/**
 * 把 `ActivityThread.mInitialApplication` / `mBoundApplication.appContext` 指向 guest Application。
 *
 * 镜像文档：`docs/代码镜像/core/virtualization/lifecycle/startup/ActivityThreadApplicationPatch.md`
 */
object ActivityThreadApplicationPatch {

    /** 属性开关：`nextvm.webviewAppContext=0` 时整体跳过。 */
    fun isEnabled(): Boolean = try {
        System.getProperty("nextvm.webviewAppContext", "1") != "0"
    } catch (_: Throwable) {
        true
    }

    fun apply(application: Application) {
        if (!isEnabled()) {
            GuestBreadcrumb.log("v138-appctx disabled by property")
            return
        }
        try {
            val atClass = Class.forName("android.app.ActivityThread")
            val thread = try {
                atClass.getMethod("currentActivityThread").invoke(null)
            } catch (_: Throwable) {
                null
            }
            if (thread == null) {
                GuestBreadcrumb.log("v138-appctx skip: currentActivityThread()=null")
                return
            }

            val initialField = fieldOf(atClass, "mInitialApplication")
            val before = (initialField.get(thread) as? android.content.Context)?.packageName
            initialField.set(thread, application)

            var bindInfo = "none"
            try {
                val bindField = fieldOf(atClass, "mBoundApplication")
                val bindData = bindField.get(thread)
                if (bindData != null) {
                    val ctxField = fieldOf(bindData.javaClass, "appContext")
                    val beforeCtx =
                        (ctxField.get(bindData) as? android.content.Context)?.packageName
                    ctxField.set(bindData, application)
                    bindInfo = "$beforeCtx -> ${application.packageName}"
                }
            } catch (t: Throwable) {
                bindInfo = "failed: " + t.javaClass.simpleName
            }

            GuestBreadcrumb.log(
                "v138-appctx mInitialApplication " + before + " -> " +
                    application.packageName + " ; mBoundApplication.appContext " + bindInfo
            )
        } catch (t: Throwable) {
            GuestBreadcrumb.log(
                "v138-appctx FAILED: " + t.javaClass.simpleName + ": " + t.message
            )
        }
    }

    /**
     * 给 guest Application 的 `mBase` 换成 `VirtualContext`。
     *
     * 为什么需要：`apply()` 只把 `mInitialApplication` / `mBoundApplication.appContext`
     * 指向 guest Application，但 **Application 自己的 `mBase` 仍是宿主 `ContextImpl`**
     * （`Application.attach(context)` 时设的）⇒ `application.getPackageName()` 返回**宿主包名**。
     * SDK 常见写法 `context.getApplicationContext().getPackageName()` 会因此拿到 `com.nextvm.app`。
     *
     * 行为影响：`getResources()` 仍走 `VirtualContext.super` → 宿主 ContextImpl（与 wrap 前一致），
     * 因为 `VirtualContext` 不 override `getResources()`（除非外部 `setGuestResources()`）。
     */
    fun wrapBaseContext(
        application: Application,
        instanceId: String,
        packageName: String,
        sandboxManager: com.nextvm.core.sandbox.SandboxManager,
    ) {
        try {
            val f = android.content.ContextWrapper::class.java.getDeclaredField("mBase")
            f.isAccessible = true
            val cur = f.get(application) as? android.content.Context
            if (cur == null) {
                GuestBreadcrumb.log("appBase-wr SKIP base-null $instanceId")
                return
            }
            if (cur is com.nextvm.core.sandbox.VirtualContext) {
                GuestBreadcrumb.log("appBase-wr SKIP already-wrapped $instanceId")
                return
            }
            val vctx = com.nextvm.core.sandbox.VirtualContext(
                base = cur,
                instanceId = instanceId,
                guestPackageName = packageName,
                sandboxManager = sandboxManager,
            )
            // getApplicationContext() 要返回 guest Application 自己（否则回落到宿主 Application）
            vctx.setGuestApplication(application)
            f.set(application, vctx)
            GuestBreadcrumb.log(
                "appBase-wr OK $instanceId pkg=$packageName appId=${System.identityHashCode(application)} " +
                    "vctxId=${System.identityHashCode(vctx)}"
            )
        } catch (t: Throwable) {
            GuestBreadcrumb.log("appBase-wr FAILED $instanceId: ${t.javaClass.simpleName}: ${t.message}")
        }
    }
}
