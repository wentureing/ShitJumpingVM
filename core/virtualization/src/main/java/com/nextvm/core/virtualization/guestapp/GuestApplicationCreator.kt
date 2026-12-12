package com.nextvm.core.virtualization.guestapp

import android.app.Application
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.os.Build
import com.nextvm.core.common.findField
import com.nextvm.core.common.findMethod
import com.nextvm.core.virtualization.lifecycle.startup.ActivityThreadApplicationPatch
import com.nextvm.core.virtualization.lifecycle.startup.ApplicationInfoFactory
import com.nextvm.core.virtualization.lifecycle.startup.ApplicationOnCreateInvoker
import com.nextvm.core.virtualization.lifecycle.startup.ContentProviderInitializer
import com.nextvm.core.virtualization.lifecycle.startup.GuestApplicationFactory
import com.nextvm.core.virtualization.lifecycle.startup.GuestLoadedApkPathInjection
import com.nextvm.core.virtualization.lifecycle.startup.LoadedApkApplicationPatch
import com.nextvm.core.virtualization.lifecycle.startup.PackerAttachFixes
import timber.log.Timber

/**
 * 按 AOSP `LoadedApk.makeApplicationInner()` 的顺序装配 guest Application（实例化 → attach → provider → onCreate）。
 * 说明：docs/代码镜像/core/virtualization/guestapp/GuestApplicationCreator.md
 */
class GuestApplicationCreator(
    private val registry: ApplicationRegistry,
) {

    companion object {
        private const val TAG = "VAppLifecycle"
    }

    /** 用 guest 的 ClassLoader 反射实例化 Application；未声明的类名回退 `android.app.Application`。 */
    internal fun createApplication(
        instanceId: String,
        packageName: String,
        applicationClassName: String?,
        classLoader: ClassLoader,
        virtualContext: Context,
        appInfo: ApplicationInfo? = null
    ): Application? = GuestApplicationFactory.create(
        packageName = packageName,
        className = GuestApplicationFactory.classNameOf(applicationClassName),
        classLoader = classLoader,
    )

    /**
     * `Application.attach(context)`（内部即 `attachBaseContext`），失败逐级降级到直接写 `mBase`。
     * 调用前必须已把 guest 路径注入宿主 LoadedApk；失败抛 RuntimeException。
     */
    internal fun attachBaseContext(application: Application, virtualContext: Context) {
        // CRITICAL: Before Application.attach(), inject guest app paths into the
        // LoadedApk that the ContextImpl holds. Application.attach() does:
        //   mLoadedApk = ContextImpl.getImpl(context).mPackageInfo
        // If we don't patch this, the LoadedApk has HOST paths (nativeLibraryDir etc.),
        // and when the guest app's attachBaseContext() calls System.load(), the runtime
        // looks up nativeLibraryDir from the LoadedApk's ApplicationInfo and fails.
        injectGuestPathsIntoLoadedApk(virtualContext)

        // FIX 1: Disable CheckJNI before guest Application.attach().
        // Jiagu/360-protected apps use reflection to call Runtime.load0(Class, String)
        // directly. In the virtual environment, the 'Class caller' argument becomes null
        // because the call originates from code loaded via custom ClassLoader/reflection.
        // CheckJNI catches the null caller's protection domains array (jarray == NULL)
        // in GetObjectArrayElement and triggers SIGABRT. Disabling CheckJNI prevents
        // this hard-abort — the null caller is harmless for actual library loading.
        disableCheckJniForGuest()

        // FIX 2: Patch Jiagu/packer stub Application fields before attach.
        // Packers like Jiagu store native lib extraction paths in static/instance String
        // fields. In the virtual environment these may be null, causing load failures.
        patchJiaguStubBeforeAttach(application, virtualContext)

        // FIX 3: Install Runtime.load0 caller fix to handle null caller class.
        installRuntimeLoadCallerFix(application, virtualContext)

        try {
            // Try the full attach() method first (mirrors real Android flow)
            val attachMethod = findMethod(
                Application::class.java,
                "attach",
                arrayOf(Context::class.java)
            )
            if (attachMethod != null) {
                attachMethod.isAccessible = true
                attachMethod.invoke(application, virtualContext)
                Timber.tag(TAG).d("Used Application.attach(context)")
                return
            }
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "Application.attach() failed, using attachBaseContext fallback")
        }

        // Fallback: directly call attachBaseContext via reflection
        try {
            val attachBaseMethod = findMethod(
                android.content.ContextWrapper::class.java,
                "attachBaseContext",
                arrayOf(Context::class.java)
            )
            attachBaseMethod?.isAccessible = true
            attachBaseMethod?.invoke(application, virtualContext)
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "attachBaseContext fallback also failed")
            // Last resort: set mBase field directly
            try {
                val mBaseField = findField(android.content.ContextWrapper::class.java, "mBase")
                mBaseField?.isAccessible = true
                mBaseField?.set(application, virtualContext)
                Timber.tag(TAG).d("Set mBase field directly as last resort")
            } catch (e2: Exception) {
                Timber.tag(TAG).e(e2, "All attach methods failed")
                throw RuntimeException("Cannot attach context to Application", e2)
            }
        }
    }

    /**
     * FIX 1: Disable CheckJNI in the current (guest) process.
     *
     * NOTE: VMRuntime.setCheckJni(boolean) does NOT exist on Android API 35+.
     * This method is kept as a best-effort attempt for older API levels.
     * The real fix for null-caller SIGABRT is the native Runtime.nativeLoad hook
     * installed by NativeHookBridge.hookRuntimeNativeLoad().
     */
    internal fun disableCheckJniForGuest() {
        if (Build.VERSION.SDK_INT >= 35) {
            Timber.tag(TAG).d("Skipping disableCheckJniForGuest — VMRuntime.setCheckJni not available on API 35+")
            return
        }
        try {
            val vmRuntimeClass = Class.forName("dalvik.system.VMRuntime")
            val getRuntimeMethod = vmRuntimeClass.getDeclaredMethod("getRuntime")
            getRuntimeMethod.isAccessible = true
            val vmRuntime = getRuntimeMethod.invoke(null)

            val setCheckJniMethod = vmRuntimeClass.getDeclaredMethod(
                "setCheckJni", Boolean::class.javaPrimitiveType
            )
            setCheckJniMethod.isAccessible = true
            setCheckJniMethod.invoke(vmRuntime, false)
            Timber.tag(TAG).i("CheckJNI disabled for guest process")
        } catch (e: Exception) {
            Timber.tag(TAG).w("Failed to disable CheckJNI: ${e.message} (non-fatal — native hook handles this)")
        }
    }

    /** 壳（Jiagu/SecNeo）attach 前的字段修正；实现见 `startup/PackerAttachFixes.kt`。 */
    private fun patchJiaguStubBeforeAttach(application: Application, virtualContext: Context) =
        PackerAttachFixes.applyBeforeAttach(application, virtualContext)

    /** Runtime.load0 的 caller 修正（线程 CL + ProtectionDomain）；实现见 `startup/PackerAttachFixes.kt`。 */
    private fun installRuntimeLoadCallerFix(application: Application, virtualContext: Context) =
        PackerAttachFixes.applyRuntimeLoadCallerFix(application, virtualContext)

    /** 把 guest 路径注入宿主 LoadedApk；实现见 `startup/GuestLoadedApkPathInjection.kt`。 */
    private fun injectGuestPathsIntoLoadedApk(virtualContext: Context) =
        GuestLoadedApkPathInjection.apply(virtualContext)

    /**
     * Patch LoadedApk.mApplication to point to the guest Application.
     *
     * Without this, ContextImpl.getApplicationContext() returns the HOST Application
     * (set when the process started). Framework code that calls getApplicationContext()
     * directly on ContextImpl (bypassing our ContextWrapper) would get NextVmApplication
     * instead of the guest Application — causing Hilt/Dagger cast failures and GMS
     * identity mismatches.
     */
    /** LoadedApk.mApplication 补丁的实现见 `startup/LoadedApkApplicationPatch.kt`。 */
    internal fun patchLoadedApkApplication(virtualContext: Context, guestApplication: Application) =
        LoadedApkApplicationPatch.apply(virtualContext, guestApplication)

    /**
     * Initialize ContentProviders before Application.onCreate().
     *
     * This mirrors ActivityThread.installContentProviders() which is called
     * BEFORE Instrumentation.callApplicationOnCreate().
     *
     * Critical providers that depend on this ordering:
     * - androidx.startup.InitializationProvider (AndroidX Startup)
     * - androidx.work.impl.WorkManagerInitializer (WorkManager)
     * - com.google.firebase.provider.FirebaseInitProvider (Firebase)
     * - androidx.lifecycle.ProcessLifecycleOwnerInitializer (Lifecycle)
     */
    internal fun initContentProviders(
        instanceId: String,
        providers: List<String>,
        authorities: Map<String, String>,
        classLoader: ClassLoader,
        virtualContext: Context,
        application: Application,
        providerMetaData: Map<String, Bundle> = emptyMap()
    ) {
        val record = registry.get(instanceId)
        ContentProviderInitializer.install(
            instanceId = instanceId,
            providers = providers,
            authorities = authorities,
            classLoader = classLoader,
            virtualContext = virtualContext,
            application = application,
            providerMetaData = providerMetaData,
            installedInto = record?.contentProviders,
        )
    }

    /** `Instrumentation.callApplicationOnCreate(app)` 的等价物；实现见 `startup/ApplicationOnCreateInvoker.kt`。 */
    internal fun callApplicationOnCreate(application: Application) =
        ApplicationOnCreateInvoker.invoke(application)

    /** 构造 guest 的 ApplicationInfo；实现见 `startup/ApplicationInfoFactory.kt`。 */
    internal fun buildApplicationInfo(
        packageName: String,
        apkPath: String,
        virtualContext: Context
    ): ApplicationInfo = ApplicationInfoFactory.build(packageName, apkPath, virtualContext)
}
