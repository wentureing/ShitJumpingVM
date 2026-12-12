package com.nextvm.app

import android.content.Context
import com.nextvm.core.binder.proxy.ContentResolverProxy
import com.nextvm.core.binder.proxy.SystemServiceProxyManager
import com.nextvm.core.framework.parsing.FrameworkApkParser
import com.nextvm.core.hook.AntiDetectionEngine
import com.nextvm.core.hook.HookEngine
import com.nextvm.core.hook.IdentitySpoofingEngine
import com.nextvm.core.hook.NativeHookBridge
import com.nextvm.core.sandbox.SandboxManager
import com.nextvm.core.sandbox.VirtualEnvironmentHook
import com.nextvm.core.systemserviceproxy.VirtualServiceManager
import com.nextvm.core.systemserviceproxy.activitymanager.VirtualActivityManagerService
import com.nextvm.core.systemserviceproxy.component.VirtualBroadcastManager
import com.nextvm.core.systemserviceproxy.component.VirtualContentProviderManager
import com.nextvm.core.systemserviceproxy.component.VirtualServiceLifecycleManager
import com.nextvm.core.systemserviceproxy.gms.GmsBinderBridge
import com.nextvm.core.systemserviceproxy.gms.GmsFcmProxy
import com.nextvm.core.systemserviceproxy.gms.GmsPackageIdentitySpoofer
import com.nextvm.core.systemserviceproxy.gms.GmsPlayStoreProxy
import com.nextvm.core.systemserviceproxy.gms.VirtualAccountManager
import com.nextvm.core.systemserviceproxy.gms.VirtualFirebaseAuthProxy
import com.nextvm.core.systemserviceproxy.gms.VirtualGmsManager
import com.nextvm.core.systemserviceproxy.gms.VirtualGoogleSignInManager
import com.nextvm.core.systemserviceproxy.intent.DeepLinkResolver
import com.nextvm.core.systemserviceproxy.network.VirtualNetworkManager
import com.nextvm.core.systemserviceproxy.permission.VirtualPermissionManager
import com.nextvm.core.systemserviceproxy.packagemanager.VirtualPackageManagerService
import com.nextvm.core.virtualization.VirtualEngine
import com.nextvm.core.virtualization.guestapp.VirtualApplicationManager
import com.nextvm.core.systemserviceproxy.config.VirtualConfigurationManager
import com.nextvm.core.systemserviceproxy.resource.VirtualResourceManager
import com.nextvm.core.virtualization.process.VirtualMultiProcessManager
import com.nextvm.core.systemserviceproxy.window.VirtualWindowManager
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object AppModule {

    // ─── Phase 2 Core ───────────────────────────────────────────

    @Provides
    @Singleton
    fun provideFrameworkApkParser(
        @ApplicationContext context: Context
    ): FrameworkApkParser = FrameworkApkParser(context)

    @Provides
    @Singleton
    fun provideVirtualPackageManagerService(): VirtualPackageManagerService =
        VirtualPackageManagerService()

    @Provides
    @Singleton
    fun provideVirtualActivityManagerService(
        vpms: VirtualPackageManagerService
    ): VirtualActivityManagerService = VirtualActivityManagerService(vpms)

    // ─── Application & Component Lifecycle ──────────────────────

    @Provides
    @Singleton
    fun provideVirtualApplicationManager(
        resourceManager: VirtualResourceManager,
        nativeHookBridge: com.nextvm.core.hook.NativeHookBridge,
        sandboxManager: com.nextvm.core.sandbox.SandboxManager
    ): VirtualApplicationManager =
        VirtualApplicationManager(resourceManager, nativeHookBridge, sandboxManager)

    @Provides
    @Singleton
    fun provideVirtualResourceManager(): VirtualResourceManager =
        VirtualResourceManager()

    @Provides
    @Singleton
    fun provideVirtualConfigurationManager(): VirtualConfigurationManager =
        VirtualConfigurationManager()

    @Provides
    @Singleton
    fun provideVirtualServiceLifecycleManager(): VirtualServiceLifecycleManager =
        VirtualServiceLifecycleManager()

    @Provides
    @Singleton
    fun provideVirtualBroadcastManager(): VirtualBroadcastManager =
        VirtualBroadcastManager()

    @Provides
    @Singleton
    fun provideVirtualContentProviderManager(): VirtualContentProviderManager =
        VirtualContentProviderManager()

    // ─── Intent / Permission / Deep Link ────────────────────────

    @Provides
    @Singleton
    fun provideDeepLinkResolver(): DeepLinkResolver =
        DeepLinkResolver()

    @Provides
    @Singleton
    fun provideVirtualPermissionManager(): VirtualPermissionManager =
        VirtualPermissionManager()

    // ─── System Service Proxies ─────────────────────────────────

    @Provides
    @Singleton
    fun provideSystemServiceProxyManager(): SystemServiceProxyManager =
        SystemServiceProxyManager()

    @Provides
    @Singleton
    fun provideContentResolverProxy(): ContentResolverProxy =
        ContentResolverProxy()

    // ─── Hook Engine / Identity / Anti-Detection ────────────────

    @Provides
    @Singleton
    fun provideHookEngine(): HookEngine = HookEngine()

    @Provides
    @Singleton
    fun provideNativeHookBridge(): NativeHookBridge =
        NativeHookBridge()

    @Provides
    @Singleton
    fun provideIdentitySpoofingEngine(
        hookEngine: HookEngine
    ): IdentitySpoofingEngine = IdentitySpoofingEngine(hookEngine)

    @Provides
    @Singleton
    fun provideAntiDetectionEngine(
        hookEngine: HookEngine,
        nativeHookBridge: NativeHookBridge
    ): AntiDetectionEngine = AntiDetectionEngine(hookEngine, nativeHookBridge)

    // ─── Network ──────────────────────────────────────────────

    @Provides
    @Singleton
    fun provideVirtualNetworkManager(): VirtualNetworkManager =
        VirtualNetworkManager()

    // ─── Hybrid GMS (7 components) ──────────────────────────

    @Provides
    @Singleton
    fun provideGmsPackageIdentitySpoofer(): GmsPackageIdentitySpoofer =
        GmsPackageIdentitySpoofer()

    @Provides
    @Singleton
    fun provideGmsBinderBridge(): GmsBinderBridge =
        GmsBinderBridge()

    @Provides
    @Singleton
    fun provideVirtualAccountManager(): VirtualAccountManager =
        VirtualAccountManager()

    @Provides
    @Singleton
    fun provideVirtualGoogleSignInManager(): VirtualGoogleSignInManager =
        VirtualGoogleSignInManager()

    @Provides
    @Singleton
    fun provideVirtualFirebaseAuthProxy(
        googleSignInManager: VirtualGoogleSignInManager
    ): VirtualFirebaseAuthProxy =
        VirtualFirebaseAuthProxy(googleSignInManager)

    @Provides
    @Singleton
    fun provideGmsFcmProxy(): GmsFcmProxy =
        GmsFcmProxy()

    @Provides
    @Singleton
    fun provideGmsPlayStoreProxy(): GmsPlayStoreProxy =
        GmsPlayStoreProxy()

    @Provides
    @Singleton
    fun provideVirtualGmsManager(
        googleSignInManager: VirtualGoogleSignInManager,
        firebaseAuthProxy: VirtualFirebaseAuthProxy,
        binderBridge: GmsBinderBridge,
        accountManager: VirtualAccountManager,
        identitySpoofer: GmsPackageIdentitySpoofer,
        fcmProxy: GmsFcmProxy,
        playStoreProxy: GmsPlayStoreProxy
    ): VirtualGmsManager = VirtualGmsManager(
        googleSignInManager, firebaseAuthProxy, binderBridge,
        accountManager, identitySpoofer, fcmProxy, playStoreProxy
    )

    // ─── Multi-Process / UI / Window ────────────────────────────

    @Provides
    @Singleton
    fun provideVirtualMultiProcessManager(): VirtualMultiProcessManager =
        VirtualMultiProcessManager()

    @Provides
    @Singleton
    fun provideVirtualWindowManager(): VirtualWindowManager =
        VirtualWindowManager()

    // ─── Sandbox / External Storage ──────────────────────────────

    @Provides
    @Singleton
    fun provideSandboxManager(
        @ApplicationContext context: Context
    ): SandboxManager {
        // 与 VirtualEngine.kt:163 保持一致：真实沙箱根是 <dataDir>/files/virtual
        // getDir("virtual") 返回的是 <dataDir>/app_virtual（空壳：0 个文件、只有空目录）
        // 双轨导致 UI/CmdReceiver 看到空沙箱，详见
        // docs/records/记录-双轨沙箱实证-UI看到空的真因.md
        val virtualRoot = java.io.File(context.filesDir, "virtual")
        return SandboxManager(context, virtualRoot)
    }

    @Provides
    @Singleton
    fun provideVirtualEnvironmentHook(
        sandboxManager: SandboxManager
    ): VirtualEnvironmentHook = VirtualEnvironmentHook(sandboxManager)

    // ─── Coordinators ───────────────────────────────────────────

    @Provides
    @Singleton
    fun provideVirtualServiceManager(
        vams: VirtualActivityManagerService,
        vpms: VirtualPackageManagerService,
        serviceLifecycleManager: VirtualServiceLifecycleManager,
        broadcastManager: VirtualBroadcastManager,
        contentProviderManager: VirtualContentProviderManager,
        deepLinkResolver: DeepLinkResolver,
        permissionManager: VirtualPermissionManager,
        networkManager: VirtualNetworkManager,
        gmsManager: VirtualGmsManager
    ): VirtualServiceManager = VirtualServiceManager(
        vams, vpms,
        serviceLifecycleManager, broadcastManager, contentProviderManager,
        deepLinkResolver, permissionManager, networkManager, gmsManager
    )

    @Provides
    @Singleton
    fun provideVirtualEngine(
        @ApplicationContext context: Context,
        frameworkApkParser: FrameworkApkParser,
        serviceManager: VirtualServiceManager,
        applicationManager: VirtualApplicationManager,
        resourceManager: VirtualResourceManager,
        configurationManager: VirtualConfigurationManager,
        systemServiceProxyManager: SystemServiceProxyManager,
        contentResolverProxy: ContentResolverProxy,
        identitySpoofingEngine: IdentitySpoofingEngine,
        nativeHookBridge: NativeHookBridge,
        antiDetectionEngine: AntiDetectionEngine,
        multiProcessManager: VirtualMultiProcessManager,
        windowManager: VirtualWindowManager,
        virtualEnvironmentHook: VirtualEnvironmentHook
    ): VirtualEngine = VirtualEngine(
        context, frameworkApkParser, serviceManager,
        applicationManager, resourceManager, configurationManager,
        systemServiceProxyManager, contentResolverProxy,
        identitySpoofingEngine, nativeHookBridge, antiDetectionEngine,
        multiProcessManager, windowManager, virtualEnvironmentHook
    )
}
