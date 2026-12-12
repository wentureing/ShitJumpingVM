package com.nextvm.core.virtualization.diagnostics

/**
 * 诊断用线程栈转储的**串行闸**：`Thread.getAllStackTraces()` 会 suspend 全部线程，
 * 并发的多次调用曾让 guest SIGABRT，所以 dump 与 probe 共用同一把锁。
 * 说明：docs/代码镜像/core/virtualization/diagnostics/DiagSuspendGate.md
 */
object DiagSuspendGate {
    /** Serializes diagnostic Thread.getAllStackTraces() calls. */
    val lock = Any()
}
