package com.nextvm.core.binder.proxy.identity

import com.nextvm.core.binder.proxy.SystemServiceProxyManager
import com.nextvm.core.binder.proxy.invokeOriginalOf
import com.nextvm.core.binder.proxy.svcTrace
import com.nextvm.core.model.identity.DeviceIdentifierApi
import com.nextvm.core.model.identity.DeviceIdentifierPolicy
import com.nextvm.core.model.identity.IdentifierOutcome
import timber.log.Timber
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method

/**
 * ITelephony 代理：设备标识 / SIM / 运营商 / 网络类型；虚拟调用按 DeviceIdentifierPolicy 抛或返回。
 * 镜像文档：docs/代码镜像/core/binder/proxy/identity/TelephonyManagerProxyHandler.md
 */
internal class TelephonyManagerProxyHandler(
    private val original: Any,
    private val manager: SystemServiceProxyManager
) : InvocationHandler {

    companion object {
        private const val TAG = "TelProxy"
        private val LINE1_PERMISSIONS = arrayOf(
            "android.permission.READ_PHONE_STATE",
            "android.permission.READ_SMS",
            "android.permission.READ_PHONE_NUMBERS"
        )
    }

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        // SvcTrace (v31): record-only wrapper; see svcTrace above.
        val callingPid = safeMyPid()
        val isVirtual = manager.isVirtualCallOrArgs(callingPid, args)
        if (isVirtual) svcTrace("telephony", method.name, true, null, args, null, -1, null)
        val result = invokeDispatch(proxy, method, args, isVirtual)
        if (isVirtual) svcTrace("telephony", method.name, true, null, args, result, 0, null)
        return result
    }

    private fun invokeDispatch(proxy: Any, method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (isVirtual) {
            val api = DeviceIdentifierApi.fromMethodName(method.name)
            if (api != null) {
                val outcome = DeviceIdentifierPolicy.decide(
                    api,
                    android.os.Build.VERSION.SDK_INT,
                    DeviceIdentifierPolicy.MODE_NULL,
                    safeMyUid()
                )
                when (outcome) {
                    is IdentifierOutcome.Throws -> {
                        svcTrace("telephony", method.name, true, "policy=" + outcome.type, args, null, -1, null)
                        throw SecurityException(outcome.message)
                    }
                    is IdentifierOutcome.Value -> {
                        svcTrace("telephony", method.name, true, "policy=value", args, outcome.value, 0, null)
                        return outcome.value
                    }
                    else -> {
                        // PassThrough：走原有 handler 分支
                    }
                }
            }
        }
        return try {
            when (method.name) {
                "getDeviceId",
                "getDeviceIdForPhone" -> handleGetDeviceId(method, args, isVirtual)
                "getImeiForSlot",
                "getImei" -> handleGetImei(method, args, isVirtual)
                "getSubscriberId",
                "getSubscriberIdForSubscriber" -> handleGetSubscriberId(method, args, isVirtual)
                "getLine1Number",
                "getLine1NumberForDisplay" -> handleGetLineNumber(method, args, isVirtual)
                "getSimOperatorName",
                "getSimOperatorNameForPhone" -> handleGetSimOperator(method, args, isVirtual)
                "getNetworkOperatorName",
                "getNetworkOperatorNameForPhone" -> handleGetNetworkOperator(method, args, isVirtual)
                "getSimSerialNumber" -> handleGetSimSerial(method, args, isVirtual)
                "getSimState",
                "getSimStateForSlotIndex" -> handleGetSimState(method, args, isVirtual)
                "getMeid",
                "getMeidForSlot" -> handleGetMeid(method, args, isVirtual)
                "getNetworkType",
                "getDataNetworkType",
                "getDataNetworkTypeForSubscriber",
                "getNetworkTypeForSubscriber" -> handleGetNetworkType(method, args, isVirtual)
                "getPhoneType" -> if (isVirtual) 1 /* GSM */ else invokeOriginalOf(original, method, args)
                else -> invokeOriginalOf(original, method, args)
            }
        } catch (e: SecurityException) {
            Timber.tag(TAG).w(e, "SecurityException in ${method.name}: ${e.message}")
            throw e
        } catch (e: Exception) {
            val cause = (e as? java.lang.reflect.InvocationTargetException)?.cause ?: e
            if (cause is SecurityException) {
                Timber.tag(TAG).w(cause, "SecurityException in ${method.name}: ${cause.message}")
                throw cause
            }
            Timber.tag(TAG).e(e, "Error in ${method.name}")
            getDefaultForMethod(method.name)
        }
    }

    private fun getDefaultForMethod(methodName: String): Any? {
        return when {
            methodName.contains("NetworkType", ignoreCase = true) -> 13 // LTE
            methodName.contains("SimState", ignoreCase = true) -> 5 // SIM_STATE_READY
            methodName.contains("PhoneType", ignoreCase = true) -> 1 // GSM
            else -> null
        }
    }

    private fun handleGetDeviceId(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(safeMyPid())
        return profile?.imei?.ifEmpty { generateFakeImei() } ?: invokeOriginalOf(original, method, args)
    }

    private fun handleGetImei(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(safeMyPid())
        return profile?.imei?.ifEmpty { generateFakeImei() } ?: invokeOriginalOf(original, method, args)
    }

    private fun handleGetSubscriberId(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(safeMyPid())
        val mcc = profile?.mcc ?: "310"
        val mnc = profile?.mnc ?: "260"
        return "${mcc}${mnc}${generateConsistentDigits(profile?.serial ?: "default", 10)}"
    }

    private fun handleGetLineNumber(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        if (!manager.guestPermissionGrantedAny(*LINE1_PERMISSIONS)) {
            svcTrace("telephony", method.name, true, "permission=denied", args, null, -1, null)
            throw SecurityException(
                "getLine1NumberForDisplay: Neither user ${safeMyUid()} nor current process has " +
                    "android.permission.READ_PHONE_STATE, android.permission.READ_SMS, " +
                    "or android.permission.READ_PHONE_NUMBERS"
            )
        }
        val profile = manager.getDeviceProfileForPid(safeMyPid())
        return if (profile?.carrierName?.isNotEmpty() == true) {
            "+1${generateConsistentDigits(profile.serial, 10)}"
        } else {
            ""
        }
    }

    private fun handleGetSimOperator(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(safeMyPid())
        return profile?.carrierName?.ifEmpty { null } ?: invokeOriginalOf(original, method, args)
    }

    private fun handleGetNetworkOperator(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(safeMyPid())
        return profile?.carrierName?.ifEmpty { null } ?: invokeOriginalOf(original, method, args)
    }

    private fun handleGetSimSerial(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(safeMyPid())
        return generateConsistentDigits(profile?.serial ?: "simserial", 20)
    }

    private fun handleGetSimState(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        // SIM_STATE_READY = 5
        return 5
    }

    private fun handleGetMeid(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(safeMyPid())
        return profile?.let { generateConsistentDigits(it.serial.ifEmpty { "meid" }, 14) }
            ?: invokeOriginalOf(original, method, args)
    }

    private fun handleGetNetworkType(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        return invokeOriginalOf(original, method, args)
    }

    private fun generateFakeImei(): String {
        // Deterministic 15-digit IMEI with valid Luhn check
        val base = "35${generateConsistentDigits("imei_default", 12)}"
        return base.take(14) + luhnCheckDigit(base.take(14))
    }

    private fun generateConsistentDigits(seed: String, length: Int): String {
        val hash = seed.hashCode().toLong().let { if (it < 0) -it else it }
        val sb = StringBuilder()
        var value = hash
        for (i in 0 until length) {
            sb.append((value % 10).toInt())
            value = value / 10 + hash * (i + 1)
            if (value < 0) value = -value
        }
        return sb.toString().take(length)
    }

    private fun luhnCheckDigit(number: String): Char {
        var sum = 0
        var alternate = true
        for (i in number.length - 1 downTo 0) {
            var n = number[i] - '0'
            if (alternate) {
                n *= 2
                if (n > 9) n -= 9
            }
            sum += n
            alternate = !alternate
        }
        return ((10 - (sum % 10)) % 10 + '0'.code).toChar()
    }

    private fun safeMyPid(): Int = runCatching { android.os.Process.myPid() }.getOrDefault(-1)

    private fun safeMyUid(): Int = runCatching { android.os.Process.myUid() }.getOrDefault(-1)
}
