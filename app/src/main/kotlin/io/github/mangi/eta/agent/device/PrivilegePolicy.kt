package io.github.mangi.eta.agent.device

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

internal enum class PrivilegeMethod { ROOT, SHIZUKU }

/** 用户选择的授权方式。Root 才是 uid 0；Shizuku 只表示 shell。 */
internal object PrivilegePolicy {
    private const val PREFERENCES = "eta_privilege_method"
    private const val METHOD = "method"
    private const val LIMIT_DISMISSED = "shell_limit_dismissed"
    private const val LIMIT_LAST_SHOWN = "shell_limit_last_shown"
    const val LIMIT_INTERVAL_MS = 12 * 60 * 60 * 1000L

    private val mutableMethod = MutableStateFlow(PrivilegeMethod.ROOT)
    val method: StateFlow<PrivilegeMethod> = mutableMethod.asStateFlow()
    private var preferences: android.content.SharedPreferences? = null

    fun initialize(context: Context) {
        val prefs = context.applicationContext.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
        preferences = prefs
        mutableMethod.value = methodOf(prefs.getString(METHOD, PrivilegeMethod.ROOT.name))
    }

    fun select(context: Context, method: PrivilegeMethod) {
        val prefs = preferences(context)
        prefs.edit().putString(METHOD, method.name).apply()
        mutableMethod.value = method
        // method 变了必须重算 provider：PrivilegedApiAccess 的 state 是缓存的，
        // 不刷新的话 useShell() 会一直读到旧的 NONE，命令就降级成本地执行。
        when (method) {
            PrivilegeMethod.ROOT -> {
                PrivilegedApiAccess.refresh(context)
                RootAccess.request(context)
            }
            PrivilegeMethod.SHIZUKU -> {
                PrivilegedApiAccess.refresh(context)
                PrivilegedApiAccess.requestShizuku(context)
            }
        }
    }

    fun useSu(): Boolean = mutableMethod.value == PrivilegeMethod.ROOT && RootAccess.isGranted

    fun useShell(): Boolean =
        mutableMethod.value == PrivilegeMethod.SHIZUKU &&
            PrivilegedApiAccess.state.value.provider == PrivilegedApiProvider.SHIZUKU

    fun shouldShowShellLimitation(nowMs: Long = System.currentTimeMillis()): Boolean {
        val prefs = preferences ?: return false
        if (!useShell() || prefs.getBoolean(LIMIT_DISMISSED, false)) return false
        return nowMs - prefs.getLong(LIMIT_LAST_SHOWN, 0L) >= LIMIT_INTERVAL_MS
    }

    fun markShellLimitationShown(nowMs: Long = System.currentTimeMillis()) {
        preferences?.edit()?.putLong(LIMIT_LAST_SHOWN, nowMs)?.apply()
    }

    fun dismissShellLimitation() {
        preferences?.edit()?.putBoolean(LIMIT_DISMISSED, true)?.apply()
    }

    private fun preferences(context: Context) = preferences ?: context.applicationContext
        .getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
        .also { preferences = it }

    private fun methodOf(value: String?): PrivilegeMethod =
        PrivilegeMethod.entries.firstOrNull { it.name == value } ?: PrivilegeMethod.ROOT
}

internal fun shouldShowShellLimitation(
    shellActive: Boolean,
    dismissed: Boolean,
    elapsedSinceShownMs: Long,
    intervalMs: Long = PrivilegePolicy.LIMIT_INTERVAL_MS,
): Boolean = shellActive && !dismissed && elapsedSinceShownMs >= intervalMs

internal fun privilegedCommandAllowed(
    command: String,
    shell: Boolean,
): Boolean = shell && PrivilegedCommandPolicy.allowsShell(command)
