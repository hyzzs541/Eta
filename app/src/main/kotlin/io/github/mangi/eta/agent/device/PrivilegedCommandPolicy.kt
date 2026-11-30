package io.github.mangi.eta.agent.device

/**
 * shell UID（Shizuku）能执行的命令策略。
 *
 * ## 风险声明
 *
 * [allowsShell] 放行**任意** shell 命令，包括管道 `|`、重定向 `>` `<`、
 * 命令替换 `$()`、反引号与多语句 `;`。这等于把完整 shell 执行权交给 agent：
 * 它可以读遍 shell 可读的文件、拉起任意系统命令、改写可写目录。
 *
 * 仅在用户显式选择 Shizuku 授权时生效，且依然受 [rootMarkers] 拦截，
 * 不会越权到 /data/data、/data/user、/data/system、/data/misc、/data/adb
 * 等只有 uid 0 才能读的私有目录。
 *
 * 内层校验仍由 [PrivilegedShellUserService] 执行（同样是 shell UID），
 * 因此放宽策略不会提升实际进程权限，只是不再用白名单裁剪命令形态。
 */
internal object PrivilegedCommandPolicy {
    /**
     * uid 0 才能访问的路径与进程注入工具。命中任一标记即拒绝。
     *
     * shell 身份读这些位置必然失败，提前拦截可以给出明确错误，
     * 而不是把 EACCES 原样抛给模型。
     */
    private val rootMarkers = listOf(
        "app_process", "chroot", "unshare", "nsenter", " mount",
        "/data/data", "/data/user", "/data/system", "/data/misc", "/data/adb",
    )

    /** 是否有任意命令被放行（保留给调用方做能力探测）。 */
    const val SHELL_ALLOWS_ANY_COMMAND: Boolean = true

    fun allowsShell(command: String): Boolean {
        val trimmed = command.trim()
        if (trimmed.isEmpty()) return false
        return rootMarkers.none { marker -> marker in trimmed }
    }
}
