package io.github.loopch.mosaic

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CompletableDeferred
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/**
 * Keeps Mosaic running in the foreground while connected.
 *
 * VPN mode: creates the VPN interface and hands its descriptor to the Rust core,
 * which runs its own TCP/IP stack on it. Mosaic itself is excluded from the VPN
 * (addDisallowedApplication), so the engines and direct connections go straight
 * to the network and never loop back into the tunnel.
 *
 * Proxy mode: just the local SOCKS5/HTTP proxy, kept alive by the foreground service.
 */
class MosaicVpnService : VpnService() {

    companion object {
        const val CHANNEL = "vpn"
        private const val NOTIF_ID = 1
        private const val ACTION_START = "start"
        private const val ACTION_STOP = "stop"
        private const val EXTRA_VPN = "vpn"
        private const val EXTRA_PORT = "port"
        private const val EXTRA_RESTART = "restart"
        private const val EXTRA_REQUEST = "request"

        private val requestIds = AtomicLong()
        private val requests = ConcurrentHashMap<Long, CompletableDeferred<String>>()
        // A destroyed service can still have native cleanup queued when a new one starts.
        private val commands = Executors.newSingleThreadExecutor()

        /** True while connected through this service (for the tile and boot). */
        @Volatile var running = false
            private set

        /** Android's own kill switch, read while the VPN runs (API 29+): always-on VPN and
         *  "Block connections without VPN". Null until known. */
        @Volatile var alwaysOn: Boolean? = null
            private set
        @Volatile var lockdown: Boolean? = null
            private set

        /** How often the notification text follows the node checks (they run every 20 s). */
        private const val WATCH_MS = 10_000L

        /** Start and wait for the result: `{"ok":null}` or `{"err":"…"}`. */
        suspend fun start(ctx: Context, vpn: Boolean, port: Int, restart: Boolean): String {
            val i = Intent(ctx, MosaicVpnService::class.java).setAction(ACTION_START)
                .putExtra(EXTRA_VPN, vpn).putExtra(EXTRA_PORT, port).putExtra(EXTRA_RESTART, restart)
            return request(i) { ctx.startForegroundService(it) }
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, MosaicVpnService::class.java).setAction(ACTION_STOP))
        }

        suspend fun stopAndWait(ctx: Context): String = request(
            Intent(ctx, MosaicVpnService::class.java).setAction(ACTION_STOP)
        ) { ctx.startService(it) }

        private suspend fun request(intent: Intent, send: (Intent) -> Unit): String {
            val id = requestIds.incrementAndGet()
            val result = CompletableDeferred<String>()
            requests[id] = result
            try {
                send(intent.putExtra(EXTRA_REQUEST, id))
                return result.await()
            } finally {
                requests.remove(id)
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val result = intent?.let { requests.remove(it.getLongExtra(EXTRA_REQUEST, 0)) }
        when (intent?.action) {
            ACTION_STOP -> {
                Native.cancelDns()
                commands.execute {
                    setRunning(false)
                    val reply = Native.invoke("disconnect", "{}")
                    stopSelfResult(startId)
                    result?.complete(reply)
                }
            }
            ACTION_START -> {
                val vpn = intent!!.getBooleanExtra(EXTRA_VPN, true)
                val restart = intent.getBooleanExtra(EXTRA_RESTART, false)
                goForeground(vpn, intent.getIntExtra(EXTRA_PORT, 7890))
                commands.execute {
                    // Native.startVpn already replaces the core session. Proxy mode connects
                    // without a TUN descriptor and needs to close the old session explicitly.
                    if (restart && !vpn) Native.invoke("disconnect", "{}")
                    val reply = if (vpn) startVpn() else Native.invoke("connect", "{}")
                    val failed = reply.contains("\"err\"")
                    setRunning(!failed)
                    if (failed) stopSelfResult(startId)
                    result?.complete(reply)
                }
            }
            else -> {
                // Restarted by the system ("always-on VPN" or after being killed): reconnect as VPN.
                goForeground(true, 0)
                commands.execute {
                    val failed = startVpn().contains("\"err\"")
                    setRunning(!failed)
                    if (failed) stopSelfResult(startId)
                }
            }
        }
        return START_NOT_STICKY
    }

    private fun startVpn(): String {
        if (prepare(this) != null) return Native.err(getString(R.string.no_permission))
        val builder = Builder()
            .setSession("Mosaic")
            .setMtu(1500)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addAddress("fdfe:dcba:9876::1", 126)
            .addRoute("::", 0)
            .addDnsServer("172.19.0.2")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
        val pfd = try {
            if (!VpnAppRules(Connector.readSettings(), packageName).apply(builder)) {
                return Native.err(getString(R.string.vpn_select_installed_app))
            }
            builder.establish()
        } catch (e: Exception) {
            return Native.err("VPN: ${e.message}")
        } ?: return Native.err(getString(R.string.no_permission))
        val error = Native.startVpn(pfd.detachFd())
        return if (error.isEmpty()) Native.ok() else Native.err(error)
    }

    private fun setRunning(on: Boolean) {
        running = on
        if (on && Build.VERSION.SDK_INT >= 29) {
            alwaysOn = isAlwaysOn
            lockdown = isLockdownEnabled
        }
        Connector.refreshTile(this)
        if (on) watch()
    }

    // The notification is Mosaic's status line on the phone (the tray on a desktop): it says
    // when the server stops answering, or when a node some rules use does — those sites are
    // blocked then (never sent around the VPN), and the user should know why they do not open.
    @Volatile private var watcher: Thread? = null
    private var vpnMode = true
    private var proxyPort = 7890

    private fun watch() {
        if (watcher?.isAlive == true) return
        watcher = thread(name = "mosaic-watch", isDaemon = true) {
            var shown: String? = null
            while (running) {
                try {
                    val reply = org.json.JSONObject(Native.invoke("alerts", "{}"))
                    val a = reply.optJSONObject("ok")
                    if (a != null && !a.optBoolean("connected")) {
                        commands.execute {
                            // A replacement session may have started while this was queued.
                            if (running && runCatching {
                                    org.json.JSONObject(Native.invoke("alerts", "{}"))
                                        .getJSONObject("ok").getBoolean("connected")
                                }.getOrNull() == false) {
                                shutdown()
                            }
                        }
                    }
                    if (a != null && a.optBoolean("connected")) {
                        val down = a.optJSONArray("down")
                        val names = (0 until (down?.length() ?: 0)).map { down!!.optString(it) }
                        val text = when {
                            a.optBoolean("main_down") -> getString(R.string.notif_main_down, a.optString("main"))
                            names.isNotEmpty() -> getString(R.string.notif_routes_down, names.joinToString(", "))
                            else -> getString(R.string.notif_text)
                        }
                        if (text != shown) {
                            shown = text
                            val nm = getSystemService(android.app.NotificationManager::class.java)
                            nm.notify(NOTIF_ID, notification(vpnMode, proxyPort, text, text != getString(R.string.notif_text)))
                        }
                    }
                } catch (_: Exception) {
                    // the core is busy reconnecting: next round
                }
                try {
                    Thread.sleep(WATCH_MS)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }
    }

    private fun shutdown() {
        setRunning(false)
        Native.invoke("disconnect", "{}")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        Native.cancelDns()
        // Another VPN app took over, or the user turned Mosaic off in system settings.
        commands.execute { shutdown() }
    }

    override fun onDestroy() {
        setRunning(false)
        commands.execute { Native.invoke("disconnect", "{}") }
        super.onDestroy()
    }

    private fun goForeground(vpn: Boolean, port: Int) {
        vpnMode = vpn
        proxyPort = port
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        ServiceCompat.startForeground(this, NOTIF_ID, notification(vpn, port), type)
    }

    private fun notification(vpn: Boolean, port: Int, text: String = getString(R.string.notif_text), warn: Boolean = false): Notification {
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val stop = PendingIntent.getService(this, 1, Intent(this, MosaicVpnService::class.java).setAction(ACTION_STOP), flags)
        val title = when {
            warn -> getString(R.string.notif_partial)
            vpn -> getString(R.string.notif_vpn)
            else -> getString(R.string.notif_proxy, port)
        }
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setOnlyAlertOnce(true)
            .setContentIntent(open)
            .setOngoing(true)
            .setShowWhen(false)
            .addAction(0, getString(R.string.disconnect), stop)
            .build()
    }
}
