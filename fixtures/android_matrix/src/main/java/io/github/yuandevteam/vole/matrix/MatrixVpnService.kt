package io.github.yuandevteam.vole.matrix

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import io.github.yuandevteam.vole.NativeVole
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.system.exitProcess
import org.json.JSONObject

class MatrixVpnService : VpnService() {
    private val busy = AtomicBoolean()
    private val revoked = AtomicBoolean()
    private val protectedCount = AtomicInteger()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null || !busy.compareAndSet(false, true)) return START_NOT_STICKY
        val work = runDirectory(intent)
        val id = "matrix-vpn"
        checkNotNull(getSystemService(NotificationManager::class.java)).createNotificationChannel(
            NotificationChannel(id, "Test VPN", NotificationManager.IMPORTANCE_LOW)
        )
        startForeground(1, Notification.Builder(this, id)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle("Vole Matrix Test").build())
        thread(name = "matrix-vpn") {
            val status = JSONObject().put("runID", work.name).put("vpnPID", Process.myPid())
            val cpu = Process.getElapsedCpuTime()
            try {
                runTunnel(work, status)
                status.put("normalStop", !revoked.get())
            } catch (error: Exception) {
                status.put("normalStop", false).put("error", error.javaClass.simpleName)
            } finally {
                status.put("cpuMS", Process.getElapsedCpuTime() - cpu)
                    .put("protectedSockets", protectedCount.get())
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                work.publish("vpn-closed.json", status)
                // Finish this fixture's isolated :vpn process after Stop and destroy.
                // Every new window gets fresh Core state and its own data directory.
                exitProcess(if (status.optBoolean("normalStop")) 0 else 1)
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        revoked.set(true)
        super.onRevoke()
    }

    inner class Protector(private val physical: Network) {
        fun protect(fd: Int): Boolean {
            if (!this@MatrixVpnService.protect(fd)) return false
            return try {
                ParcelFileDescriptor.fromFd(fd).use { physical.bindSocket(it.fileDescriptor) }
                protectedCount.incrementAndGet()
                true
            } catch (_: Exception) {
                false
            }
        }
    }

    private fun runTunnel(work: File, status: JSONObject) {
        val cm = checkNotNull(getSystemService(ConnectivityManager::class.java))
        val physical = cm.ethernet(work.read("launch.json").getString("phoneIPv4"))
        check(cm.allNetworks.none { cm.getNetworkCapabilities(it)
            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true })
        val manifest = work.read("manifest.json")
        val document = work.read("core-config.json")
        val config = document.getJSONObject("config")
        val mtu = config.getJSONObject("tun").getInt("mtu")
        val source = manifest.getString("fixtureClientIPv4")
        val origins = manifest.getJSONObject("businessOriginIPv4")
        val routes = mutableSetOf(origins.getString("hit"), origins.getString("miss"), "198.18.0.1")
        manifest.optJSONArray("androidMasqueNodeDnsAliases")?.let { aliases ->
            for (index in 0 until aliases.length()) routes.add(aliases.getString(index))
        }
        val builder = Builder().setSession("Vole Matrix Test").setMtu(mtu).setBlocking(false)
            .addAddress(source, 32).addAllowedApplication(packageName)
            .setUnderlyingNetworks(arrayOf(physical))
        routes.forEach { builder.addRoute(it, 32) }
        val controller = Protector(physical)
        check(NativeVole.nativeRegisterProtectController(controller))
        try {
            checkNotNull(builder.establish()).use { tun ->
                config.getJSONObject("tun").put("file-descriptor", tun.fd)
                invoke("initialize", JSONObject().put("dataDir", work.absolutePath))
                val instance = invoke("createInstance").getString("instanceId")
                try {
                    invoke("start", JSONObject()
                        .put("configYaml", config.toString())
                        .put("httpConfigYaml", document.getString("httpPluginYaml"))
                        .put("httpContext", document.getJSONObject("httpContext")), instance)
                    try {
                        waitForGenerator(work, cm, physical, source, routes, mtu)
                    } finally {
                        invoke("stop", instance = instance)
                        check(invoke("getState", instance = instance).getString("state") == "stopped")
                        status.put("stopped", true)
                    }
                } finally {
                    invoke("destroyInstance", instance = instance)
                    status.put("destroyed", true)
                }
            }
        } finally {
            check(NativeVole.nativeUnregisterProtectController())
        }
    }

    private fun waitForGenerator(work: File, cm: ConnectivityManager, physical: Network,
                                 source: String, routes: Set<String>, mtu: Int) {
        val start = SystemClock.elapsedRealtime()
        var vpn: Network? = null
        while (vpn == null) {
            check(!revoked.get() && SystemClock.elapsedRealtime() - start < 10_000)
            vpn = cm.allNetworks.singleOrNull { net ->
                val link = cm.getLinkProperties(net) ?: return@singleOrNull false
                cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true &&
                    link.linkAddresses.any { it.address.hostAddress == source } &&
                    routes.all { address -> link.routes.any {
                        it.destination.prefixLength == 32 && it.destination.address.hostAddress == address
                    } }
            }
            if (vpn == null) Thread.sleep(30)
        }
        val link = checkNotNull(cm.getLinkProperties(vpn))
        check(link.mtu == mtu && link.routes.none { it.isDefaultRoute })
        work.publish("vpn-ready.json", JSONObject().put("vpnPID", Process.myPid())
            .put("runID", work.name).put("interface", checkNotNull(link.interfaceName))
            .put("mtu", link.mtu).put("vpnNetwork", vpn.networkHandle)
            .put("ethernetNetwork", physical.networkHandle)
            .put("ethernetInterface", checkNotNull(cm.getLinkProperties(physical)?.interfaceName)))
        while (!work.resolve("stop").exists()) {
            check(!revoked.get() && SystemClock.elapsedRealtime() - start < 240_000)
            Thread.sleep(50)
        }
    }

    private fun invoke(method: String, payload: JSONObject = JSONObject(), instance: String? = null): JSONObject {
        val request = JSONObject().put("method", method).put("payload", payload)
        if (instance != null) request.put("instanceId", instance)
        val reply = JSONObject(NativeVole.nativeInvoke(request.toString().toByteArray()).toString(Charsets.UTF_8))
        check(reply.getBoolean("success")) { method }
        return reply.optJSONObject("data") ?: JSONObject()
    }
}
