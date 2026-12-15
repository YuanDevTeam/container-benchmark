package io.github.yuandevteam.vole.matrix

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Bundle
import android.os.Process
import android.os.SystemClock
import android.view.WindowManager
import android.widget.TextView
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread
import org.json.JSONObject

object Generator {
    init { System.loadLibrary("matrix_driver") }
    @JvmStatic external fun run(input: ByteArray, vpn: Long, ethernet: Long): ByteArray
    @JvmStatic external fun cancel()
}

internal fun Context.runDirectory(input: Intent): File {
    val id = requireNotNull(input.getStringExtra("window"))
    require(id.matches(Regex("[a-f0-9]{32}")))
    val dir = filesDir.resolve("matrix/$id")
    require(dir.isDirectory && dir.read("manifest.json").getString("runID") == id)
    return dir
}

internal fun File.read(name: String) = JSONObject(resolve(name).readText())

internal fun File.publish(name: String, value: JSONObject) {
    val tmp = resolve(".$name.tmp")
    tmp.writeText(value.toString())
    check(tmp.renameTo(resolve(name)))
}

internal fun ConnectivityManager.ethernet(address: String): Network {
    return allNetworks.single { net ->
        val caps = getNetworkCapabilities(net) ?: return@single false
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ||
                (android.os.Build.VERSION.SDK_INT >= 31 &&
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_USB))) &&
            getLinkProperties(net)?.linkAddresses?.any { it.address.hostAddress == address } == true
    }
}

class MatrixActivity : Activity() {
    private var dir: File? = null
    private val interrupted = AtomicBoolean()

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        setContentView(TextView(this).apply { text = "Vole Matrix Test" })
        if (intent.hasExtra("window")) {
            val work = runDirectory(intent)
            check(work.resolve("pending").renameTo(work.resolve("claimed")))
            dir = work
        }
        val consent = VpnService.prepare(this)
        if (consent == null) begin() else startActivityForResult(consent, 1)
    }

    override fun onActivityResult(code: Int, result: Int, data: Intent?) {
        super.onActivityResult(code, result, data)
        if (code == 1 && result == RESULT_OK && VpnService.prepare(this) == null) {
            begin()
        } else {
            dir?.publish("host-result.json", JSONObject().put("status", "VPN_DENIED"))
            finish()
        }
    }

    private fun begin() {
        val work = dir ?: return finish()
        val host = JSONObject().put("runID", work.name).put("activityPID", Process.myPid())
        val service = Intent(this, MatrixVpnService::class.java).putExtra("window", work.name)
        startForegroundService(service)
        thread(name = "matrix-generator") {
            try {
                generate(work, host)
            } catch (error: Exception) {
                host.put("error", error.javaClass.simpleName)
            } finally {
                work.resolve("stop").createNewFile()
                val closed = work.resolve("vpn-closed.json")
                val until = SystemClock.elapsedRealtime() + 20_000
                while (!closed.exists() && SystemClock.elapsedRealtime() < until) Thread.sleep(30)
                if (closed.exists()) host.put("vpn", work.read(closed.name))
                val ok = host.optBoolean("completed") && host.optJSONObject("vpn")?.optBoolean("normalStop") == true
                // A successful host hand-off is not a performance verdict.
                work.publish("host-result.json", host.put("status", if (ok) "JOINED" else "ERROR"))
                runOnUiThread { finish() }
            }
        }
    }

    private fun generate(work: File, host: JSONObject) {
        val cm = checkNotNull(getSystemService(ConnectivityManager::class.java))
        val manifest = work.read("manifest.json")
        val deadline = SystemClock.elapsedRealtime() + 20_000
        val closed = work.resolve("vpn-closed.json")
        while (!work.resolve("vpn-ready.json").exists()) {
            check(!closed.exists() && !work.resolve("cancel").exists())
            check(SystemClock.elapsedRealtime() < deadline)
            Thread.sleep(25)
        }
        val ready = work.read("vpn-ready.json")
        val vpn = ready.getLong("vpnNetwork")
        val physical = ready.getLong("ethernetNetwork")
        val iface = ready.getString("interface")
        val vpnNet = Network.fromNetworkHandle(vpn)
        val ethernet = Network.fromNetworkHandle(physical)
        fun connected() = cm.getLinkProperties(vpnNet)?.interfaceName == iface &&
            cm.getNetworkCapabilities(vpnNet)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true &&
            cm.getLinkProperties(ethernet)?.interfaceName == ready.getString("ethernetInterface")
        check(connected() && vpn != physical && ready.getInt("vpnPID") != Process.myPid())
        host.put("ready", ready)
        val running = AtomicBoolean(true)
        val expires = SystemClock.elapsedRealtime() + 210_000
        val monitor = thread(name = "matrix-cancel") {
            while (running.get()) {
                if (interrupted.get() || closed.exists() || work.resolve("cancel").exists() ||
                    SystemClock.elapsedRealtime() > expires || !connected()) {
                    interrupted.set(true)
                    Generator.cancel()
                }
                Thread.sleep(150)
            }
        }
        try {
            val bytes = Generator.run(work.resolve("manifest.json").readBytes(), vpn, physical)
            val result = JSONObject(bytes.toString(Charsets.UTF_8))
            val temp = work.resolve(".driver-result.tmp")
            temp.writeBytes(bytes)
            check(temp.renameTo(work.resolve("driver-result.json")))
            check(!interrupted.get() && connected())
            check(result.getString("runID") == work.name &&
                result.getString("windowID") == manifest.getString("windowID"))
            host.put("completed", result.getBoolean("executionOK"))
        } finally {
            running.set(false)
            monitor.join()
            host.put("monitorJoined", !monitor.isAlive)
        }
    }

    override fun onDestroy() {
        if (dir != null) interrupted.set(true)
        super.onDestroy()
    }
}
