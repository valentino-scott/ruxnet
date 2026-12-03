package com.ruxnet.desktop

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.provider.Settings
import app.tauri.annotation.Command
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.SocketException

@TauriPlugin
class TetheringPlugin(private val activity: Activity) : Plugin(activity) {
    @Command
    fun openSettings(invoke: Invoke) {
        activity.runOnUiThread {
            val actions = listOf(
                "android.settings.TETHER_SETTINGS",
                "com.android.settings.WIFI_TETHER_SETTINGS",
                Settings.ACTION_WIRELESS_SETTINGS,
                Settings.ACTION_SETTINGS
            )
            for (action in actions) {
                try {
                    activity.startActivity(Intent(action))
                    invoke.resolve()
                    return@runOnUiThread
                } catch (_: ActivityNotFoundException) {
                    continue
                } catch (_: SecurityException) {
                    continue
                }
            }
            invoke.reject("Android could not open hotspot and tethering settings.")
        }
    }

    @Command
    fun addresses(invoke: Invoke) {
        val addresses = try {
            NetworkInterface.getNetworkInterfaces()?.toList().orEmpty().asSequence()
                .filter { it.isUp && !it.isLoopback }
                .flatMap { it.inetAddresses.toList().asSequence() }
                .filterIsInstance<Inet4Address>()
                .filter { it.isSiteLocalAddress || it.isLinkLocalAddress }
                .mapNotNull { it.hostAddress }
                .distinct()
                .sorted()
                .toList()
        } catch (_: SocketException) {
            emptyList()
        } catch (_: SecurityException) {
            emptyList()
        }
        invoke.resolve(JSObject().put("addresses", JSArray(addresses)))
    }
}
