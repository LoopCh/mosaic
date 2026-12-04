package io.github.loopch.mosaic

import android.content.pm.PackageManager
import android.net.VpnService
import org.json.JSONObject

internal class VpnAppRules(settings: JSONObject, private val mosaic: String) {
    private val mode = settings.optString("apps_mode", "all")
    private val packages = settings.optJSONArray("apps")?.let { apps ->
        (0 until apps.length()).map { apps.optString(it) }.filter { it.isNotBlank() && it != mosaic }
    }.orEmpty()

    fun canSave(pm: PackageManager): Boolean = mode != "only" || packages.any { pkg ->
        try {
            pm.getPackageUid(pkg, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
    }

    fun apply(builder: VpnService.Builder): Boolean {
        if (mode == "only") {
            var allowed = false
            for (pkg in packages) {
                try {
                    builder.addAllowedApplication(pkg)
                    allowed = true
                } catch (_: PackageManager.NameNotFoundException) {
                    // The app may have been uninstalled after saving the profile.
                }
            }
            return allowed
        }

        // Mosaic's own engines and direct connections must stay outside the VPN.
        builder.addDisallowedApplication(mosaic)
        if (mode == "bypass") {
            for (pkg in packages) {
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                    // An uninstalled app has no traffic to exclude.
                }
            }
        }
        return true
    }
}
