package obscura.app

import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import androidx.credentials.provider.CallingAppInfo
import java.security.MessageDigest
import obscura.core.siteTrusts
import org.json.JSONObject

/** Who is asking, as `at` in Rust. Everything here comes from Android itself:
 *  what an app says about itself is never used. */
object Callers {
    private fun signers(info: SigningInfo?) = info?.apkContentsSigners.orEmpty().map {
        MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).toHexString()
    }

    private fun signers(context: Context, app: String) = try {
        signers(context.packageManager.getPackageInfo(app, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo)
    } catch (_: PackageManager.NameNotFoundException) {
        emptyList()
    }

    private fun at(app: String, signers: List<String>) = "android:$app:${signers.joinToString(",")}"

    fun app(context: Context, app: String) = at(app, signers(context, app))

    /** The browsers whose word is taken for which page they show, and who signs
     *  them. From Google's list, res/raw/browsers.json. */
    private var list: String? = null

    private fun browsers(context: Context) = list
        ?: context.resources.openRawResource(R.raw.browsers).use { String(it.readBytes()) }.also { list = it }

    fun isBrowser(context: Context, app: String): Boolean {
        val known = JSONObject(browsers(context)).getJSONArray("apps").each { it.getJSONObject("info") }
            .filter { it.getString("package_name") == app }
            .flatMap { it.getJSONArray("signatures").each { s -> s.getString("cert_fingerprint_sha256").replace(":", "").lowercase() } }
        return known.isNotEmpty() && signers(context, app).any { it in known }
    }

    /** The page a browser is asking for, or the app itself. An app not on the
     *  list that claims to speak for a page is refused. */
    class Caller(val at: String, val isPage: Boolean) {
        /** For native apps, the site has the last word: Android doesn't check. */
        suspend fun mayUse(site: String): Boolean = when {
            isPage -> obscura.core.mayUse(at, site)
            // Not a name that could reach elsewhere once it's in an address.
            !site.matches(Regex("[a-z0-9.-]+")) -> false
            else -> Server.links(site)?.let { siteTrusts(it, at) } ?: false
        }
    }

    fun of(context: Context, info: CallingAppInfo): Caller? {
        if (!info.isOriginPopulated()) return Caller(at(info.packageName, signers(info.signingInfo)), false)
        val origin = try { info.getOrigin(browsers(context)) } catch (_: IllegalStateException) { null }
        return origin?.let { Caller(it, true) }
    }
}
