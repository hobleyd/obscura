package obscura.app

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import org.json.JSONException
import org.json.JSONObject

/** `status` is 0 if it couldn't be reached. */
class ServerError(val status: Int, val code: String) : Exception(code) {
    /** Worth trying again later without telling anyone it's broken. */
    val offline get() = status == 0 || status >= 500 || status == 429

    val words
        get() = when (code) {
            "unreachable" -> "The server can't be reached. Check that you're on your home network or VPN."
            "bad_invite" -> "That invitation isn't valid. It may have been used already, or be over a week old."
            "not_found" -> "The server doesn't know that account."
            "sign_in_failed" -> "The server refused the sign-in."
            "slow_down" -> "Too many tries. Wait a minute and try again."
            else -> "The server answered: $code."
        }
}

/** Requests to the person's own server. What they say, and whether to believe
 *  the answers, is decided in Rust. */
object Server {
    /** A dishonest server could otherwise fill the memory. */
    private const val MOST = 64 shl 20

    suspend fun send(method: String, server: String, path: String, body: String? = null, token: String? = null, patience: Int = 15_000) =
        request(method, "$server/api/v1$path", MOST, body, token, patience)

    /** What a site says about which apps may use its passkeys. */
    suspend fun links(site: String): String? = try {
        request("GET", "https://$site/.well-known/assetlinks.json", 1 shl 20)
    } catch (_: ServerError) {
        null
    }

    /** Have I Been Pwned's list for 5 of the 40 digits of a password's hash.
     *  Empty if it can't be had, which Rust takes for a refusal. */
    suspend fun breaches(prefix: String): String = try {
        request("GET", "https://api.pwnedpasswords.com/range/$prefix", 1 shl 20, padded = true)
    } catch (_: ServerError) {
        ""
    }

    private suspend fun request(
        method: String, address: String, most: Int, body: String? = null, token: String? = null,
        patience: Int = 15_000, padded: Boolean = false,
    ): String = runInterruptible(Dispatchers.IO) {
        val link = URI(address).toURL().openConnection() as HttpURLConnection
        try {
            link.requestMethod = method
            // Following a redirect could hand the session to another address.
            link.instanceFollowRedirects = false
            link.useCaches = false
            link.connectTimeout = minOf(patience, 10_000)
            link.readTimeout = patience
            if (padded) link.setRequestProperty("Add-Padding", "true")
            token?.let { link.setRequestProperty("Authorization", "Bearer $it") }
            body?.let {
                link.doOutput = true
                link.setRequestProperty("Content-Type", "application/json")
                link.outputStream.use { out -> out.write(it.toByteArray()) }
            }
            val status = link.responseCode
            if (status !in 200..299) {
                val said = link.errorStream?.use { String(it.readNBytes(1 shl 16)) } ?: ""
                val code = try { JSONObject(said).getString("error") } catch (_: JSONException) { "error $status" }
                throw ServerError(status, code)
            }
            val answer = link.inputStream.use { it.readNBytes(most + 1) }
            if (answer.size > most) throw ServerError(status, "too much")
            String(answer)
        } catch (_: IOException) {
            throw ServerError(0, "unreachable")
        } finally {
            link.disconnect()
        }
    }
}
