package obscura.app

import java.io.IOException
import java.util.Base64
import obscura.core.Failure
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/** What to show the person. Never holds a secret. */
open class Problem(override val message: String) : Exception(message) {
    companion object {
        fun locked() = Problem("Obscura is locked.")

        /** Any error, in words that say what to do. */
        fun words(e: Throwable): String = when (e) {
            is Problem -> e.message
            is ServerError -> e.words
            is Failure.Because ->
                if (e.reason.startsWith("could not decrypt")) "Wrong password."
                else e.reason.replaceFirstChar { it.uppercase() } + "."
            // Its message can quote the text, which may be a secret.
            is JSONException -> "Unexpected data."
            is IOException -> "Obscura can't use its storage."
            else -> "Something went wrong (${e.javaClass.simpleName})."
        }
    }
}

class KeysChanged : Problem("Your master password or emergency kit was changed on another device.")

fun <T> JSONArray.each(read: (JSONObject) -> T): List<T> = List(length()) { read(getJSONObject(it)) }

private fun JSONObject.objects(key: String): List<JSONObject> = optJSONArray(key)?.each { it } ?: emptyList()

/** An item, edited in place. Its JSON is what Rust gave and gets back, so what
 *  this version doesn't know survives. */
class Item(val json: JSONObject = JSONObject()) {
    var title by Text("title")
    var username by Text("username")
    var folder by Text("folder")
    var password by Text("password")
    var notes by Text("notes")
    var places by Objects("associations")
    var totp by Objects("totp")
    var passkeys by Objects("passkeys")
    val fields by Objects("fields")
    val history by Objects("password_history")

    fun copy() = Item(JSONObject(json.toString()))

    private class Text(val key: String) {
        operator fun getValue(item: Item, p: Any?): String = item.json.optString(key)
        operator fun setValue(item: Item, p: Any?, value: String) {
            item.json.put(key, value)
        }
    }

    private class Objects(val key: String) {
        operator fun getValue(item: Item, p: Any?): List<JSONObject> = item.json.objects(key)
        operator fun setValue(item: Item, p: Any?, value: List<JSONObject>) {
            item.json.put(key, JSONArray(value))
        }
    }
}

/** How an association reads in a list. */
fun describe(place: JSONObject): Pair<String, String> = when (place.optString("type")) {
    "website" -> {
        val port = if (place.isNull("port")) "" else ":${place.getInt("port")}"
        val scheme = if (place.optBoolean("insecure")) "http://" else ""
        val exact = place.optString("scope") == "host"
        scheme + place.optString("host") + port to if (exact) "This address only" else "And the rest of its site"
    }
    "ios_app" -> place.optString("bundle_id") to "iPhone app"
    "android_app" -> place.optString("package") to "Android app"
    else -> "Unknown" to "From a newer version"
}

data class Row(
    val id: String, val title: String, val username: String, val folder: String,
    /** 2 belongs here, 1 needs confirming, 0 doesn't. */
    val matches: Int,
    val password: Boolean, val totp: Boolean, val passkey: Boolean,
) {
    constructor(j: JSONObject) : this(
        j.getString("id"), j.getString("title"), j.getString("username"), j.getString("folder"), j.optInt("matches", 2),
        j.getBoolean("password"), j.getBoolean("totp"), j.optBoolean("passkey"),
    )

    val name get() = title.ifEmpty { "Untitled" }
    val detail
        get() = when {
            username.isNotEmpty() -> username
            passkey -> "Passkey"
            totp -> "One-time code"
            else -> "No username"
        }
}

data class Code(val code: String, val left: Int, val period: Int, val issuer: String) {
    constructor(j: JSONObject) : this(j.getString("code"), j.getInt("left"), j.optInt("period", 30), j.optString("issuer"))

    /** "123 456" */
    val spaced get() = if (code.length < 6) code else code.take(code.length / 2) + " " + code.drop(code.length / 2)
}

data class Kit(val server: String, val account: String, val secretKey: String) {
    constructor(j: JSONObject) : this(j.getString("server"), j.getString("account"), j.getString("secret_key"))

    val lines get() = listOf("Server" to server, "Account id" to account, "Secret key" to secretKey)
    override fun toString() = "Kit"
}

data class Choice(val item: String, val title: String, val credential: String, val user: String) {
    constructor(j: JSONObject) :
        this(j.getString("item"), j.getString("title"), j.getString("credential_id"), j.getString("user_name"))

    val name get() = user.ifEmpty { title }
}

class Proposal(j: JSONObject) {
    val display: String = j.getString("display")
    val warnings = j.getJSONArray("warnings").each {
        when (it.getString("kind")) {
            "looks_like" ->
                "This is not ${it.optString("site")}, but its name is similar. Sites that steal passwords do this."
            "insecure" -> "This page isn't secure: others on the network can read what's typed into it."
            "internationalised" -> "This name uses letters that can pass for others. It's shown in its plain form."
            "different_signer" ->
                "This app has the right name but comes from a different developer. It may be a copy."
            "unknown_signer" -> "Android didn't say who made this app."
            else -> "Check this carefully."
        }
    }
}

data class Device(val id: String, val name: String, val signedIn: Long, val seen: Long, val current: Boolean) {
    constructor(j: JSONObject) :
        this(j.getString("id"), j.getString("name"), j.getLong("signed_in"), j.getLong("last_seen"), j.getBoolean("current"))
}

class Preview(j: JSONObject) {
    class Suggestion(j: JSONObject) {
        val name = "${j.getString("issuer")} ${j.getString("account")}".trim()
        val home: String? = if (j.isNull("home")) null else j.getString("home")
        val homeId: String? = if (j.isNull("home_id")) null else j.getString("home_id")
    }

    val items = j.getInt("items")
    val passkeys = j.getInt("passkeys")
    val codes = j.getJSONArray("codes").each(::Suggestion)
    val notices = j.getJSONArray("notices").each {
        "${it.getString("entry").ifEmpty { "Untitled" }}: ${it.getString("message")}"
    }
}

val ByteArray.base64url: String get() = Base64.getUrlEncoder().withoutPadding().encodeToString(this)
val String.fromBase64url: ByteArray get() = Base64.getUrlDecoder().decode(trimEnd('='))
