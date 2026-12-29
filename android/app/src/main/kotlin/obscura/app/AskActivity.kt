package obscura.app

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.autofill.AutofillManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.provider.PendingIntentHandler
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import obscura.core.appClientData
import obscura.core.website
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/** What another app wants. */
enum class Ask { FILL, CHOOSE, SAVE, USE_PASSKEY, USE_PASSWORD, NEW_PASSKEY, NEW_PASSWORD }

class NewLogin(val at: String, val user: String, val password: String)

/** Answers one request. Every one needs a finger, a face or the master password,
 *  even with the app unlocked: that's what makes "user verified" true. */
class AskActivity : ComponentActivity() {
    private var verified by mutableStateOf(false)
    private var offer by mutableStateOf<Offer?>(null)
    private lateinit var ask: Ask
    private var save: NewLogin? = null

    private class Offer(val row: Row, val proposal: Proposal)

    override fun onCreate(saved: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(saved)
        guard()
        setResult(RESULT_CANCELED)
        model.asking = true
        ask = Ask.valueOf(intent.getStringExtra("ask")!!)
        if (ask == Ask.SAVE) save = held.remove(intent.getStringExtra("held")) ?: return finish()
        if (ask == Ask.NEW_PASSWORD) save = newPassword() ?: return finish()
        if (!model.keeper.isSetUp) return finish()
        setContent {
            Look {
                val offered = offer
                when {
                    !verified -> UnlockScreen(model.keeper, ::finish) { verified = true }
                    offered != null -> OfferScreen(offered.row.name, offered.proposal, { offer = null }, { give(offered.row.id) }) {
                        model.keeper.associate(offered.row.id, at())
                        share()
                        give(offered.row.id)
                    }
                    else -> Contents()
                }
            }
        }
    }

    override fun onStop() {
        super.onStop()
        if (!isFinishing) finish()
    }

    override fun onDestroy() {
        super.onDestroy()
        model.asking = false
        model.scope.launch { model.lock() }
    }

    @Composable
    private fun Contents() = when (ask) {
        Ask.CHOOSE -> ChooseScreen()
        Ask.FILL -> Answer { pick(model.keeper.list().first { it.id == intent.getStringExtra("item") }) }
        Ask.USE_PASSWORD -> {
            val chosen = intent.getStringExtra("item")
            if (chosen == null) ChooseScreen() else Answer { pick(model.keeper.list().first { it.id == chosen }) }
        }
        Ask.USE_PASSKEY -> Answer { usePasskey() }
        Ask.NEW_PASSKEY -> RegisterScreen()
        Ask.SAVE, Ask.NEW_PASSWORD -> SaveScreen(save!!)
    }

    /** For requests with nothing left to decide. */
    @Composable
    private fun Answer(work: suspend () -> Unit) {
        val doing = doing()
        LaunchedEffect(Unit) { doing.run(work) }
        Screen("Obscura", ::finish, "Cancel") { Wrong(doing.problem) }
    }

    // ---- logins ----

    private fun caller(): Callers.Caller {
        val info = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)?.callingAppInfo
            ?: PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)?.callingAppInfo
        return info?.let { Callers.of(this, it) } ?: throw Problem("Obscura doesn't know the browser that's asking.")
    }

    private fun at() = if (ask == Ask.USE_PASSWORD) caller().at else intent.getStringExtra("at")!!

    /** Fills it if it's saved for this place, and otherwise asks. */
    private suspend fun pick(row: Row) {
        val proposal = model.keeper.propose(row.id, at())
        if (proposal == null) give(row.id) else offer = Offer(row, proposal)
    }

    private suspend fun give(id: String) {
        val item = model.keeper.item(id)
        val answer = Intent()
        if (ask == Ask.USE_PASSWORD) {
            PendingIntentHandler.setGetCredentialResponse(answer, GetCredentialResponse(PasswordCredential(item.username, item.password)))
        } else {
            val form = Form.from(intent)
            val code = if (form.codes.isEmpty()) null else model.keeper.codes(id).firstOrNull()?.code
            answer.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, form.fill(item, code))
        }
        done(answer)
    }

    private fun done(answer: Intent) {
        setResult(RESULT_OK, answer)
        finish()
    }

    /** After a change made here. The app may not be opened for days, so the
     *  server gets a few seconds to hear of it now; if not, it goes later. */
    private suspend fun share() { withTimeoutOrNull(4_000) { model.keeper.sync() } }

    @Composable
    private fun ChooseScreen() {
        val doing = doing()
        var search by remember { mutableStateOf("") }
        var rows by remember { mutableStateOf(emptyList<Row>()) }
        val codes = remember { ask == Ask.CHOOSE && Form.from(intent).run { passwords.isEmpty() && codes.isNotEmpty() } }
        LaunchedEffect(search) {
            doing.run { rows = model.keeper.list(at(), search).filter { if (codes) it.totp else it.password } }
        }
        Screen("Choose a login", ::finish, "Cancel", scrolls = false) {
            Wrong(doing.problem)
            Field("Search", search, { search = it })
            if (rows.isEmpty()) Note("Nothing matches.")
            val (here, others) = rows.partition { it.matches == 2 }
            LazyColumn {
                if (here.isNotEmpty()) item { Heading("For this") }
                items(here) { Choose(it.name, it.detail) { doing.run { pick(it) } } }
                if (here.isNotEmpty() && others.isNotEmpty()) item { Heading("Everything else") }
                items(others) { Choose(it.name, it.detail) { doing.run { pick(it) } } }
            }
        }
    }

    // ---- saving a login ----

    private fun newPassword(): NewLogin? {
        val asked = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)?.callingRequest as? CreatePasswordRequest ?: return null
        val at = try { caller().at } catch (_: Problem) { return null }
        return NewLogin(at, asked.id, asked.password)
    }

    @Composable
    private fun SaveScreen(new: NewLogin) {
        val doing = doing()
        var same by remember { mutableStateOf(emptyList<Row>()) }
        val place = remember { if (new.at.startsWith("android:")) new.at.split(':')[1] else new.at.substringAfter("://") }
        LaunchedEffect(Unit) {
            doing.run {
                same = model.keeper.list(new.at).filter { it.matches == 2 && it.username.equals(new.user, ignoreCase = true) }
                // Filled from here a moment ago, most likely.
                if (same.any { model.keeper.item(it.id).password == new.password }) finish()
            }
        }
        Screen("Save this login?", ::finish, "Cancel") {
            Wrong(doing.problem)
            Text(place, Modifier.testTag("place"), fontFamily = FontFamily.Monospace)
            Two("Username", new.user.ifEmpty { "None" })
            same.forEach { row -> Do("Update ${row.name}", doing) { save(row.id, new, place) } }
            Do("Save as a new item", doing) { save(null, new, place) }
        }
    }

    private suspend fun save(over: String?, new: NewLogin, place: String) {
        val item = over?.let { model.keeper.item(it) } ?: Item().apply {
            title = place
            username = new.user
            if (!new.at.startsWith("android:")) places = listOf(JSONObject(website(new.at, false)))
        }
        item.password = new.password
        val id = model.keeper.save(over, item)
        if (over == null && new.at.startsWith("android:")) model.keeper.associate(id, new.at)
        share()
        done(Intent().also { if (ask == Ask.NEW_PASSWORD) PendingIntentHandler.setCreateCredentialResponse(it, CreatePasswordResponse()) })
    }

    // ---- passkeys ----

    private fun Callers.Caller.refusal(site: String) = Problem(
        if (isPage) "This page may not use passkeys for $site." else "$site doesn't say that this app may use its passkeys."
    )

    /** The client data's hash, and the client data where it's ours to write:
     *  browsers write their own, and send only the hash. */
    private fun clientData(caller: Callers.Caller, create: Boolean, challenge: String, hash: ByteArray?): Pair<ByteArray, ByteArray> {
        if (caller.isPage) return (hash ?: throw Problem("The browser's request is incomplete.")) to ByteArray(0)
        val data = appClientData(create, challenge.trimEnd('='), caller.at).toByteArray()
        return MessageDigest.getInstance("SHA-256").digest(data) to data
    }

    private suspend fun usePasskey() {
        val asked = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        val option = asked?.credentialOptions?.firstNotNullOfOrNull { it as? GetPublicKeyCredentialOption }
            ?: throw Problem("The request is incomplete.")
        val caller = caller()
        val wanted = try { JSONObject(option.requestJson) } catch (_: JSONException) { throw Problem("The request is incomplete.") }
        val site = site(wanted, caller) ?: throw Problem("The request is incomplete.")
        if (!caller.mayUse(site)) throw caller.refusal(site)
        val id = intent.getStringExtra("credential")!!
        val (hash, data) = clientData(caller, false, wanted.getString("challenge"), option.clientDataHash)
        val signed = model.keeper.usePasskey(site, id, hash)
        val answer = credential(id, JSONObject()
            .put("clientDataJSON", data.base64url)
            .put("authenticatorData", signed.authenticatorData.base64url)
            .put("signature", signed.signature.base64url)
            .put("userHandle", signed.userHandle))
        done(Intent().also { PendingIntentHandler.setGetCredentialResponse(it, GetCredentialResponse(PublicKeyCredential(answer))) })
    }

    private fun credential(id: String, response: JSONObject) = JSONObject()
        .put("id", id).put("rawId", id).put("type", "public-key").put("authenticatorAttachment", "platform")
        .put("response", response).put("clientExtensionResults", JSONObject()).toString()

    private class NewPasskey(val site: String, val user: String, val name: String, val hash: ByteArray, val data: ByteArray)

    /** Null, with the refusal already given, if there's a passkey here that the site doesn't want doubled. */
    private suspend fun newPasskey(): NewPasskey? {
        val asked = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)?.callingRequest as? CreatePublicKeyCredentialRequest
            ?: throw Problem("The request is incomplete.")
        val caller = caller()
        val wanted = try { JSONObject(asked.requestJson) } catch (_: JSONException) { throw Problem("The request is incomplete.") }
        val site = site(JSONObject().put("rpId", wanted.getJSONObject("rp").optString("id")), caller) ?: throw Problem("The request is incomplete.")
        if (!caller.mayUse(site)) throw caller.refusal(site)
        if (wanted.getJSONArray("pubKeyCredParams").each { it.optInt("alg") }.none { it == ES256 }) {
            throw Problem("$site doesn't accept the kind of passkey Obscura makes.")
        }
        val had = wanted.optJSONArray("excludeCredentials")?.each { it.getString("id").trimEnd('=') }.orEmpty()
        if (had.isNotEmpty() && model.keeper.passkeys(site, had).isNotEmpty()) {
            done(Intent().also {
                PendingIntentHandler.setCreateCredentialException(it, CreatePublicKeyCredentialDomException(InvalidStateError(), "already here"))
            })
            return null
        }
        val user = wanted.getJSONObject("user")
        val (hash, data) = clientData(caller, true, wanted.getString("challenge"), asked.clientDataHash)
        return NewPasskey(site, user.getString("id").trimEnd('='), user.optString("name"), hash, data)
    }

    @Composable
    private fun RegisterScreen() {
        val doing = doing()
        var new by remember { mutableStateOf<NewPasskey?>(null) }
        var homes by remember { mutableStateOf(emptyList<Row>()) }
        LaunchedEffect(Unit) {
            doing.run {
                val asked = newPasskey() ?: return@run
                homes = model.keeper.list("https://${asked.site}").filter { it.matches == 2 }
                new = asked
            }
        }
        Screen("Save a passkey?", ::finish, "Cancel") {
            Wrong(doing.problem)
            val asked = new ?: return@Screen
            Text(asked.site, Modifier.testTag("place"), fontFamily = FontFamily.Monospace)
            if (asked.name.isNotEmpty()) Two("Account", asked.name)
            homes.forEach { home ->
                Choose("Save in ${home.name}", home.detail) { doing.run { register(asked, home.id) } }
                HorizontalDivider()
            }
            Do("Save as a new item", doing) { register(asked, null) }
        }
    }

    private suspend fun register(new: NewPasskey, into: String?) {
        val made = model.keeper.createPasskey(new.site, new.user, new.name, into)
        share()
        val answer = credential(made.credentialId, JSONObject()
            .put("clientDataJSON", new.data.base64url)
            .put("attestationObject", made.attestationObject.base64url)
            .put("authenticatorData", made.authenticatorData.base64url)
            .put("publicKey", made.publicKey.base64url)
            .put("publicKeyAlgorithm", ES256)
            .put("transports", JSONArray(listOf("internal", "hybrid"))))
        done(Intent().also { PendingIntentHandler.setCreateCredentialResponse(it, CreatePublicKeyCredentialResponse(answer)) })
    }

    companion object {
        private const val ES256 = -7
        private val count = AtomicInteger()

        /** A password just typed elsewhere, on its way to being saved. In memory,
         *  as Android keeps what's in an intent. */
        private val held = mutableMapOf<String?, NewLogin>()

        fun hold(new: NewLogin): String {
            held.clear()
            return UUID.randomUUID().toString().also { held[it] = new }
        }

        fun intent(context: Context, ask: Ask): Intent = Intent(context, AskActivity::class.java).putExtra("ask", ask.name)

        /** Android adds the request to it, hence mutable; it can only open this activity. */
        fun pending(context: Context, intent: Intent): PendingIntent = PendingIntent.getActivity(
            context, count.incrementAndGet(), intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }
}
