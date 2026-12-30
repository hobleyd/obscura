package obscura.app

import android.app.Activity
import android.content.Context
import android.util.AtomicFile
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import obscura.core.Assertion
import obscura.core.Join
import obscura.core.NewCredential
import obscura.core.PasskeyRequest
import obscura.core.Vault
import obscura.core.checkId
import obscura.core.origin
import org.json.JSONArray
import org.json.JSONObject

data class Status(
    val online: Boolean = true,
    /** When the server last answered. */
    val at: Long? = null,
    val problem: String? = null,
    val conflict: Boolean = false,
)

/** The vault on this phone. The app, and what answers other apps, share one:
 *  Android runs them in the same process. */
class Keeper(context: Context) {
    // Android never backs this folder up.
    private val folder: File = context.noBackupFilesDir
    private val file = AtomicFile(File(folder, "profile.json"))
    val keys = Keys(context, folder)
    @Volatile private var vault: Vault? = null
    var status = Status()
        private set

    /** For the vault and its file. Never held while waiting for the server. */
    private val turn = Mutex()
    private val syncing = Mutex()

    val isSetUp get() = file.baseFile.exists()

    private suspend fun <T> work(body: () -> T): T = withContext(Dispatchers.Default) { turn.withLock { body() } }

    private suspend fun <T> read(body: (Vault) -> T): T = work { body(vault ?: throw Problem.locked()) }

    private fun write(vault: Vault) {
        val out = file.startWrite()
        try {
            out.write(vault.parts().profile.toByteArray())
            file.finishWrite(out)
        } catch (e: IOException) {
            file.failWrite(out)
            throw e
        }
    }

    /** Changes the vault and saves it, or neither. */
    private suspend fun <T> change(body: (Vault) -> T): T = work {
        val now = vault ?: throw Problem.locked()
        try {
            body(now).also { write(now) }
        } catch (e: Exception) {
            // Go back to what's saved, in case it was half done.
            hold(Vault.resume(stored(), secret(), now.session()))
            throw e
        }
    }

    private fun hold(new: Vault?) {
        vault?.close()
        vault = new
    }

    private fun stored() = String(file.readFully())
    private fun secret() = keys.secretKey ?: throw Problem("Set up Obscura in the app first.")
    private fun now() = (System.currentTimeMillis() / 1000).toULong()

    // ---- setting up ----

    suspend fun create(server: String, invite: String, password: String, device: String): Kit {
        if (isSetUp) throw Problem("This phone is already set up.")
        val at = origin(server)
        val made = withContext(Dispatchers.Default) { Vault.create(at, invite, password, device) }
        Server.send("POST", at, "/register", made.register())
        adopt(made)
        return Kit(JSONObject(made.kit()))
    }

    suspend fun join(server: String, account: String, secretKey: String, password: String, device: String) {
        if (isSetUp) throw Problem("This phone is already set up.")
        val at = origin(server)
        val record = Server.send("GET", at, "/accounts/${checkId(account)}")
        val join = withContext(Dispatchers.Default) { Join(at, record, secretKey, password, device) }
        val challenge = Server.send("POST", at, "/challenge", join.challenge())
        val token = token(at, join.signIn(challenge))
        val joined = join.finish(Server.send("GET", at, "/vaults", token = token), token)
        joined.apply(Server.send("GET", at, "/vaults/${joined.vault()}?since=0", token = token))
        adopt(joined)
    }

    private suspend fun token(server: String, answer: String): String =
        JSONObject(Server.send("POST", server, "/sign-in", answer)).optString("token")

    private suspend fun adopt(new: Vault) = work {
        keys.secretKey = new.parts().secretKey
        write(new)
        hold(new)
        keys.hints = new.hints()
        status = Status(at = System.currentTimeMillis())
    }

    // ---- unlocking ----

    suspend fun unlock(password: String) = work { hold(Vault.unlock(stored(), secret(), password)) }

    /** False if the password is needed instead. */
    suspend fun unlockQuickly(activity: Activity): Boolean {
        val session = keys.quick(activity) ?: return false
        work { hold(Vault.resume(stored(), secret(), session)) }
        return true
    }

    /** So that the next unlock can be quick. Call it once the password was typed. */
    suspend fun keepQuick(activity: Activity) = keys.keepQuick(activity, read { it.session() })

    suspend fun lock() = work { hold(null) }

    suspend fun unsent() = work { vault?.unsent()?.toInt() ?: 0 }

    suspend fun checkPassword(password: String) =
        read { if (!it.checkPassword(password)) throw Problem("Wrong password.") }

    /** After the password again. */
    suspend fun kit(password: String): Kit {
        checkPassword(password)
        return read { Kit(JSONObject(it.kit())) }
    }

    /** Removes the account from this phone. The server's copy is untouched. */
    suspend fun forget(password: String) {
        checkPassword(password)
        work {
            hold(null)
            file.delete()
            keys.forgetEverything()
        }
    }

    // ---- items ----

    suspend fun list(at: String = "", search: String = "") = read { JSONArray(it.list(at, search)).each(::Row) }
    suspend fun item(id: String) = read { Item(JSONObject(it.get(id))) }
    suspend fun codes(id: String) = read { JSONArray(it.codes(id, now())).each(::Code) }

    private suspend fun <T> edit(body: (Vault) -> T): T = change(body).also { suggest() }

    /** Brings what's suggested while locked up to date. */
    private suspend fun suggest() = read { keys.hints = it.hints() }

    suspend fun save(id: String?, item: Item) = edit { it.save(id, item.json.toString(), now()) }
    suspend fun delete(id: String) = edit { it.delete(id) }
    suspend fun isFor(id: String, at: String) = read { it.isFor(id, at) }
    suspend fun propose(id: String, at: String) = read { v -> v.propose(id, at)?.let { Proposal(JSONObject(it)) } }
    suspend fun associate(id: String, at: String) = edit { it.associate(id, at, now()) }
    suspend fun preview(file: ByteArray, password: String) = read { Preview(JSONObject(it.preview(file, password))) }
    /** [homes]: for a code's place in the preview, the item to put it in. */
    suspend fun import(homes: Map<Int, String>) =
        edit { it.import(JSONObject(homes.mapKeys { (n, _) -> n.toString() }).toString(), now()).toInt() }

    // ---- passkeys ----

    // Whoever calls these has checked that the page or app may use `site`, and
    // the person has just used a finger or the password: hence `verified`.

    suspend fun passkeys(site: String, allowed: List<String>) =
        read { JSONArray(it.passkeys(site, allowed)).each(::Choice) }

    suspend fun usePasskey(site: String, credential: String, hash: ByteArray): Assertion =
        read { it.usePasskey(site, credential, hash, true) }

    suspend fun createPasskey(site: String, user: String, name: String, into: String?): NewCredential =
        edit { it.createPasskey(PasskeyRequest(site, user, name), into, true, now()) }

    // ---- the server ----

    private suspend fun authorised(method: String, path: String, body: String? = null): String {
        val (server, token) = read { Kit(JSONObject(it.kit())).server to it.token() }
        if (token != null) {
            try {
                return Server.send(method, server, path, body, token)
            } catch (e: ServerError) {
                if (e.status != 401) throw e
            }
        }
        // The session has run out, or this phone was signed out.
        val challenge = Server.send("POST", server, "/challenge", read { it.challenge() })
        val fresh = token(server, read { it.signIn(challenge) })
        change { it.setToken(fresh) }
        return Server.send(method, server, path, body, fresh)
    }

    suspend fun devices() = JSONArray(authorised("GET", "/devices")).each(::Device)
    suspend fun signOut(device: String) { authorised("DELETE", "/devices/${checkId(device)}") }

    /** One at a time: another caller waits, then goes again in case its change
     *  came too late for the first. */
    suspend fun sync() = syncing.withLock {
        if (vault == null) return@withLock
        var next = Status(at = status.at)
        try {
            for (attempt in 1..6) {
                val (id, version) = read { it.vault() to it.version() }
                val contents = authorised("GET", "/vaults/$id?since=$version")
                next = next.copy(at = System.currentTimeMillis())
                val commit = edit {
                    if (it.apply(contents) > 0uL) next = next.copy(conflict = true)
                    it.commit()
                } ?: break
                try {
                    authorised("POST", "/vaults/$id/commits", commit)
                } catch (e: ServerError) {
                    if (e.status == 409) continue // another device got in first
                    throw e
                }
                change { it.committed() }
                break
            }
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            if (vault == null) return@withLock
            val offline = e is ServerError && e.offline
            next = next.copy(online = !offline, problem = if (offline) null else Problem.words(e))
        }
        status = next
    }
}
