package obscura.app

import android.app.Activity
import android.content.Context
import android.util.AtomicFile
import androidx.core.content.edit
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import obscura.core.Assertion
import obscura.core.Failure
import obscura.core.Join
import obscura.core.NewCredential
import obscura.core.PasskeyRequest
import obscura.core.Vault
import obscura.core.breachQuery
import obscura.core.checkId
import obscura.core.origin
import obscura.core.sameRecord
import org.json.JSONArray
import org.json.JSONObject

data class Status(
    val online: Boolean = true,
    /** When the server last answered. */
    val at: Long? = null,
    val problem: String? = null,
    val conflict: Boolean = false,
    /** The keys were changed on another device: `renew`. */
    val changed: Boolean = false,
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

    /** New keys waiting for their kit to be printed, and the password for them. */
    private class Planned(val plan: String, val password: String, val secretKey: String)
    @Volatile private var planned: Planned? = null

    val isSetUp get() = file.baseFile.exists()

    private val settings = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
    /** How new passwords are made. Empty for the usual way. */
    var recipe: String
        get() = settings.getString("recipe", "")!!
        set(new) = settings.edit { putString("recipe", new) }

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
        val breaches = breaches(password)
        val made = withContext(Dispatchers.Default) { Vault.create(at, invite, password, breaches, device) }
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

    /** What's known of a new master password from lists of stolen ones. Rust
     *  refuses a weak one first, reads the answer, and won't go on without it. */
    private suspend fun breaches(password: String) =
        Server.breaches(withContext(Dispatchers.Default) { breachQuery(password) })

    private suspend fun token(server: String, answer: String): String =
        JSONObject(Server.send("POST", server, "/sign-in", answer)).optString("token")

    /** `instead` is what the file must still hold, if this replaces it. */
    private suspend fun adopt(new: Vault, instead: String? = null) = work {
        if (instead != null && stored() != instead) throw Problem("The vault changed meanwhile. Try again.")
        keys.secretKey = new.parts().secretKey
        write(new)
        hold(new)
        keys.hints = new.hints()
        status = Status(at = System.currentTimeMillis())
    }

    // ---- unlocking ----

    suspend fun unlock(password: String) {
        try {
            work { hold(Vault.unlock(stored(), secret(), password)) }
        } catch (wrong: Failure) {
            // Or right, but changed on another device since this one last looked.
            val renewed = try { renew(password, patience = 4_000) } catch (_: ServerError) { false }
            if (!renewed) throw wrong
        }
    }

    /** False if the password is needed instead. */
    suspend fun unlockQuickly(activity: Activity): Boolean {
        val session = keys.quick(activity) ?: return false
        return work {
            try {
                hold(Vault.resume(stored(), secret(), session))
                true
            } catch (_: Failure) {
                keys.forgetQuick() // from before the keys changed
                false
            }
        }
    }

    /** So that the next unlock can be quick. Call it once the password was typed. */
    suspend fun keepQuick(activity: Activity) = keys.keepQuick(activity, read { it.session() })

    suspend fun lock() = work {
        planned = null
        hold(null)
    }

    // ---- new keys ----

    /** Catches up with keys changed on another device; `secretKey` is empty
     *  unless there's a new kit. False if they haven't changed. */
    suspend fun renew(password: String, secretKey: String = "", patience: Int = 15_000): Boolean = syncing.withLock {
        val (profile, secret) = work { stored() to secret() }
        val known = JSONObject(profile)
        val server = known.getString("server")
        val record = Server.send("GET", server, "/accounts/${checkId(known.getJSONObject("record").getString("account"))}", patience = patience)
        if (sameRecord(profile, record)) return@withLock false
        val join = try {
            withContext(Dispatchers.Default) { Join.renew(profile, secret, record, secretKey, password) }
        } catch (e: Failure) {
            throw if (secretKey.isEmpty()) KeysChanged() else e
        }
        val challenge = Server.send("POST", server, "/challenge", join.challenge())
        val token = token(server, join.signIn(challenge))
        val joined = join.finish(Server.send("GET", server, "/vaults", token = token), token)
        joined.apply(Server.send("GET", server, "/vaults/${joined.vault()}?since=0", token = token))
        adopt(joined, instead = profile)
        true
    }

    /** Makes new keys: for a new master password, or to shut out other devices.
     *  With a new secret key nothing changes until `finishKeys`: gives its kit. */
    suspend fun changeKeys(password: String, next: String?, replace: Boolean): Kit? {
        checkPassword(password)
        val wanted = next ?: password
        val breaches = if (wanted == password) "" else breaches(wanted)
        val plan = read { it.plan(password, wanted, breaches, replace) }
        val kit = read { Kit(JSONObject(it.plannedKit(plan))) }
        planned = Planned(plan, wanted, if (replace) kit.secretKey else "")
        if (replace) return kit
        finishKeys()
        return null
    }

    suspend fun finishKeys() {
        val new = planned
            ?: throw Problem("Obscura locked meanwhile, so nothing was changed. Start again, and throw away the kit you just printed.")
        val saved = syncing.withLock {
            for (attempt in 1..6) {
                syncNow()
                if (!status.online) throw ServerError(0, "unreachable")
                if (status.changed) throw KeysChanged()
                status.problem?.let { throw Problem(it) }
                val challenge = Server.send("POST", read { Kit(JSONObject(it.kit())).server }, "/challenge", read { it.challenge() })
                try {
                    authorised("PUT", "/account", read { it.rotate(new.plan, challenge) })
                    break
                } catch (e: ServerError) {
                    if (e.status != 409 || attempt == 6) throw e // or another device got in first
                }
            }
            planned = null
            try {
                change {
                    it.rotated()
                    keys.secretKey = it.parts().secretKey
                }
                true
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                false
            }
        }
        keys.forgetQuick()
        // It's done, though, so this phone can come back like any other. If it
        // locked meanwhile, that's when it's next unlocked.
        if (vault == null) throw Problem.locked()
        if (!saved && !renew(new.password, new.secretKey)) throw Problem.locked()
    }

    /** Devices that have signed in and not been vouched for. */
    suspend fun newcomers() = read { JSONArray(it.newDevices()).each(::Device) }
    suspend fun know(device: String) = change { it.knowDevice(device) }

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
            settings.edit { clear() }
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
    suspend fun folders() = read { JSONArray(it.folders()).each { f -> f.getString("name") } }
    /** An empty [folder] takes them out of theirs. */
    suspend fun file(ids: Collection<String>, folder: String) = edit { it.file(JSONArray(ids).toString(), folder, now()) }
    /** An empty [to] takes the folder away and keeps what was in it. */
    suspend fun renameFolder(from: String, to: String) = edit { it.renameFolder(from, to, now()) }
    suspend fun delete(ids: Collection<String>) = edit { it.delete(JSONArray(ids).toString()) }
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
        val fresh = try {
            token(server, read { it.signIn(challenge) })
        } catch (e: ServerError) {
            if (e.code != "sign_in_failed") throw e
            val account = read { Kit(JSONObject(it.kit())).account }
            val record = Server.send("GET", server, "/accounts/${checkId(account)}")
            throw if (read { it.isCurrent(record) }) e else KeysChanged()
        }
        change { it.setToken(fresh) }
        return Server.send(method, server, path, body, fresh)
    }

    suspend fun devices() = JSONArray(authorised("GET", "/devices")).each(::Device)

    /** One at a time: another caller waits, then goes again in case its change
     *  came too late for the first. */
    suspend fun sync() = syncing.withLock { syncNow() }

    private suspend fun syncNow() {
        if (vault == null) return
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
            val devices = authorised("GET", "/devices")
            change { it.sawDevices(devices) }
        } catch (_: KeysChanged) {
            next = next.copy(changed = true)
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            if (vault == null) return
            val offline = e is ServerError && e.offline
            next = next.copy(online = !offline, problem = if (offline) null else Problem.words(e))
        }
        status = next
    }
}
