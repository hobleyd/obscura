package obscura.app

import android.app.Activity
import android.app.Application
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class ObscuraApp : Application() {
    val model by lazy { Model(this) }
}

val Context.model get() = (applicationContext as ObscuraApp).model

sealed interface Page {
    data class Show(val id: String) : Page
    data class Edit(val id: String?) : Page
    data class ShowKit(val kit: Kit) : Page
    data class NewKit(val kit: Kit) : Page
    data class ShutOut(val device: Device) : Page
    data class KeysDone(val newKit: Boolean) : Page
    data object NewPassword : Page
    data object Renew : Page
    data class Folder(val name: String) : Page
    data object Organise : Page
    data object Settings : Page
    data object Devices : Page
    data object Recipe : Page
    data object Import : Page
    data object AskKit : Page
    data object Remove : Page
    data object Create : Page
    data object Join : Page
}

class Model(private val context: Context) {
    enum class Stage { NEW, KIT, READY }

    val keeper = Keeper(context)
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    var stage by mutableStateOf(if (keeper.isSetUp) Stage.READY else Stage.NEW)
    var firstKit: Kit? = null
    var unlocked by mutableStateOf(false)
        private set
    val path = mutableStateListOf<Page>()
    var rows by mutableStateOf(emptyList<Row>())
        private set
    var search by mutableStateOf("")
    var status by mutableStateOf(Status())
        private set
    var unsent by mutableStateOf(0)
        private set
    var newcomers by mutableStateOf(emptyList<Device>())
        private set

    private var syncing: Job? = null
    private var locking: Job? = null
    private var leftAt: Long? = null

    /** Another app is being answered, with the same vault. */
    var asking = false
    /** Away choosing a file, which can take a while. */
    var picking = false

    // ---- unlocked or not ----

    suspend fun opened() {
        unlocked = true
        stage = Stage.READY
        firstKit = null
        path.clear()
        reload()
        keepSynced()
    }

    suspend fun lock() {
        syncing?.cancel()
        unlocked = false
        rows = emptyList()
        newcomers = emptyList()
        search = ""
        // What someone was typing is worth keeping; the lock screen replaces it.
        if (path.lastOrNull() !is Page.Edit) path.clear()
        keeper.lock()
    }

    fun forgotten() {
        syncing?.cancel()
        unlocked = false
        rows = emptyList()
        path.clear()
        stage = Stage.NEW
    }

    private val grace get() = if (picking) PICKING else GRACE

    fun left() {
        if (!unlocked) return
        syncing?.cancel()
        leftAt = SystemClock.elapsedRealtime()
        locking?.cancel()
        locking = scope.launch {
            delay(grace)
            if (!asking) lock()
        }
    }

    /** Android may have stopped the clock above by freezing the app, so this checks too. */
    fun back() {
        locking?.cancel()
        val away = leftAt?.let { SystemClock.elapsedRealtime() - it } ?: 0
        leftAt = null
        if (!unlocked) return
        if (away >= grace) scope.launch { lock() } else keepSynced()
        picking = false
    }

    // ---- contents ----

    suspend fun reload() {
        try {
            rows = keeper.list(search = search)
            newcomers = keeper.newcomers()
        } catch (_: Problem) { }
        status = keeper.status
        unsent = keeper.unsent()
    }

    /** Once now, then every minute while the app is in use. */
    fun keepSynced() {
        syncing?.cancel()
        syncing = scope.launch {
            while (isActive && unlocked) {
                sync()
                delay(60_000)
            }
        }
    }

    suspend fun sync() {
        keeper.sync()
        reload()
    }

    /** New keys, by way of the new kit if there is one. */
    suspend fun changeKeys(activity: Activity, password: String, next: String?, replace: Boolean) {
        val kit = keeper.changeKeys(password, next, replace)
        if (kit != null) path[path.lastIndex] = Page.NewKit(kit) else keysChanged(activity, false)
    }

    suspend fun keysChanged(activity: Activity, newKit: Boolean) {
        path.clear()
        path.add(Page.KeysDone(newKit))
        keeper.keepQuick(activity)
        changed()
    }

    suspend fun delete(ids: Collection<String>) {
        keeper.delete(ids)
        path.clear()
        changed()
    }

    /** After any change made here. */
    suspend fun changed() {
        reload()
        keepSynced()
    }

    // ---- the clipboard ----

    private var clearing: Job? = null

    /** Kept off the screen and gone after a minute, if Android lets the app run that long. */
    fun copy(text: String) {
        val board = context.getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText("", text)
        clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
        board.setPrimaryClip(clip)
        clearing?.cancel()
        clearing = scope.launch {
            delay(60_000)
            board.clearPrimaryClip()
        }
    }

    companion object {
        /** Android stops most apps soon after they're left, so a longer wait
         *  would leave the keys in memory for as long as it liked. */
        const val GRACE = 5_000L
        const val PICKING = 120_000L
    }
}
