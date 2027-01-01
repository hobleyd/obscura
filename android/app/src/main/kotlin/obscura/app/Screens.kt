package obscura.app

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.credentials.CredentialManager
import android.content.ComponentName
import android.net.Uri
import android.os.Build
import android.print.PrintAttributes
import android.print.PrintManager
import android.provider.OpenableColumns
import android.provider.Settings
import android.text.format.DateUtils
import android.view.autofill.AutofillManager
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.OpenDocument
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.layout.Row as Line
import androidx.lifecycle.compose.LifecycleResumeEffect
import java.io.IOException
import kotlin.math.roundToInt
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import obscura.core.generate
import obscura.core.recipe
import obscura.core.totp
import obscura.core.website
import org.json.JSONObject
import kotlinx.coroutines.CancellationException

@Composable
fun Root(model: Model) {
    val back: () -> Unit = { model.path.removeLastOrNull() }
    val to: (Page) -> Unit = { model.path.add(it) }
    val page = model.path.lastOrNull()
    when {
        model.stage == Model.Stage.NEW -> when (page) {
            Page.Create -> CreateScreen(model, back)
            Page.Join -> JoinScreen(model, back)
            else -> WelcomeScreen(to)
        }
        model.stage == Model.Stage.KIT -> KitScreen(model, model.firstKit!!, null)
        !model.unlocked -> UnlockScreen(model.keeper) { model.opened() }
        page == null -> HomeScreen(model, to)
        page is Page.Show -> ItemScreen(model, page.id, back, to)
        page is Page.Edit -> EditScreen(model, page.id, back)
        page is Page.ShowKit -> KitScreen(model, page.kit, back)
        page == Page.Settings -> SettingsScreen(model, back, to)
        page == Page.Devices -> DevicesScreen(model, back, to)
        page == Page.Recipe -> RecipeScreen(model, back)
        page == Page.NewPassword -> NewPasswordScreen(model, back)
        page is Page.Folder -> FolderScreen(model, page.name, back, to)
        page == Page.Organise -> OrganiseScreen(model, back)
        page == Page.Renew -> RenewScreen(model, back)
        page is Page.ShutOut -> ShutOutScreen(model, page.device, back)
        page is Page.NewKit -> NewKitScreen(model, page.kit, back)
        page is Page.KeysDone -> Screen("Done", back) {
            Text("Everything has new keys.")
            Note(
                "On your other devices, Obscura will ask for your master password" +
                    if (page.newKit) " and the new secret key. Destroy the old kit." else "."
            )
        }
        page == Page.Import -> ImportScreen(model, back)
        page == Page.AskKit -> PasswordScreen("Emergency kit", "Show it", null, back) {
            val kit = model.keeper.kit(it)
            model.path[model.path.lastIndex] = Page.ShowKit(kit)
        }
        page == Page.Remove -> PasswordScreen(
            "Remove from this phone", "Remove",
            "Your account and other devices aren't affected. You'll need your emergency kit to add this phone again. " +
                "Changes that haven't been sent will be lost.", back,
        ) {
            model.keeper.forget(it)
            model.forgotten()
        }
    }
}

private const val PASSWORD_NOTE =
    "Four or more random words are strong and easy to type. No one can reset it for you. It's checked against lists of stolen " +
    "passwords: that sends the first 5 digits of its hash, never the password."

// ---- setting up ----

@Composable
private fun WelcomeScreen(to: (Page) -> Unit) = Screen("Obscura") {
    Note("Your passwords are encrypted on this phone before they're sent to your server, which can't read them.")
    Choose("I have an invitation", "Make a new account") { to(Page.Create) }
    HorizontalDivider()
    Choose("I already use Obscura", "Add this phone, using your emergency kit") { to(Page.Join) }
}

@Composable
private fun CreateScreen(model: Model, back: () -> Unit) {
    var server by remember { mutableStateOf("") }
    var invite by remember { mutableStateOf("") }
    var device by remember { mutableStateOf(Build.MODEL) }
    var password by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    val activity = LocalActivity.current as Activity
    val doing = doing()
    Screen("New account", back) {
        Wrong(doing.problem)
        Field("Server", server, { server = it }, "https://vault.example", KeyboardType.Uri)
        Field("Invitation", invite, { invite = it })
        Field("Device name", device, { device = it })
        Field("Master password", password, { password = it }, secret = true)
        Field("Master password again", again, { again = it }, secret = true, tag = "Again")
        Note(PASSWORD_NOTE)
        Do("Create account", doing, listOf(server, invite, device, password).all { it.isNotEmpty() }) {
            if (password != again) throw Problem("The two passwords are different.")
            model.firstKit = model.keeper.create(server, invite, password, device)
            model.stage = Model.Stage.KIT
            model.keeper.keepQuick(activity)
        }
    }
}

@Composable
private fun JoinScreen(model: Model, back: () -> Unit) {
    var server by remember { mutableStateOf("") }
    var account by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    var device by remember { mutableStateOf(Build.MODEL) }
    var password by remember { mutableStateOf("") }
    val activity = LocalActivity.current as Activity
    val doing = doing()
    Screen("Add this phone", back) {
        Wrong(doing.problem)
        Heading("From your emergency kit")
        Field("Server", server, { server = it }, "https://vault.example", KeyboardType.Uri)
        Field("Account id", account, { account = it }, mono = true)
        Field("Secret key", secret, { secret = it }, "OB1-…", mono = true)
        Heading("And")
        Field("Master password", password, { password = it }, secret = true)
        Field("Device name", device, { device = it })
        Do("Add this phone", doing, listOf(server, account, secret, device, password).all { it.isNotEmpty() }) {
            model.keeper.join(server, account, secret, password, device)
            model.keeper.keepQuick(activity)
            model.opened()
        }
    }
}

@Composable
private fun KitScreen(model: Model, kit: Kit, back: (() -> Unit)?) {
    val activity = LocalActivity.current as Activity
    val doing = doing()
    var saved by remember { mutableStateOf(false) }
    Screen("Emergency kit", back) {
        KitLines(kit)
        Note("You need this and your master password to use Obscura anywhere new. Without it, your passwords can't be recovered by anyone.")
        TextButton({ print(activity, kit) }) { Text("Print") }
        if (back == null) {
            Tick("I've printed this or written it down, and put it somewhere safe", saved) { saved = it }
            Do("Done", doing, saved) { model.opened() }
        }
    }
}

@Composable
private fun KitLines(kit: Kit) = kit.lines.forEach { (name, value) ->
    Column {
        Note(name)
        SelectionContainer { Text(value, Modifier.testTag("kit $name"), fontFamily = FontFamily.Monospace) }
    }
}

/** One that replaces another, and only counts once its keys are in use. */
@Composable
private fun NewKitScreen(model: Model, kit: Kit, back: () -> Unit) {
    val activity = LocalActivity.current as Activity
    val doing = doing()
    var saved by remember { mutableStateOf(false) }
    Screen("Your new emergency kit", back) {
        Wrong(doing.problem)
        Text("Print this now, or write it down.")
        Note("Nothing has changed yet: your old kit works until you choose “Use the new keys”, and never after that.")
        KitLines(kit)
        TextButton({ print(activity, kit) }) { Text("Print") }
        Tick("I've printed this or written it down, and put it somewhere safe", saved) { saved = it }
        Do("Use the new keys", doing, saved) {
            model.keeper.finishKeys()
            model.keysChanged(activity, true)
        }
    }
}

@Composable
private fun Replace(on: Boolean, change: (Boolean) -> Unit) = Tick(
    "Also make a new secret key", on, "replace",
    "Choose this if a device or an emergency kit was lost or stolen. You'll get a new kit to print, and your other devices will need it.", change,
)

@Composable
private fun NewPasswordScreen(model: Model, back: () -> Unit) {
    val activity = LocalActivity.current as Activity
    val doing = doing()
    var password by remember { mutableStateOf("") }
    var next by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    var replace by remember { mutableStateOf(false) }
    Screen("Master password", back) {
        Wrong(doing.problem)
        Note("Everything is encrypted again with new keys. Your other devices stop syncing until you type the new password on them.")
        Field("Master password now", password, { password = it }, secret = true, tag = "Now")
        Field("New master password", next, { next = it }, secret = true, tag = "Next")
        Field("New master password again", again, { again = it }, secret = true, tag = "Again")
        Note(PASSWORD_NOTE)
        Replace(replace) { replace = it }
        Do("Change it", doing, password.isNotEmpty() && next.isNotEmpty()) {
            if (next != again) throw Problem("The two new passwords are different.")
            model.changeKeys(activity, password, next, replace)
        }
    }
}

/** Only new keys do that: a device that has the old ones can always sign in. */
@Composable
private fun ShutOutScreen(model: Model, device: Device, back: () -> Unit) {
    val activity = LocalActivity.current as Activity
    val doing = doing()
    var password by remember { mutableStateOf("") }
    var replace by remember { mutableStateOf(true) }
    Screen("Shut out a device", back) {
        Wrong(doing.problem)
        Text("${device.name} and your other devices will stop syncing. Each needs your master password before it can start again.")
        Note("It keeps the copy it already has. If someone else has it, also change the passwords that matter most, on the sites themselves.")
        Replace(replace) { replace = it }
        Field("Master password", password, { password = it }, secret = true)
        Do("Shut it out", doing, password.isNotEmpty()) { model.changeKeys(activity, password, null, replace) }
    }
}

/** After the keys were changed on another device. */
@Composable
private fun RenewScreen(model: Model, back: () -> Unit) {
    val activity = LocalActivity.current as Activity
    val doing = doing()
    var password by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    Screen("Sign in again", back) {
        Wrong(doing.problem)
        Note("Your master password or emergency kit was changed on another device. What you've changed here and not sent is kept.")
        Field("Master password, as it is now", password, { password = it }, secret = true, tag = "Master password")
        Field("Secret key, if there's a new kit", secret, { secret = it }, "OB1-…", mono = true, tag = "Secret key")
        Do("Continue", doing, password.isNotEmpty()) {
            model.keeper.renew(password, secret)
            model.path.clear()
            model.keeper.keepQuick(activity)
            model.changed()
        }
    }
}

@Composable
private fun Tick(words: String, on: Boolean, tag: String = "tick", detail: String = "", change: (Boolean) -> Unit) = Line(
    Modifier.fillMaxWidth().toggleable(on, role = Role.Checkbox, onValueChange = change).testTag(tag),
    verticalAlignment = Alignment.CenterVertically,
) {
    Checkbox(on, null, Modifier.padding(end = 12.dp))
    Column {
        Text(words)
        if (detail.isNotEmpty()) Note(detail)
    }
}

private fun print(activity: Activity, kit: Kit) {
    val rows = kit.lines.joinToString("") { (name, value) -> "<p>$name<br><b style='font-family:monospace'>$value</b></p>" }
    val page = WebView(activity)
    page.webViewClient = object : WebViewClient() {
        override fun onPageFinished(view: WebView, url: String) {
            activity.getSystemService(PrintManager::class.java)
                .print("Obscura emergency kit", view.createPrintDocumentAdapter("Obscura emergency kit"), PrintAttributes.Builder().build())
        }
    }
    // Nothing here needs scripts, which are off, or the network.
    page.settings.blockNetworkLoads = true
    page.loadDataWithBaseURL(null, "<h1>Obscura emergency kit</h1>$rows" +
        "<p>Master password (by hand, if you wish)<br><br>______________________________</p>" +
        "<p>With this and the master password, anyone can read everything in the vault.</p>", "text/html", "utf-8", null)
}

// ---- the list ----

@Composable
private fun HomeScreen(model: Model, to: (Page) -> Unit) {
    LaunchedEffect(model.search) { model.reload() }
    Screen("Obscura", scrolls = false, actions = {
        TextButton({ to(Page.Settings) }) { Text("Settings") }
        TextButton({ to(Page.Edit(null)) }) { Text("Add") }
    }) {
        StatusNote(model, to)
        model.newcomers.forEach { Newcomer(model, it, to) }
        Field("Search", model.search, { model.search = it })
        if (model.rows.isEmpty()) {
            Note(if (model.search.isEmpty()) "Nothing here yet. Add a login, or import from Bitwarden or 2FAS in Settings." else "Nothing matches.")
        }
        val folders = if (model.search.isEmpty()) byFolder(model.rows) else emptyList()
        LazyColumn {
            if (folders.isNotEmpty()) {
                item { Between { Heading("Folders"); TextButton({ to(Page.Organise) }) { Text("Organise") } } }
                folders.filter { it.first.isNotEmpty() }.forEach { (name, rows) ->
                    item("folder $name") { Choose(name, "${rows.size}") { to(Page.Folder(name)) } }
                }
                val loose = model.rows.filter { it.folder.isEmpty() }
                if (loose.isNotEmpty()) item { Heading("No folder") }
                rowLinks(loose, to)
            } else rowLinks(model.rows, to)
        }
    }
}

// ---- folders ----

private fun LazyListScope.rowLinks(rows: List<Row>, to: (Page) -> Unit) =
    items(rows, { it.id }) { row -> Choose(row.name, row.detail) { to(Page.Show(row.id)) } }

/** By name, those in none first. */
private fun byFolder(rows: List<Row>) =
    rows.groupBy { it.folder }.toList().sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.first })

@Composable
private fun FolderScreen(model: Model, name: String, back: () -> Unit, to: (Page) -> Unit) {
    val doing = doing()
    var new by remember { mutableStateOf<String?>(null) }
    var removing by remember { mutableStateOf(false) }
    val rename = { name2: String ->
        doing.run {
            model.keeper.renameFolder(name, name2)
            model.path.clear()
            model.changed()
        }
    }
    Screen(name, back, scrolls = false, actions = {
        TextButton({ new = name }) { Text("Rename") }
        TextButton({ removing = true }) { Text("Remove") }
    }) {
        Wrong(doing.problem)
        LazyColumn { rowLinks(model.rows.filter { it.folder == name }, to) }
    }
    new?.let { typed ->
        AlertDialog(
            { new = null }, title = { Text("Rename folder") },
            text = {
                Column {
                    Field("Name", typed, { new = it }, words = true)
                    Note("If there's a folder with that name already, the two become one.")
                }
            },
            dismissButton = { TextButton({ new = null }) { Text("Cancel") } },
            confirmButton = { TextButton({ new = null; rename(typed) }, enabled = typed.isNotBlank()) { Text("Rename") } },
        )
    }
    if (removing) AlertDialog(
        { removing = false }, title = { Text("Remove this folder?") }, text = { Text("What's in it is kept.") },
        dismissButton = { TextButton({ removing = false }) { Text("Cancel") } },
        confirmButton = { TextButton({ removing = false; rename("") }) { Text("Remove") } },
    )
}

/** Chooses a folder, or names a new one. */
@Composable
private fun FolderField(model: Model, folder: String, change: (String) -> Unit) {
    var names by remember { mutableStateOf(emptyList<String>()) }
    LaunchedEffect(model.rows) { try { names = model.keeper.folders() } catch (_: Problem) { } }
    Field("Folder", folder, change, "None", words = true)
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        names.forEach { name -> FilterChip(name == folder, { change(if (name == folder) "" else name) }, { Text(name) }) }
    }
}

/** Many at once. */
@Composable
private fun OrganiseScreen(model: Model, back: () -> Unit) {
    val doing = doing()
    var search by remember { mutableStateOf("") }
    var rows by remember { mutableStateOf(emptyList<Row>()) }
    var chosen by remember { mutableStateOf(emptySet<String>()) }
    var folder by remember { mutableStateOf("") }
    var deleting by remember { mutableStateOf(false) }
    val list = rememberLazyListState()
    LaunchedEffect(search, model.rows) {
        try {
            val new = model.keeper.list(search = search)
            // Left alone, the list follows its top row, even into another folder.
            // Hold still the first one that's staying where it is.
            val before = rows.associate { it.id to it.folder }
            val staying = new.filter { before[it.id] == it.folder }.map { it.id }.toSet()
            val still = list.layoutInfo.visibleItemsInfo.firstOrNull { it.key in staying }
            rows = new
            if (still != null) {
                val keys = byFolder(new).flatMap { (name, inside) -> listOf("folder $name") + inside.map { it.id } }
                list.requestScrollToItem(keys.indexOf(still.key), -still.offset)
            }
        } catch (_: Problem) { }
        // Nothing that can't be seen is moved.
        chosen = chosen intersect rows.map { it.id }.toSet()
    }
    Screen("Organise", back, scrolls = false) {
        Wrong(doing.problem)
        Field("Search", search, { search = it })
        LazyColumn(Modifier.weight(1f), list) {
            byFolder(rows).forEach { (name, inside) ->
                item("folder $name") { Heading(name.ifEmpty { "No folder" }) }
                items(inside, { it.id }) { row ->
                    Tick(row.name, row.id in chosen, "tick ${row.name}", row.detail) { chosen = if (it) chosen + row.id else chosen - row.id }
                }
            }
        }
        if (chosen.isEmpty()) Note("Tick items to move them to a folder, or delete them.")
        else {
            FolderField(model, folder) { folder = it }
            Do(if (folder.isBlank()) "Take ${chosen.size} out of folders" else "Move ${chosen.size}", doing, tag = "move") {
                model.keeper.file(chosen, folder)
                chosen = emptySet()
                model.changed()
            }
            TextButton({ deleting = true }, enabled = !doing.busy) { Text("Delete ${chosen.size}", color = MaterialTheme.colorScheme.error) }
        }
    }
    if (deleting) AskDelete(chosen.size, { deleting = false }) {
        doing.run {
            model.keeper.delete(chosen)
            chosen = emptySet()
            model.changed()
        }
    }
}

/** Someone with the kit and the master password. Usually the person. */
@Composable
private fun Newcomer(model: Model, device: Device, to: (Page) -> Unit) {
    val colors = MaterialTheme.colorScheme
    val doing = doing()
    Column(Modifier.fillMaxWidth().background(colors.tertiaryContainer, RoundedCornerShape(12.dp)).padding(12.dp).testTag("newcomer")) {
        Text(
            "${device.name} signed in to your account ${time(device.signedIn * 1000)}. Was that you?",
            color = colors.onTertiaryContainer, style = MaterialTheme.typography.bodyMedium,
        )
        Wrong(doing.problem)
        Between {
            TextButton({ doing.run { model.keeper.know(device.id); model.reload() } }) { Text("Yes") }
            TextButton({ to(Page.ShutOut(device)) }) { Text("No, shut it out") }
        }
    }
}

@Composable
private fun StatusNote(model: Model, to: (Page) -> Unit) {
    val status = model.status
    val words = when {
        status.changed ->
            "Your master password or emergency kit was changed on another device, so this one has stopped syncing. Tap to continue."
        !status.online -> {
            val from = status.at?.let { " from ${time(it)}" } ?: ""
            val waiting = when (model.unsent) {
                0 -> ""
                1 -> " 1 change will be sent when it's back."
                else -> " ${model.unsent} changes will be sent when it's back."
            }
            "The server can't be reached. You're using the copy saved here$from.$waiting"
        }
        status.problem != null -> "Not syncing: ${status.problem}"
        status.conflict -> "An item was changed in two places. Look for “(conflicting copy)”."
        else -> return
    }
    val colors = MaterialTheme.colorScheme
    Text(
        words, Modifier.fillMaxWidth().background(colors.tertiaryContainer, RoundedCornerShape(12.dp))
            .clickable(status.changed) { to(Page.Renew) }.padding(12.dp).testTag("status"),
        color = colors.onTertiaryContainer, style = MaterialTheme.typography.bodyMedium,
    )
}

private fun time(at: Long) = DateUtils.getRelativeTimeSpanString(at, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS).toString()

@Composable
private fun PasswordScreen(title: String, button: String, note: String?, back: () -> Unit, run: suspend (String) -> Unit) {
    var password by remember { mutableStateOf("") }
    val doing = doing()
    Screen(title, back) {
        Wrong(doing.problem)
        if (note != null) Note(note)
        Field("Master password", password, { password = it }, secret = true, go = { doing.run { run(password) } })
        Do(button, doing, password.isNotEmpty(), tag = "go") { run(password) }
    }
}

// ---- one item ----

@Composable
private fun ItemScreen(model: Model, id: String, back: () -> Unit, to: (Page) -> Unit) {
    var item by remember { mutableStateOf<Item?>(null) }
    var deleting by remember { mutableStateOf(false) }
    val doing = doing()
    // Again after an edit or a sync.
    LaunchedEffect(model.rows) { doing.run { item = model.keeper.item(id) } }
    val it = item
    Screen(it?.title?.ifEmpty { "Untitled" } ?: "", back, actions = { TextButton({ to(Page.Edit(id)) }) { Text("Edit") } }) {
        Wrong(doing.problem)
        if (it == null) return@Screen
        if (it.username.isNotEmpty()) Value(model, "Username", it.username)
        if (it.password.isNotEmpty()) Value(model, "Password", it.password, true)
        if (it.totp.isNotEmpty()) Codes(model, id)
        if (it.folder.isNotEmpty()) Two("Folder", it.folder)
        if (it.places.isNotEmpty()) Heading("Used for")
        it.places.forEach { p -> describe(p).let { (name, detail) -> Two(name, detail) } }
        if (it.passkeys.isNotEmpty()) Heading("Passkeys")
        it.passkeys.forEach { p -> Two(p.optString("rp_id"), p.optString("user_name") + if (p.isNull("replaced")) "" else " (older)") }
        if (it.fields.isNotEmpty()) Heading("More")
        it.fields.forEach { f -> Value(model, f.optString("name"), f.optString("value"), f.optBoolean("hidden")) }
        if (it.notes.isNotEmpty()) {
            Heading("Notes")
            SelectionContainer { Text(it.notes) }
        }
        if (it.history.isNotEmpty()) Heading("Earlier passwords")
        it.history.forEach { old ->
            val until = DateUtils.formatDateTime(LocalContext.current, old.optLong("replaced") * 1000, DateUtils.FORMAT_SHOW_YEAR)
            Value(model, "Until $until", old.optString("password"), true)
        }
        Between {
            TextButton({ to(Page.Edit(id)) }) { Text("Edit") }
            TextButton({ deleting = true }) { Text("Delete", color = MaterialTheme.colorScheme.error) }
        }
    }
    if (deleting) AskDelete(1, { deleting = false }) { doing.run { model.delete(listOf(id)) } }
}

@Composable
private fun AskDelete(count: Int, close: () -> Unit, delete: () -> Unit) = AlertDialog(
    close, title = { Text(if (count == 1) "Delete this item?" else "Delete these $count items?") },
    text = { Text(if (count == 1) "It goes from all your devices, with any passkeys in it." else "They go from all your devices, with any passkeys in them.") },
    dismissButton = { TextButton(close) { Text("Cancel") } },
    confirmButton = { TextButton({ close(); delete() }) { Text("Delete", color = MaterialTheme.colorScheme.error) } },
)

@Composable
private fun Value(model: Model, name: String, value: String, secret: Boolean = false) {
    var shown by remember { mutableStateOf(!secret) }
    Between {
        Column(Modifier.weight(1f)) {
            Note(name)
            Text(
                if (shown) value else "••••••••••", Modifier.testTag("value $name"),
                fontFamily = if (secret) FontFamily.Monospace else null,
            )
        }
        if (secret) TextButton({ shown = !shown }) { Text(if (shown) "Hide" else "Show") }
        Copy(model, value)
    }
}

@Composable
private fun Copy(model: Model, value: String) {
    var copied by remember { mutableStateOf(false) }
    if (copied) LaunchedEffect(Unit) { delay(2000); copied = false }
    TextButton({ model.copy(value); copied = true }) { Text(if (copied) "Copied" else "Copy") }
}

@Composable
private fun Codes(model: Model, id: String) {
    var codes by remember { mutableStateOf(emptyList<Code>()) }
    LaunchedEffect(id) {
        while (true) {
            try { codes = model.keeper.codes(id) } catch (_: Problem) { }
            delay(1000)
        }
    }
    codes.forEach { code ->
        Between(Modifier.timeLeft(code.left, code.period)) {
            Column(Modifier.weight(1f)) {
                Note("One-time code")
                Text(code.spaced, Modifier.testTag("code"), style = MaterialTheme.typography.headlineSmall, fontFamily = FontFamily.Monospace)
            }
            Note("${code.left} s")
            Copy(model, code.code)
        }
    }
}

/** Behind a code: full when it's new, its left edge moving right each second
 *  until it's gone. Green for the first half, amber until the last sixth (15
 *  and 25 seconds of 30), then red. */
private fun Modifier.timeLeft(left: Int, period: Int): Modifier {
    val whole = period.coerceAtLeast(1)
    val used = (whole - left).toFloat() / whole
    val colour = when {
        used < 0.5f -> Color(0xFF22A35A)
        used < 5f / 6 -> Color(0xFFFFBF00)
        else -> Color(0xFFE0352B)
    }
    return clip(RoundedCornerShape(8.dp)).drawBehind {
        val width = size.width * left / whole
        val from = size.width - width
        val tint = Brush.horizontalGradient(listOf(colour.copy(alpha = 0.45f), colour.copy(alpha = 0.15f)), startX = from, endX = size.width)
        drawRect(tint, topLeft = Offset(from, 0f), size = Size(width, size.height))
    }.padding(start = 8.dp, top = 4.dp, bottom = 4.dp)
}

@Composable
private fun EditScreen(model: Model, id: String?, back: () -> Unit) {
    // Changing the item makes a copy, which is what redraws the screen.
    var item by remember { mutableStateOf<Item?>(if (id == null) Item() else null) }
    var address by remember { mutableStateOf("") }
    var exact by remember { mutableStateOf(false) }
    var secret by remember { mutableStateOf("") }
    var deleting by remember { mutableStateOf(false) }
    var changed by remember { mutableStateOf(false) }
    var leaving by remember { mutableStateOf(false) }
    val doing = doing()
    fun set(change: Item.() -> Unit) { item = item!!.copy().apply(change); changed = true }
    // A stray swipe back mustn't lose a new password.
    val leave = { if (changed || address.isNotEmpty() || secret.isNotEmpty()) leaving = true else back() }
    LaunchedEffect(id) { if (id != null && item == null) doing.run { item = model.keeper.item(id) } }
    Screen(if (id == null) "New item" else "Edit", leave, "Cancel", actions = {
        TextButton({
            doing.run {
                val new = item!!.copy()
                if (address.isNotEmpty()) new.places += JSONObject(website(address, exact))
                if (secret.isNotEmpty()) new.totp += JSONObject(totp(secret))
                val saved = model.keeper.save(id, new)
                model.path.clear()
                model.path.add(Page.Show(saved))
                model.changed()
            }
        }, enabled = !doing.busy && !item?.title.isNullOrEmpty()) { Text("Save") }
    }) {
        Wrong(doing.problem)
        val it = item ?: return@Screen
        Field("Name", it.title, { new -> set { title = new } }, words = true)
        Field("Username", it.username, { new -> set { username = new } }, kind = KeyboardType.Email)
        // Shown, as a password being changed should be; its keyboard learns nothing.
        Field("Password", it.password, { new -> set { password = new } }, kind = KeyboardType.Password, mono = true)
        FlowRow {
            TextButton({ doing.run { val made = generate(model.keeper.recipe(), false); set { password = made } } }) { Text("Generate a password") }
            TextButton({ doing.run { val made = generate(model.keeper.recipe(), true); set { password = made } } }) { Text("Generate a pass phrase") }
        }

        FolderField(model, it.folder) { new -> set { folder = new } }

        Heading("Websites and apps")
        it.places.forEachIndexed { i, p ->
            val (name, detail) = describe(p)
            Removable(name, detail) { set { places = places.filterIndexed { n, _ -> n != i } } }
        }
        Field("Add website", address, { new -> address = new }, "example.com", KeyboardType.Uri)
        if (address.isNotEmpty()) Tick("This address only, not its subdomains", exact) { on -> exact = on }
        Note("To add an app, fill this login in it: Obscura offers to remember it.")

        Heading("One-time codes and passkeys")
        it.totp.forEachIndexed { i, t ->
            Removable("One-time code", t.optString("issuer")) { set { totp = totp.filterIndexed { n, _ -> n != i } } }
        }
        it.passkeys.forEachIndexed { i, p ->
            Removable(if (p.isNull("replaced")) "Passkey" else "Older passkey", p.optString("rp_id")) { set { passkeys = passkeys.filterIndexed { n, _ -> n != i } } }
        }
        Field("Add code", secret, { new -> secret = new }, "Secret or otpauth://", mono = true)

        Heading("Notes")
        Field("Notes", it.notes, { new -> set { notes = new } }, lines = 3, words = true)
        if (id != null) TextButton({ deleting = true }) { Text("Delete item", color = MaterialTheme.colorScheme.error) }
    }
    if (leaving) AlertDialog(
        { leaving = false }, title = { Text("Discard your changes?") },
        dismissButton = { TextButton({ leaving = false }) { Text("Keep editing") } },
        confirmButton = { TextButton({ leaving = false; back() }) { Text("Discard", color = MaterialTheme.colorScheme.error) } },
    )
    if (deleting) AskDelete(1, { deleting = false }) { doing.run { model.delete(listOf(id!!)) } }
}

@Composable
private fun Removable(name: String, detail: String, remove: () -> Unit) = Between {
    Column(Modifier.weight(1f)) { Two(name, detail) }
    TextButton(remove) { Text("Remove") }
}

// ---- settings ----

/** Whether Android asks Obscura for passkeys, and for passwords. */
private fun fills(context: Context): Pair<Boolean, Boolean> = Pair(
    context.getSystemService(CredentialManager::class.java)
        ?.isEnabledCredentialProviderService(ComponentName(context, CredentialsService::class.java)) ?: false,
    context.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() ?: false,
)

@Composable
private fun SettingsScreen(model: Model, back: () -> Unit, to: (Page) -> Unit) {
    val context = LocalContext.current
    var on by remember { mutableStateOf(false to false) }
    LifecycleResumeEffect(Unit) {
        on = fills(context)
        onPauseOrDispose { }
    }
    val (passkeys, passwords) = on
    Screen("Settings", back) {
        Heading("Filling in other apps")
        if (passkeys && passwords) {
            Text("On for passkeys and passwords", Modifier.testTag("filling"))
        } else {
            Note(
                when {
                    passkeys -> "On for passkeys, but not passwords."
                    passwords -> "On for passwords, but not passkeys."
                    else -> "Choose Obscura as your preferred service, to use its passkeys, passwords and codes."
                }
            )
            val uri = Uri.fromParts("package", context.packageName, null)
            TextButton({ context.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, uri)) }, Modifier.testTag("fill")) {
                Text("Turn on")
            }
        }
        Note("In Chrome, also choose Settings, Autofill services, Autofill using another service.")
        HorizontalDivider()
        Choose("Import from Bitwarden or 2FAS", "") { to(Page.Import) }
        Choose("How new passwords are made", "") { to(Page.Recipe) }
        Choose("Change the master password", "") { to(Page.NewPassword) }
        Choose("Devices signed in", "") { to(Page.Devices) }
        Choose("Show the emergency kit", "") { to(Page.AskKit) }
        HorizontalDivider()
        Choose("Lock now", "") { model.scope.launch { model.lock() } }
        Choose("Remove from this phone", "") { to(Page.Remove) }
        Note("Obscura locks ${Model.GRACE / 1000} seconds after you leave it.")
    }
}

private val SEPARATORS = listOf("-" to "Hyphen", " " to "Space", "." to "Full stop", "," to "Comma", "_" to "Underscore", "+" to "Plus", "=" to "Equals", "/" to "Slash", ":" to "Colon")

/** How new passwords and pass phrases are made, with one of each to look at. */
@Composable
private fun RecipeScreen(model: Model, back: () -> Unit) {
    var found by remember { mutableStateOf<JSONObject?>(null) }
    val doing = doing()
    LaunchedEffect(Unit) { doing.run { found = JSONObject(model.keeper.recipe()) } }
    var changed by remember { mutableStateOf(false) }
    // Sent once they're done.
    DisposableEffect(Unit) { onDispose { if (changed) model.scope.launch { model.changed() } } }
    // What's shown is what's kept: the core drops what it can't use.
    fun set(name: String, value: Any) {
        val next = recipe(JSONObject(found.toString()).put(name, value).toString())
        found = JSONObject(next)
        changed = true
        model.scope.launch { try { model.keeper.setRecipe(next) } catch (e: Exception) { doing.problem = Problem.words(e) } }
    }
    Screen("New passwords", back) {
        Wrong(doing.problem)
        val now = found ?: return@Screen
        Note("These are for all your devices.")
        Heading("Passwords")
        Count("Characters", now.getInt("length"), 8..64) { set("length", it) }
        Field("Special characters to use", now.getString("symbols"), { set("symbols", it) }, kind = KeyboardType.Password, mono = true)
        Note("Take out any that a site refuses, or all of them for letters and digits only.")
        Example(remember(now) { generate(now.toString(), false) })
        Heading("Pass phrases")
        Count("Words", now.getInt("words"), 4..12) { set("words", it) }
        Note("Between them")
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SEPARATORS.forEach { (mark, name) -> FilterChip(now.getString("separator") == mark, { set("separator", mark) }, { Text(name) }) }
        }
        Example(remember(now) { generate(now.toString(), true) })
    }
}

@Composable
private fun Count(name: String, value: Int, range: IntRange, change: (Int) -> Unit) = Column {
    Text("$name: $value")
    Slider(
        value.toFloat(), { if (it.roundToInt() != value) change(it.roundToInt()) }, Modifier.semantics { contentDescription = name },
        valueRange = range.first.toFloat()..range.last.toFloat(), steps = range.last - range.first - 1,
    )
}

@Composable
private fun Example(text: String) = Text(text, Modifier.testTag("example"), fontFamily = FontFamily.Monospace)

@Composable
private fun DevicesScreen(model: Model, back: () -> Unit, to: (Page) -> Unit) {
    var devices by remember { mutableStateOf(emptyList<Device>()) }
    val doing = doing()
    LaunchedEffect(Unit) { doing.run { devices = model.keeper.devices() } }
    Screen("Devices signed in", back) {
        Wrong(doing.problem)
        devices.forEach { device ->
            Between {
                Column(Modifier.weight(1f)) {
                    Two(if (device.current) "${device.name} (this one)" else device.name, "Last seen ${time(device.seen * 1000)}")
                }
                if (!device.current) TextButton({ to(Page.ShutOut(device)) }) { Text("Shut out") }
            }
        }
    }
}

private class Picked(val name: String, val bytes: ByteArray)

private fun read(context: Context, uri: Uri): Picked {
    val name = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
        ?.use { if (it.moveToFirst()) it.getString(0) else null } ?: "Chosen"
    val most = 64 shl 20
    val bytes = context.contentResolver.openInputStream(uri)?.use { it.readNBytes(most + 1) } ?: throw IOException()
    if (bytes.size > most) throw Problem("That file is too big to be an export.")
    return Picked(name, bytes)
}

@Composable
private fun ImportScreen(model: Model, back: () -> Unit) {
    val context = LocalContext.current
    val doing = doing()
    var file by remember { mutableStateOf<Picked?>(null) }
    var password by remember { mutableStateOf("") }
    var preview by remember { mutableStateOf<Preview?>(null) }
    /** For a code's place in the preview, the login it goes in. */
    var homes by remember { mutableStateOf(emptyMap<Int, Home>()) }
    var picking by remember { mutableStateOf<Int?>(null) }
    var done by remember { mutableStateOf<Int?>(null) }
    val pick = rememberLauncherForActivityResult(OpenDocument()) { uri ->
        if (uri != null) doing.run {
            file = try { read(context, uri) } catch (_: IOException) { throw Problem("That file can't be read.") }
        }
    }
    val choosing = picking
    val shown = preview
    if (choosing != null && shown != null) {
        HomePicker(model, shown.codes[choosing].name, homes[choosing], back = { picking = null }) { home ->
            homes = if (home == null) homes - choosing else homes + (choosing to home)
            picking = null
        }
        return
    }
    Screen("Import", back) {
        Wrong(doing.problem)
        val found = preview
        when {
            done != null -> {
                Text("Imported $done.")
                Note("Now delete the export file, and empty the bin in Files.")
            }
            found == null -> {
                Note("Import Bitwarden first, then 2FAS, so its codes can be matched to your logins.")
                Note("Bitwarden: Settings, Vault options, Export vault, “.json (Encrypted)”, “Password protected”.")
                Note("2FAS: Settings, 2FAS Backup, Export to file, with a password.")
                TextButton({ model.picking = true; pick.launch(arrayOf("*/*")) }) { Text(file?.name ?: "Choose the export file") }
                Field("The export's password", password, { password = it }, secret = true)
                Do("Read the file", doing, file != null) {
                    val read = model.keeper.preview(file!!.bytes, password)
                    homes = read.codes.withIndex().mapNotNull { (i, c) -> c.homeId?.let { i to Home(it, c.home ?: "") } }.toMap()
                    preview = read
                }
            }
            else -> {
                if (found.items > 0) Two("Items", "${found.items}")
                if (found.passkeys > 0) Two("Passkeys", "${found.passkeys}")
                if (found.codes.isNotEmpty()) Two("One-time codes", "${found.codes.size}")
                if (found.codes.isNotEmpty()) {
                    Heading("Matched ${homes.size} of ${found.codes.size}")
                    Note("Tap a code to choose the login it belongs to.")
                }
                found.codes.forEachIndexed { i, code ->
                    val home = homes[i]
                    Choose(code.name.ifEmpty { "Untitled" }, home?.let { "Put in ${it.name}" } ?: "Becomes an item of its own", tag = "code $i") {
                        picking = i
                    }
                }
                if (found.notices.isNotEmpty()) Heading("Worth a look")
                found.notices.forEach { Note(it) }
                Do("Import", doing) {
                    done = model.keeper.import(homes.mapValues { it.value.id })
                    file = null
                    model.changed()
                }
            }
        }
    }
}

data class Home(val id: String, val name: String)

/** Picks the login a one-time code being imported goes in, or none. */
@Composable
private fun HomePicker(model: Model, code: String, now: Home?, back: () -> Unit, pick: (Home?) -> Unit) {
    var search by remember { mutableStateOf("") }
    var rows by remember { mutableStateOf(emptyList<Row>()) }
    var problem by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(search) {
        try {
            rows = model.keeper.list(search = search)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            problem = Problem.words(e)
        }
    }
    val mark = { id: String? -> if (now?.id == id) "✓ " else "" }
    Screen(code.ifEmpty { "Untitled" }, back, scrolls = false) {
        Wrong(problem)
        Field("Search logins", search, { search = it })
        LazyColumn {
            item { Choose(mark(null) + "None", "Make it an item of its own", tag = "none") { pick(null) } }
            item { Heading("Logins") }
            items(rows, { it.id }) { row ->
                Choose(mark(row.id) + row.name, row.detail) { pick(Home(row.id, "${row.title} (${row.username})")) }
            }
        }
    }
}
