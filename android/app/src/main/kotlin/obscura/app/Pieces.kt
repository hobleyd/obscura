package obscura.app

import android.app.Activity
import androidx.activity.compose.BackHandler
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row as Line
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

private val light = lightColorScheme(
    primary = Color(0xFF1F5C52), onPrimary = Color.White,
    background = Color(0xFFF7F6F2), surface = Color(0xFFF7F6F2), onSurface = Color(0xFF191C1B), onBackground = Color(0xFF191C1B),
    surfaceContainer = Color.White, onSurfaceVariant = Color(0xFF55605D),
    tertiaryContainer = Color(0xFFFCEFD9), onTertiaryContainer = Color(0xFF6B3F00),
)
private val dark = darkColorScheme(
    primary = Color(0xFF80D1BF), onPrimary = Color(0xFF00382F),
    background = Color(0xFF131615), surface = Color(0xFF131615), onSurface = Color(0xFFE2E5E3), onBackground = Color(0xFFE2E5E3),
    surfaceContainer = Color(0xFF1E2321), onSurfaceVariant = Color(0xFFA7B1AE),
    tertiaryContainer = Color(0xFF4A3410), onTertiaryContainer = Color(0xFFFFDDB0),
)

@Composable
fun Look(content: @Composable () -> Unit) = MaterialTheme(if (isSystemInDarkTheme()) dark else light, content = content)

/** A screen: its title, what can be done, and contents that scroll. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Screen(
    title: String, back: (() -> Unit)? = null, backName: String = "Back",
    actions: @Composable RowScope.() -> Unit = {}, scrolls: Boolean = true, content: @Composable ColumnScope.() -> Unit,
) {
    if (back != null) BackHandler(onBack = back)
    Scaffold(
        Modifier.semantics { testTagsAsResourceId = true },
        topBar = {
            TopAppBar(
                { Text(title, Modifier.semantics { heading() }, maxLines = 1) },
                navigationIcon = { if (back != null) TextButton(back) { Text(backName) } },
                actions = actions,
            )
        },
    ) { inside ->
        val scroll = if (scrolls) Modifier.verticalScroll(rememberScrollState()) else Modifier
        Column(
            Modifier.fillMaxSize().padding(inside).imePadding().then(scroll).padding(horizontal = 16.dp).padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp), content = content,
        )
    }
}

@Composable
fun Heading(text: String) = Text(
    text, Modifier.padding(top = 12.dp).semantics { heading() },
    color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.titleSmall,
)

@Composable
fun Note(text: String) =
    Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)

@Composable
fun Wrong(problem: String?) {
    if (problem != null) Text(problem, Modifier.testTag("problem"), color = MaterialTheme.colorScheme.error)
}

/** Two lines to tap. */
@Composable
fun Choose(name: String, detail: String, tag: String = name, enabled: Boolean = true, pick: () -> Unit) = Column(
    Modifier.fillMaxWidth().clickable(enabled, onClick = pick).testTag(tag).padding(vertical = 10.dp)
) {
    Text(name, style = MaterialTheme.typography.titleMedium, maxLines = 1)
    if (detail.isNotEmpty()) Note(detail)
}

@Composable
fun Two(name: String, detail: String) = Column(Modifier.fillMaxWidth()) {
    Text(name)
    Note(detail)
}

/** A field for things autocorrect would ruin. */
@Composable
fun Field(
    name: String, value: String, change: (String) -> Unit, hint: String = "", kind: KeyboardType = KeyboardType.Text,
    secret: Boolean = false, mono: Boolean = false, tag: String = name, lines: Int = 1, words: Boolean = false, go: (() -> Unit)? = null,
) = OutlinedTextField(
    value, change, Modifier.fillMaxWidth().testTag(tag), label = { Text(name) },
    placeholder = { if (hint.isNotEmpty()) Text(hint) }, singleLine = lines == 1, minLines = lines,
    textStyle = MaterialTheme.typography.bodyLarge.let { if (mono) it.copy(fontFamily = FontFamily.Monospace) else it },
    visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None,
    keyboardOptions = KeyboardOptions(
        capitalization = if (words) KeyboardCapitalization.Sentences else KeyboardCapitalization.None,
        autoCorrectEnabled = words, keyboardType = if (secret) KeyboardType.Password else kind,
        imeAction = if (go != null) ImeAction.Go else ImeAction.Default,
    ),
    keyboardActions = KeyboardActions(onGo = { go?.invoke() }),
)

/** Runs one thing at a time, and says what went wrong. */
class Doing(private val launch: (suspend () -> Unit) -> Unit) {
    var busy by mutableStateOf(false)
        private set
    var problem by mutableStateOf<String?>(null)

    fun run(work: suspend () -> Unit) {
        if (busy) return
        busy = true
        problem = null
        launch {
            try {
                work()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                problem = Problem.words(e)
            } finally {
                busy = false
            }
        }
    }
}

/** For the window, not the page: making an account ends its page, but still has to
 *  offer to unlock with a finger. */
@Composable
fun doing(): Doing {
    val scope = (LocalActivity.current as ComponentActivity).lifecycleScope
    return remember { Doing { work -> scope.launch { work() } } }
}

@Composable
fun Do(name: String, doing: Doing, enabled: Boolean = true, tag: String = name, work: suspend () -> Unit) =
    Button({ doing.run(work) }, Modifier.fillMaxWidth().testTag(tag), enabled = enabled && !doing.busy) {
        if (doing.busy) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp) else Text(name)
    }

@Composable
fun Between(modifier: Modifier = Modifier, content: @Composable RowScope.() -> Unit) = Line(
    modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically, content = content,
)

/** Finger or face first, then the master password. */
@Composable
fun UnlockScreen(keeper: Keeper, cancel: (() -> Unit)? = null, opened: suspend () -> Unit) {
    val activity = LocalActivity.current as Activity
    val doing = doing()
    var password by remember { mutableStateOf("") }
    var quick by remember { mutableStateOf(keeper.keys.hasQuick) }
    val finger = {
        doing.run {
            try {
                if (keeper.unlockQuickly(activity)) opened()
            } finally {
                quick = keeper.keys.hasQuick
            }
        }
    }
    // The keys were changed on another device, and the password isn't enough.
    var needsKit by remember { mutableStateOf(false) }
    var secret by remember { mutableStateOf("") }
    val typed: suspend () -> Unit = {
        try {
            if (needsKit && secret.isNotEmpty()) keeper.renew(password, secret) else keeper.unlock(password)
        } catch (e: KeysChanged) {
            needsKit = true
            throw e
        }
        password = ""
        secret = ""
        needsKit = false
        keeper.keepQuick(activity)
        opened()
    }
    // Each time it's in front: it's often put up in the background, where Android won't ask.
    LifecycleResumeEffect(Unit) {
        if (quick) finger()
        onPauseOrDispose { }
    }
    Screen("Obscura", cancel, "Cancel") {
        Wrong(doing.problem)
        Field("Master password", password, { password = it }, secret = true, tag = "master", go = { doing.run(typed) })
        if (needsKit) Field("Secret key", secret, { secret = it }, "From the new emergency kit", mono = true)
        Do("Unlock", doing, password.isNotEmpty(), work = typed)
        Note("It's also needed after a restart and every 14 days.")
        if (quick) TextButton(finger, enabled = !doing.busy) { Text("Use fingerprint or face") }
    }
}

/** Shown when a login is used somewhere it isn't saved for. */
@Composable
fun OfferScreen(title: String, proposal: Proposal, back: () -> Unit, once: suspend () -> Unit, add: suspend () -> Unit) {
    val doing = doing()
    Screen("Add to $title?", back) {
        Wrong(doing.problem)
        Note("$title isn't saved for")
        Text(proposal.display, Modifier.testTag("place"), style = MaterialTheme.typography.titleLarge, fontFamily = FontFamily.Monospace)
        proposal.warnings.forEach { Text(it, color = MaterialTheme.colorScheme.error) }
        Note("Add it only if you know it uses the same login.")
        Do("Add and fill", doing, work = add)
        TextButton({ doing.run(once) }, Modifier.fillMaxWidth(), enabled = !doing.busy) { Text("Fill just this once") }
    }
}
