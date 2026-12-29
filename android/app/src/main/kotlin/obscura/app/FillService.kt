package obscura.app

import android.app.PendingIntent
import android.app.assist.AssistStructure.ViewNode
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillCallback
import android.service.autofill.FillContext
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.Presentations
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import obscura.core.hinted
import org.json.JSONArray

/** The fields of one login form, and where it is. */
class Form(val at: String, val users: List<AutofillId>, val passwords: List<AutofillId>, val codes: List<AutofillId>) {
    val all get() = users + passwords + codes
    var user = ""
    var password = ""

    fun into(intent: Intent): Intent = intent.putExtra("at", at)
        .putParcelableArrayListExtra("users", ArrayList(users))
        .putParcelableArrayListExtra("passwords", ArrayList(passwords))
        .putParcelableArrayListExtra("codes", ArrayList(codes))

    /** What goes in each field, `seen` being how Android lists it. */
    fun fill(item: Item, code: String?): Dataset {
        val set = Dataset.Builder()
        fun put(ids: List<AutofillId>, value: String?) {
            if (!value.isNullOrEmpty()) ids.forEach { set.setField(it, Field.Builder().setValue(AutofillValue.forText(value)).build()) }
        }
        put(users, item.username)
        put(passwords, item.password)
        put(codes, code)
        return set.build()
    }

    companion object {
        fun from(intent: Intent): Form {
            fun ids(name: String) = intent.getParcelableArrayListExtra(name, AutofillId::class.java).orEmpty()
            return Form(intent.getStringExtra("at")!!, ids("users"), ids("passwords"), ids("codes"))
        }

        private enum class Kind { USER, PASSWORD, CODE }

        private class Found(val node: ViewNode, val kind: Kind, val page: String?)

        /** Reads the screen. A page can hold frames from other sites, so only the
         *  fields of the one being typed in count. */
        fun read(context: Context, contexts: List<FillContext>): Form? {
            val last = contexts.last()
            val screen = last.structure
            val app = screen.activityComponent.packageName
            if (app == context.packageName) return null
            // Only a browser is believed about which page it shows.
            val browser = Callers.isBrowser(context, app)
            val found = mutableListOf<Found>()
            var here: String? = null
            var focused = false

            fun visit(node: ViewNode, above: String?) {
                val domain = node.webDomain
                // Without a scheme, don't assume the page is secure.
                val page = if (!browser || domain.isNullOrEmpty()) above else "${node.webScheme ?: "http"}://$domain"
                if (node.isFocused || node.autofillId == last.focusedId) {
                    here = page
                    focused = true
                }
                kind(node)?.let { found += Found(node, it, page) }
                for (i in 0 until node.childCount) visit(node.getChildAt(i), page)
            }
            for (i in 0 until screen.windowNodeCount) visit(screen.getWindowNodeAt(i).rootViewNode, null)

            if (browser && here == null) return null // its own address bar, say
            val mine = if (focused) found.filter { it.page == here } else found
            if (mine.isEmpty()) return null
            fun ids(kind: Kind) = mine.filter { it.kind == kind }.mapNotNull { it.node.autofillId }
            fun typed(kind: Kind) = mine.filter { it.kind == kind }
                .firstNotNullOfOrNull { it.node.autofillValue?.takeIf { v -> v.isText }?.textValue?.toString()?.ifEmpty { null } } ?: ""
            return Form(here ?: Callers.app(context, app), ids(Kind.USER), ids(Kind.PASSWORD), ids(Kind.CODE)).apply {
                user = typed(Kind.USER)
                password = typed(Kind.PASSWORD)
            }
        }

        private fun kind(node: ViewNode): Kind? {
            if (node.autofillId == null || node.autofillType != View.AUTOFILL_TYPE_TEXT) return null
            val html = node.htmlInfo?.attributes?.associate { it.first.lowercase() to it.second.orEmpty().lowercase() }.orEmpty()
            val said = (node.autofillHints.orEmpty().toList() + html["autocomplete"].orEmpty().split(' ') + html["ua-autofill-hints"].orEmpty())
                .map { it.lowercase().replace("-", "").replace("_", "") }
            return when {
                said.any { it in setOf("smsotpcode", "onetimecode", "2faappotpcode", "otp") } -> Kind.CODE
                // A new password is the person's to choose, or to generate in the app.
                said.any { it == "newpassword" } -> Kind.PASSWORD
                said.any { it in setOf("password", "currentpassword") } || html["type"] == "password" -> Kind.PASSWORD
                said.any { it in setOf("username", "emailaddress", "email", "webauthn") } || html["type"] == "email" -> Kind.USER
                html.isEmpty() && isPassword(node.inputType) -> Kind.PASSWORD
                named(node, html) -> Kind.USER
                else -> null
            }
        }

        private fun isPassword(type: Int): Boolean {
            val variation = type and InputType.TYPE_MASK_VARIATION
            return when (type and InputType.TYPE_MASK_CLASS) {
                InputType.TYPE_CLASS_TEXT -> variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                    variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
                InputType.TYPE_CLASS_NUMBER -> variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
                else -> false
            }
        }

        /** Forms that say nothing useful, by what they call the field. */
        private fun named(node: ViewNode, html: Map<String, String>) =
            listOfNotNull(node.idEntry, node.hint, html["name"], html["id"]).any {
                Regex("user|e-?mail|login", RegexOption.IGNORE_CASE).containsMatchIn(it) && !it.contains("search", true)
            }
    }
}

/** Suggests logins for a form. Nothing secret is here: each suggestion opens
 *  AskActivity, which unlocks the vault first. */
class FillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, stop: CancellationSignal, answer: FillCallback) {
        val form = if (model.keeper.isSetUp) Form.read(this, request.fillContexts) else null
        if (form == null) return answer.onSuccess(null)
        val specs = request.inlineSuggestionsRequest?.inlinePresentationSpecs.orEmpty()
        val most = request.inlineSuggestionsRequest?.maxSuggestionCount ?: 5
        val wantsCode = form.passwords.isEmpty() && form.codes.isNotEmpty()
        val known = JSONArray(hinted(model.keeper.keys.hints, form.at)).each(::Row).filter { if (wantsCode) it.totp else it.password }
        val response = FillResponse.Builder()
        var n = 0
        fun offer(name: String, detail: String, item: String?) {
            val ask = AskActivity.intent(this, if (item == null) Ask.CHOOSE else Ask.FILL).putExtra("item", item)
            val open = AskActivity.pending(this, form.into(ask))
            val shown = Presentations.Builder().setMenuPresentation(
                RemoteViews(packageName, R.layout.suggestion).apply {
                    setTextViewText(R.id.name, name)
                    setTextViewText(R.id.detail, detail)
                })
            specs.getOrNull(minOf(n, specs.lastIndex))?.let { spec -> inline(spec, name, detail)?.let(shown::setInlinePresentation) }
            val field = Field.Builder().setPresentations(shown.build()).build()
            response.addDataset(Dataset.Builder().apply { form.all.forEach { setField(it, field) } }.setAuthentication(open.intentSender).build())
            n++
        }
        known.take(maxOf(1, minOf(most, 5) - 1)).forEach { offer(it.detail, it.name, it.id) }
        offer("Obscura", if (known.isEmpty()) "Choose a login" else "Another login", null)
        if (form.passwords.isNotEmpty()) {
            response.setSaveInfo(
                SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD or SaveInfo.SAVE_DATA_TYPE_USERNAME, form.passwords.toTypedArray())
                    .apply { if (form.users.isNotEmpty()) setOptionalIds(form.users.toTypedArray()) }
                    .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
                    .build())
        }
        answer.onSuccess(response.build())
    }

    override fun onSaveRequest(request: SaveRequest, answer: SaveCallback) {
        val form = Form.read(this, request.fillContexts)
        if (form == null || form.password.isEmpty()) return answer.onSuccess()
        val token = AskActivity.hold(NewLogin(form.at, form.user, form.password))
        answer.onSuccess(AskActivity.pending(this, AskActivity.intent(this, Ask.SAVE).putExtra("held", token)).intentSender)
    }

    /** For the keyboard's own row of suggestions. */
    @android.annotation.SuppressLint("RestrictedApi")
    private fun inline(spec: InlinePresentationSpec, name: String, detail: String): InlinePresentation? {
        if (UiVersions.INLINE_UI_VERSION_1 !in UiVersions.getVersions(spec.style)) return null
        val about = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val slice = InlineSuggestionUi.newContentBuilder(about).setTitle(name).setSubtitle(detail).build().slice
        return InlinePresentation(slice, spec, false)
    }
}
