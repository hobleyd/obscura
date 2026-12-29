package obscura.app

import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.Action
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePasswordCredentialRequest
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import obscura.core.hinted
import obscura.core.hintedPasskeys
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/** The site a passkey request is for. Pages may leave it out, meaning themselves. */
fun site(request: JSONObject, caller: Callers.Caller): String? =
    request.optString("rpId").ifEmpty { null } ?: if (caller.isPage) java.net.URI(caller.at).host else null

fun allowed(request: JSONObject) = request.optJSONArray("allowCredentials")?.each { it.getString("id").trimEnd('=') }.orEmpty()

/** Tells Android which passkeys and logins there are for whoever is asking.
 *  Like FillService, it only names them: AskActivity does the rest. */
class CredentialsService : CredentialProviderService() {
    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest, stop: CancellationSignal,
        answer: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val caller = request.callingAppInfo?.let { Callers.of(this, it) }
        if (caller == null || !model.keeper.isSetUp) return answer.onError(GetCredentialUnknownException())
        val hints = model.keeper.keys.hints
        val entries = mutableListOf<CredentialEntry>()
        var passwords = false
        for (option in request.beginGetCredentialOptions) {
            when (option) {
                is BeginGetPublicKeyCredentialOption -> try {
                    val wanted = JSONObject(option.requestJson)
                    val site = site(wanted, caller) ?: continue
                    JSONArray(hintedPasskeys(hints, site, allowed(wanted))).each(::Choice).forEach {
                        val open = AskActivity.pending(this, AskActivity.intent(this, Ask.USE_PASSKEY).putExtra("credential", it.credential))
                        entries += PublicKeyCredentialEntry.Builder(this, it.name, open, option).setDisplayName(it.title).build()
                    }
                } catch (_: JSONException) {
                }
                is BeginGetPasswordOption -> {
                    passwords = true
                    JSONArray(hinted(hints, caller.at)).each(::Row).filter { it.password }.forEach {
                        val open = AskActivity.pending(this, AskActivity.intent(this, Ask.USE_PASSWORD).putExtra("item", it.id))
                        entries += PasswordCredentialEntry.Builder(this, it.detail, open, option).setDisplayName(it.name).build()
                    }
                }
            }
        }
        val actions = if (!passwords) emptyList()
            else listOf(Action("Choose another login", AskActivity.pending(this, AskActivity.intent(this, Ask.USE_PASSWORD))))
        answer.onResult(BeginGetCredentialResponse(entries, actions))
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest, stop: CancellationSignal,
        answer: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val ask = when (request) {
            is BeginCreatePublicKeyCredentialRequest -> Ask.NEW_PASSKEY
            is BeginCreatePasswordCredentialRequest -> Ask.NEW_PASSWORD
            else -> null
        }
        if (ask == null || !model.keeper.isSetUp) return answer.onError(CreateCredentialUnknownException())
        val entry = CreateEntry.Builder("Obscura", AskActivity.pending(this, AskActivity.intent(this, ask))).build()
        answer.onResult(BeginCreateCredentialResponse(listOf(entry)))
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest, stop: CancellationSignal, answer: OutcomeReceiver<Void?, ClearCredentialException>,
    ) = answer.onResult(null)
}
