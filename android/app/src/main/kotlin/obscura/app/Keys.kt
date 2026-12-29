package obscura.app

import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.os.SystemClock
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.AtomicFile
import android.util.Log
import java.io.File
import java.io.FileNotFoundException
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlin.math.abs
import kotlinx.coroutines.suspendCancellableCoroutine
import org.json.JSONObject

/** Small secrets on this phone, each sealed with a key that its hardware holds
 *  and won't give out. AES-GCM, done by Android's keystore. */
class Keys(private val context: Context, private val folder: File) {
    /** `face` ones need a fingerprint or face for each use, and die if another
     *  is enrolled. The rest need only the phone to be unlocked. */
    private enum class Kept(val face: Boolean) { SECRET(false), HINTS(false), QUICK(true) }

    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun file(k: Kept) = AtomicFile(File(folder, k.name.lowercase()))
    private fun alias(k: Kept) = if (k.face) "quick" else "device"
    private fun key(k: Kept) = store.getKey(alias(k), null) as SecretKey?

    private fun newKey(k: Kept): SecretKey {
        fun make(strongBox: Boolean) = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(alias(k), KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setUnlockedDeviceRequired(true)
                    .setIsStrongBoxBacked(strongBox)
                    .apply {
                        if (k.face) {
                            setUserAuthenticationRequired(true)
                            setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                            setInvalidatedByBiometricEnrollment(true)
                        }
                    }
                    .build()
            )
            generateKey()
        }
        // A separate chip, on phones that have one.
        return try { make(true) } catch (_: StrongBoxUnavailableException) { make(false) }
    }

    // Only `write` and `open` say what it's for (the AAD): with a key that needs a
    // finger, nothing can go in before the finger.
    private fun sealer(key: SecretKey) = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }

    private fun write(k: Kept, cipher: Cipher, value: String) {
        cipher.updateAAD(k.name.toByteArray())
        val sealed = cipher.iv + cipher.doFinal(value.toByteArray())
        val file = file(k)
        val out = file.startWrite()
        try {
            out.write(sealed)
            file.finishWrite(out)
        } catch (e: java.io.IOException) {
            file.failWrite(out)
            throw e
        }
    }

    private fun opener(key: SecretKey, sealed: ByteArray) =
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed, 0, 12)) }

    private fun Cipher.open(k: Kept, sealed: ByteArray): String {
        updateAAD(k.name.toByteArray())
        return String(doFinal(sealed, 12, sealed.size - 12))
    }

    private fun sealed(k: Kept) = try { file(k).readFully() } catch (_: FileNotFoundException) { null }

    private fun keep(k: Kept, value: String) = write(k, sealer(key(k) ?: newKey(k)), value)

    private fun take(k: Kept): String? {
        val sealed = sealed(k) ?: return null
        return key(k)?.let { opener(it, sealed).open(k, sealed) }
    }

    var secretKey: String?
        get() = try { take(Kept.SECRET) } catch (_: GeneralSecurityException) { throw Problem("The phone's key store can't be read.") }
        set(value) = keep(Kept.SECRET, value!!)

    /** What to suggest while locked. Losing them only loses suggestions. */
    var hints: String
        get() = try { take(Kept.HINTS) } catch (_: GeneralSecurityException) { null } ?: "[]"
        set(value) = try { keep(Kept.HINTS, value) } catch (_: GeneralSecurityException) { }

    // ---- quick unlock ----

    val canUseFinger
        get() = context.getSystemService(BiometricManager::class.java).canAuthenticate(BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

    val hasQuick get() = file(Kept.QUICK).baseFile.exists()

    /** After the password was typed. Android wants a finger to seal as well as to open. */
    suspend fun keepQuick(activity: Activity, session: String) {
        forgetQuick()
        if (!canUseFinger) return
        try {
            val sealer = sealer(newKey(Kept.QUICK))
            val cipher = ask(activity, sealer, "Unlock with your fingerprint or face next time?", "Not now") ?: return
            write(Kept.QUICK, cipher, Quick(session, Moment.now(context)).json())
        } catch (e: GeneralSecurityException) {
            Log.w("Obscura", "Couldn't keep quick unlock: ${e.javaClass.simpleName}")
            forgetQuick()
        } catch (_: Problem) {
            // Too many wrong fingers, say. The password worked, so carry on.
            forgetQuick()
        }
    }

    /** The unlocked keys, or null if the password is needed. */
    suspend fun quick(activity: Activity): String? {
        val sealed = sealed(Kept.QUICK) ?: return null
        try {
            val key = key(Kept.QUICK) ?: return null.also { forgetQuick() }
            val cipher = ask(activity, opener(key, sealed), "Unlock Obscura", "Use master password") ?: return null
            val quick = Quick(cipher.open(Kept.QUICK, sealed))
            if (quick.good(Moment.now(context))) return quick.session
            forgetQuick()
            return null
        } catch (_: KeyPermanentlyInvalidatedException) {
            forgetQuick()
            throw Problem("Your fingerprints or face changed, so the master password is needed.")
        } catch (e: GeneralSecurityException) {
            Log.w("Obscura", "Couldn't use quick unlock: ${e.javaClass.simpleName}")
            forgetQuick()
            return null
        }
    }

    /** Null if the person would rather not. */
    private suspend fun ask(activity: Activity, cipher: Cipher, title: String, no: String): Cipher? {
        val answer = suspendCancellableCoroutine { then ->
            val stop = CancellationSignal()
            then.invokeOnCancellation { stop.cancel() }
            BiometricPrompt.Builder(activity)
                .setTitle(title)
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setConfirmationRequired(false)
                .setNegativeButton(no, activity.mainExecutor) { _, _ -> if (then.isActive) then.resume(Result.success(null)) }
                .build()
                .authenticate(BiometricPrompt.CryptoObject(cipher), stop, activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (then.isActive) then.resume(Result.success(result.cryptoObject?.cipher))
                    }

                    override fun onAuthenticationError(code: Int, words: CharSequence) {
                        if (!then.isActive) return
                        then.resume(when (code) {
                            BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED, BiometricPrompt.BIOMETRIC_ERROR_CANCELED -> Result.success(null)
                            else -> Result.failure(Problem("$words Use your master password."))
                        })
                    }
                })
        }
        return answer.getOrThrow()
    }

    fun forgetQuick() {
        file(Kept.QUICK).delete()
        store.deleteEntry(alias(Kept.QUICK))
    }

    fun forgetEverything() {
        Kept.entries.forEach { file(it).delete(); store.deleteEntry(alias(it)) }
    }
}

/** Good for 14 days since the password was typed, and until a restart. */
class Quick(val session: String, private val at: Moment) {
    constructor(json: String) : this(JSONObject(json))
    private constructor(j: JSONObject) :
        this(j.getString("session"), Moment(j.getLong("wall"), j.getLong("running"), j.getInt("boot")))

    fun json() = JSONObject().put("session", session)
        .put("wall", at.wall).put("running", at.running).put("boot", at.boot).toString()

    fun good(now: Moment): Boolean {
        val ran = now.running - at.running
        // After a change to the clock, the two disagree.
        return now.boot == at.boot && ran in 0..<LASTS && abs(now.wall - at.wall - ran) < 60_000
    }

    companion object {
        const val LASTS = 14L * 24 * 3600 * 1000
    }
}

/** In milliseconds; `running` is since the last restart, sleep included. */
class Moment(val wall: Long, val running: Long, val boot: Int) {
    companion object {
        fun now(context: Context) = Moment(
            System.currentTimeMillis(), SystemClock.elapsedRealtime(),
            Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0),
        )
    }
}
