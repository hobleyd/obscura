package obscura.app

import android.app.Activity
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge

/** Nothing here shows in screenshots or the list of recent apps, no other app
 *  can draw over it, and no other password manager is offered its fields. */
fun Activity.guard() {
    if (!BuildConfig.DEBUG) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    window.setHideOverlayWindows(true)
    window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
}

class MainActivity : ComponentActivity() {
    override fun onCreate(saved: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(saved)
        guard()
        setContent { Look { Root(model) } }
    }

    override fun onStart() {
        super.onStart()
        model.back()
    }

    override fun onStop() {
        super.onStop()
        model.left()
    }
}
