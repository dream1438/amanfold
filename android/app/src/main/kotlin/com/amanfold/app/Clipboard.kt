package com.amanfold.app

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/**
 * Copies a value, marks it sensitive (kept out of clipboard previews and
 * history on Android 13+) and clears it after 60 seconds or on lock.
 */
object Clipboard {
    private val main = Handler(Looper.getMainLooper())
    private var clear: Runnable? = null

    fun copy(context: Context, value: String, sensitive: Boolean) {
        val cm = context.getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText("Amanfold", value)
        if (sensitive) {
            clip.description.extras = PersistableBundle().apply {
                if (Build.VERSION.SDK_INT >= 33) {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                } else {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
            }
        }
        cm.setPrimaryClip(clip)
        ours = value.hashCode()
        copiedAt = android.os.SystemClock.elapsedRealtime()
        clear?.let(main::removeCallbacks)
        val app = context.applicationContext
        val r = Runnable { clearIfOurs(app) }
        clear = r
        main.postDelayed(r, 60_000)
    }

    /**
     * Clear the clipboard if it still holds what we copied (called after
     * 60 seconds and when the vault locks). Something the person copied
     * afterwards is left alone.
     */
    fun clearIfOurs(context: Context) {
        val h = ours ?: return
        val cm = context.getSystemService(ClipboardManager::class.java)
        runCatching {
            val now = cm.primaryClip
            val text = now?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
            // In the background Android hides the clip (null). Clear then
            // only if we copied in the last two minutes, so a later copy
            // in another app is most likely not wiped.
            val recent = android.os.SystemClock.elapsedRealtime() - copiedAt < 120_000
            if ((now == null && recent) || (now != null && now.description.label == "Amanfold" && text?.hashCode() == h)) {
                cm.clearPrimaryClip()
            }
        }
        ours = null
        clear?.let(main::removeCallbacks)
        clear = null
    }

    private var ours: Int? = null
    private var copiedAt = 0L
}
