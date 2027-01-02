package com.amanfold.app

import android.app.Application
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import com.amanfold.app.security.KeystoreCipher
import com.amanfold.app.security.QuickUnlockKeys
import com.amanfold.client.Amanfold
import com.amanfold.client.ClientConfig
import com.amanfold.client.FileStore
import java.io.File

/**
 * Holds the one [Amanfold] session of this process. The app, the autofill
 * service and its screens all share it, so unlocking once unlocks all of them
 * until the auto-lock fires.
 */
class AmanfoldApp : Application() {
    lateinit var vault: Amanfold
        private set
    lateinit var prefs: Prefs
        private set
    lateinit var quickKeys: QuickUnlockKeys
        private set

    private val main = Handler(Looper.getMainLooper())
    private var backgroundSince: Long? = null
    private val lockNow = Runnable { lock() }
    private var pickerAt = 0L

    /**
     * Call just before opening the system's file picker, which puts this app
     * in the background: the vault then stays open for at least two minutes,
     * or "lock immediately" would end every import and export.
     */
    fun openingFilePicker() {
        pickerAt = System.currentTimeMillis()
    }

    /** Lock, and clear the clipboard if it still holds a copied secret. */
    private fun lock() {
        vault.lock()
        Clipboard.clearIfOurs(this)
    }

    override fun onCreate() {
        super.onCreate()
        prefs = Prefs(this)
        quickKeys = QuickUnlockKeys(this)
        // noBackupFilesDir: never part of a backup or device transfer.
        val file = File(noBackupFilesDir, "account.bin")
        vault = Amanfold(
            store = FileStore(file, KeystoreCipher("amanfold.account")),
            config = ClientConfig(
                deviceName = "Amanfold for Android (${Build.MANUFACTURER} ${Build.MODEL})",
                allowLocalHttp = BuildConfig.ALLOW_LOCAL_HTTP,
                // OPAQUE public key of the live server (made 2026-11-30).
                pinnedServerKeys = mapOf("https://api.amanfold.com" to "HrQD0uUFBMx2bVSXXHIRQLiUVBrzwXObKbJok-hwgH8"),
            ),
        )
        if (!quickKeys.hasKey()) vault.disableQuickUnlock()
        ProcessLifecycleOwner.get().lifecycle.addObserver(AutoLock())
    }

    /** Locks when the app has been in the background longer than the setting. */
    private inner class AutoLock : DefaultLifecycleObserver {
        private var allowedMs = 0L

        override fun onStart(owner: LifecycleOwner) {
            main.removeCallbacks(lockNow)
            val since = backgroundSince ?: return
            backgroundSince = null
            if (System.currentTimeMillis() - since >= allowedMs) lock()
        }

        override fun onStop(owner: LifecycleOwner) {
            val now = System.currentTimeMillis()
            backgroundSince = now
            allowedMs = prefs.autoLockMinutes * 60_000L
            // Only when this stop is the picker opening, not a later one.
            if (now - pickerAt in 0..PICKER_OPENS_MS) allowedMs = maxOf(allowedMs, PICKER_GRACE_MS)
            pickerAt = 0
            if (allowedMs == 0L) lock() else main.postDelayed(lockNow, allowedMs)
        }
    }
}

private const val PICKER_OPENS_MS = 5_000L
private const val PICKER_GRACE_MS = 120_000L

val android.content.Context.amanfold: AmanfoldApp get() = applicationContext as AmanfoldApp
