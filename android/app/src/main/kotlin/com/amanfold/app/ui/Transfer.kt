package com.amanfold.app.ui

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.amanfold.app.R
import com.amanfold.app.amanfold
import com.amanfold.client.ImportDone
import com.amanfold.core.AmanfoldException
import com.amanfold.core.ExportFile
import com.amanfold.core.ExportFormat
import com.amanfold.core.ImportFile
import com.amanfold.core.ImportNotice
import com.amanfold.core.ImportSummary
import com.amanfold.core.importNeedsPassword
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.time.LocalDate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val MAX_FILE = 40 * 1024 * 1024
private const val MAX_NOTICES_SHOWN = 200
private const val MIN_BACKUP_PASSWORD = 10

/** The file's bytes, refusing one over the limit before it fills the memory. */
private suspend fun readFile(ctx: Context, uri: Uri): ByteArray = withContext(Dispatchers.IO) {
    val out = ByteArrayOutputStream()
    (ctx.contentResolver.openInputStream(uri) ?: throw IOException("cannot open")).use { input ->
        val buf = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
            if (out.size() > MAX_FILE) throw AmanfoldException.Import("too_large")
        }
    }
    out.toByteArray()
}

@Composable
private fun Count(label: Int, n: Int) {
    if (n == 0) return
    Row(Modifier.fillMaxWidth()) {
        Text(stringResource(label), Modifier.weight(1f))
        Text("%d".format(n), style = MaterialTheme.typography.titleMedium)
    }
}

@Composable
private fun noticeText(n: ImportNotice): String {
    val why = stringResource(
        when (n.kind) {
            "passkey" -> R.string.notice_passkey
            "attachment" -> R.string.notice_attachment
            "too_large" -> R.string.notice_too_large
            "trashed" -> R.string.notice_trashed
            else -> R.string.notice_empty
        },
    )
    // Isolated, so a title in the other direction cannot reorder the line.
    return "\u2068${n.title.ifEmpty { stringResource(R.string.untitled) }}\u2069 ($why)"
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ImportScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val app = ctx.amanfold
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<Throwable?>(null) }
    var locked by remember { mutableStateOf<ByteArray?>(null) }
    var password by remember { mutableStateOf("") }
    var file by remember { mutableStateOf<ImportFile?>(null) }
    var found by remember { mutableStateOf<ImportSummary?>(null) }
    var done by remember { mutableStateOf<ImportDone?>(null) }
    // Never a shared vault unless chosen here.
    var vaultId by remember { mutableStateOf<String?>(null) }
    val shared = remember { runCatching { app.vault.vaults().filter { it.shared && !it.readOnly } }.getOrDefault(emptyList()) }

    DisposableEffect(file) {
        val f = file
        onDispose { f?.destroy() }
    }

    fun work(body: suspend () -> Unit) {
        busy = true
        failure = null
        scope.launch {
            try { body() } catch (e: Exception) { failure = e } finally { busy = false }
        }
    }

    suspend fun open(data: ByteArray, pw: String?) {
        val f = app.vault.openImport(data, pw)
        found = f.summary()
        file = f
        locked = null
        password = ""
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            work {
                locked = null
                val data = readFile(ctx, uri)
                if (importNeedsPassword(data)) locked = data else open(data, null)
            }
        }
    }

    Page(stringResource(if (done != null) R.string.import_done else R.string.import_title), onBack = onBack) {
        val summary = found
        val result = done
        if (result != null) {
            Count(R.string.import_added, result.added)
            Count(R.string.import_duplicates, result.duplicates)
            Count(R.string.import_failed, result.failed)
            if (summary?.source != "Amanfold") Banner(stringResource(R.string.import_after))
            OutlinedButton(onClick = {
                done = null
                found = null
                file = null
            }) { Text(stringResource(R.string.import_another)) }
        } else if (summary != null) {
            Text(stringResource(R.string.import_found, summary.source), style = MaterialTheme.typography.titleSmall)
            Count(R.string.logins, summary.logins.toInt())
            Count(R.string.cards, summary.cards.toInt())
            Count(R.string.secure_notes, summary.notes.toInt())
            Count(R.string.other_items, summary.others.toInt())
            if (summary.notices.isNotEmpty()) {
                Text(stringResource(R.string.import_notices, summary.notices.size), style = MaterialTheme.typography.titleSmall)
                for (n in summary.notices.take(MAX_NOTICES_SHOWN)) Text(noticeText(n), style = MaterialTheme.typography.bodySmall)
                if (summary.notices.size > MAX_NOTICES_SHOWN) Text("…")
            }
            if (shared.isNotEmpty()) {
                Text(stringResource(R.string.import_vault), style = MaterialTheme.typography.bodyMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(vaultId == null, { vaultId = null }, { Text(stringResource(R.string.personal_vault)) })
                    for (v in shared) {
                        FilterChip(vaultId == v.id, { vaultId = v.id }, { Text(v.name.ifEmpty { stringResource(R.string.shared_vault) }) })
                    }
                }
            }
            failure?.let { Banner(errorText(it), danger = true) }
            BusyButton(stringResource(R.string.import_run), busy) {
                val f = file
                if (f != null) work { done = app.vault.importFile(f, vaultId) }
            }
        } else {
            Text(stringResource(R.string.import_body))
            Text(stringResource(R.string.import_how), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val data = locked
            if (data != null) SecretField(password, { password = it }, stringResource(R.string.import_backup_password))
            failure?.let { Banner(errorText(it), danger = true) }
            if (data != null) {
                BusyButton(stringResource(R.string.continue_), busy, enabled = password.isNotEmpty()) { work { open(data, password) } }
                OutlinedButton(enabled = !busy, onClick = { app.openingFilePicker(); picker.launch(arrayOf("*/*")) }) {
                    Text(stringResource(R.string.choose_file))
                }
            } else {
                // Any type: phones do not know .1pux or .amanfold files.
                BusyButton(stringResource(R.string.choose_file), busy) { app.openingFilePicker(); picker.launch(arrayOf("*/*")) }
            }
        }
    }
}

@Composable
fun ExportScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val app = ctx.amanfold
    val scope = rememberCoroutineScope()
    var format by remember { mutableStateOf(ExportFormat.BACKUP) }
    var backup1 by remember { mutableStateOf("") }
    var backup2 by remember { mutableStateOf("") }
    var understood by remember { mutableStateOf(false) }
    var shared by remember { mutableStateOf(false) }
    var master by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<Throwable?>(null) }
    var ready by remember { mutableStateOf<ExportFile?>(null) }
    var done by remember { mutableStateOf<ExportFile?>(null) }
    val isBackup = format == ExportFormat.BACKUP

    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val out = ready
        ready = null
        if (uri != null && out != null) {
            busy = true
            scope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        (ctx.contentResolver.openOutputStream(uri, "wt") ?: throw IOException("cannot write")).use { it.write(out.data) }
                    }
                    done = out
                } catch (e: Exception) {
                    failure = e
                } finally {
                    busy = false
                }
            }
        }
    }

    Page(stringResource(R.string.export_title), onBack = onBack) {
        val result = done
        if (result != null) {
            Text(stringResource(R.string.export_done, result.items.toInt()))
            if (result.leftOut > 0u) Text(stringResource(R.string.export_left_out, result.leftOut.toInt()))
            if (!isBackup) Banner(stringResource(R.string.export_warning), danger = true)
            return@Page
        }
        Text(stringResource(R.string.export_body))
        for ((f, label) in listOf(
            ExportFormat.BACKUP to R.string.export_backup,
            ExportFormat.JSON to R.string.export_json,
            ExportFormat.CSV to R.string.export_csv,
        )) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                RadioButton(format == f, { format = f; understood = false })
                Text(stringResource(label))
            }
        }
        if (isBackup) {
            SecretField(
                backup1, { backup1 = it }, stringResource(R.string.export_backup_password),
                supporting = stringResource(R.string.export_backup_hint),
            )
            val differ = backup2.isNotEmpty() && backup1 != backup2
            SecretField(
                backup2, { backup2 = it }, stringResource(R.string.export_backup_repeat),
                isError = differ, supporting = if (differ) stringResource(R.string.passwords_differ) else null,
            )
        } else {
            Banner(stringResource(R.string.export_warning), danger = true)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(understood, { understood = it })
                Text(stringResource(R.string.export_understand))
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(shared, { shared = it })
            Text(stringResource(R.string.export_shared))
        }
        SecretField(master, { master = it }, stringResource(R.string.master_password))
        failure?.let { Banner(errorText(it), danger = true) }
        val ok = if (isBackup) backup1.codePointCount(0, backup1.length) >= MIN_BACKUP_PASSWORD && backup1 == backup2 else understood
        BusyButton(stringResource(R.string.export_run), busy, enabled = ok && master.isNotEmpty()) {
            busy = true
            failure = null
            scope.launch {
                try {
                    ready = app.vault.export(format, master, if (isBackup) backup1 else null, shared)
                    master = ""
                    val ext = when (format) {
                        ExportFormat.BACKUP -> "amanfold"
                        ExportFormat.JSON -> "json"
                        ExportFormat.CSV -> "csv"
                    }
                    app.openingFilePicker()
                    saver.launch("amanfold-${LocalDate.now()}.$ext")
                } catch (e: Exception) {
                    failure = e
                } finally {
                    busy = false
                }
            }
        }
    }
}
