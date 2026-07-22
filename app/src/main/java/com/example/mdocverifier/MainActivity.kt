package com.example.mdocverifier

import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import android.net.Uri
import android.os.Bundle
import android.util.Log
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.text.style.TextAlign
import com.example.mdocverifier.ui.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.google.zxing.BarcodeFormat
import com.google.zxing.MultiFormatWriter
import com.google.zxing.common.BitMatrix

class MainActivity : ComponentActivity() {

    private companion object {
        const val TAG = "ZK_VERIFIER_UI"
        // Aadhaar attributes the verifier can request (namespace = docType for Aadhaar mdoc).
        val NS = OidVpVerifier.DOCTYPE_AADHAAR
        // Full UIDAI Aadhaar mdoc data-element set (namespace in.gov.uidai.aadhaar.1).
        val AVAILABLE = listOf(
            "age_above18", "age_above60", "age_above50", "age_above75",
            "resident_name", "dob", "gender", "aadhaar_type",
            "address", "regional_address", "building", "street", "landmark",
            "vtc", "po_name", "district", "state", "pincode",
            "local_resident_name", "local_building", "local_street", "local_landmark",
            "local_vtc", "local_po_name", "local_district", "local_state",
            "mobile", "masked_mobile", "email", "masked_email",
            "is_nri", "is_resident_foreigner", "enrolment_date", "credential_issuing_date"
        )
    }

    private var verifier: OidVpVerifier? = null
    private var bleServer: com.example.mdocverifier.ble.BleVerifierServer? = null
    private val resultState = mutableStateOf<ZkVerifier.Result?>(null)
    private val engagementState = mutableStateOf<String?>(null)
    private val qrState = mutableStateOf<Bitmap?>(null)
    private val countsState = mutableStateOf<List<Int>>(emptyList())
    private val selectedState = mutableStateListOf("age_above18")
    private val modeState = mutableStateOf(Transport.ONLINE)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Load the UIDAI IACA trust anchor so proofs are validated against a trusted issuer.
        ZkVerifier.init(applicationContext)
        // Load the verifier signing key/cert (signs the request, encrypts the response).
        VerifierCrypto.init(applicationContext)
        // Which attribute counts have a bundled longfellow circuit (off the main thread — loads native).
        Thread {
            val counts = runCatching {
                ZkVerifier.zkSystem.systemSpecs.mapNotNull { it.getParam<Long>("num_attributes")?.toInt() }
                    .distinct().sorted()
            }.getOrDefault(emptyList())
            runOnUiThread { countsState.value = counts }
        }.start()

        setContent {
            VerifierScreen(
                available = AVAILABLE,
                supportedCounts = countsState.value,
                selected = selectedState,
                mode = modeState.value,
                onSetMode = { modeState.value = it },
                engagement = engagementState.value,
                qr = qrState.value,
                result = resultState.value,
                onStart = { startRequest(selectedState.toList()) },
                onRequestSameDevice = { presentSameDevice() },
                onReset = { reset() }
            )
        }
    }

    private fun startRequest(selected: List<String>) {
        if (selected.isEmpty()) { toast("Select at least one attribute"); return }
        when (modeState.value) {
            Transport.ONLINE -> startOnline(selected)
            Transport.BLE, Transport.NFC -> startBle(selected)
        }
    }

    private fun startOnline(selected: List<String>) {
        reset(keepMode = true)
        val v = OidVpVerifier { result -> runOnUiThread { resultState.value = result } }
        try {
            val uri = v.start(selected.map { NS to it })
            verifier = v
            engagementState.value = uri
            qrState.value = generateQr(uri)
        } catch (e: Exception) {
            Log.e(TAG, "online start failed", e); toast("Failed to start: ${e.message}")
        }
    }

    private fun startBle(selected: List<String>) {
        val perms = arrayOf(android.Manifest.permission.BLUETOOTH_ADVERTISE, android.Manifest.permission.BLUETOOTH_CONNECT)
        val missing = perms.filter { checkSelfPermission(it) != android.content.pm.PackageManager.PERMISSION_GRANTED }
        if (missing.isNotEmpty()) {
            requestPermissions(missing.toTypedArray(), 42); toast("Grant Bluetooth permission, then tap again"); return
        }
        reset(keepMode = true)
        val server = com.example.mdocverifier.ble.BleVerifierServer(
            context = this, verifierName = "Aadhaar Verifier",
            claims = selected.map { NS to it }, docType = NS,
            onStatus = { Log.d(TAG, "BLE: $it") },
            onResult = { result -> runOnUiThread { resultState.value = result } }
        )
        try {
            server.start()
            bleServer = server
            engagementState.value = server.engagementUri()
            qrState.value = generateQr(server.engagementUri())
            // Also make the same URL tappable over NFC.
            com.example.mdocverifier.nfc.NfcEngagementHceService.engagementUrl = server.engagementUri()
        } catch (e: Exception) {
            Log.e(TAG, "BLE start failed", e); toast("Bluetooth failed: ${e.message}")
        }
    }

    private fun presentSameDevice() {
        val uri = engagementState.value ?: return
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(uri)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (e: Exception) {
            toast("No holder app found to handle openid4vp:// on this device")
        }
    }

    private fun reset(keepMode: Boolean = false) {
        verifier?.stop(); verifier = null
        bleServer?.stop(); bleServer = null
        engagementState.value = null
        qrState.value = null
        resultState.value = null
        if (!keepMode) {
            selectedState.clear(); selectedState.add("age_above18")
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        verifier?.stop(); bleServer?.stop()
    }

    private fun toast(m: String) = Toast.makeText(this, m, Toast.LENGTH_SHORT).show()

    private fun generateQr(text: String): Bitmap {
        val size = 720
        val matrix: BitMatrix = MultiFormatWriter().encode(text, BarcodeFormat.QR_CODE, size, size)
        val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.RGB_565)
        for (x in 0 until size) for (y in 0 until size) {
            bmp.setPixel(x, y, if (matrix[x, y]) AndroidColor.BLACK else AndroidColor.WHITE)
        }
        return bmp
    }
}

enum class Transport { ONLINE, BLE, NFC }

private fun humanize(key: String): String =
    key.split("_").joinToString(" ") { it.replaceFirstChar { c -> c.uppercase() } }
        .replace(Regex("(?<=[A-Za-z])(?=[0-9])"), " ") // "Age Above18" -> "Age Above 18"

@Composable
private fun VerifierScreen(
    available: List<String>,
    supportedCounts: List<Int>,
    selected: androidx.compose.runtime.snapshots.SnapshotStateList<String>,
    mode: Transport,
    onSetMode: (Transport) -> Unit,
    engagement: String?,
    qr: Bitmap?,
    result: ZkVerifier.Result?,
    onStart: () -> Unit,
    onRequestSameDevice: () -> Unit,
    onReset: () -> Unit
) {
    val countOk = supportedCounts.isEmpty() || selected.size in supportedCounts
    AadhaarTheme {
        Surface(Modifier.fillMaxSize(), color = Aadhaar.Bg) {
            Column(Modifier.fillMaxSize()) {
                BrandTopBar("Aadhaar Verifier", subtitle = "Zero-knowledge check")
                Column(
                    Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    when {
                        result != null -> ResultView(result, onReset)
                        engagement != null -> SendView(mode, qr, selected.toList(), onRequestSameDevice, onReset)
                        else -> SelectView(available, supportedCounts, selected, countOk, mode, onSetMode, onStart)
                    }
                }
            }
        }
    }
}

@Composable
private fun TransportToggle(mode: Transport, onSetMode: (Transport) -> Unit) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf(Transport.ONLINE to "Online", Transport.BLE to "Bluetooth", Transport.NFC to "NFC (tap)").forEach { (t, label) ->
            TransportChip(label, mode == t, modifier = Modifier.weight(1f)) { onSetMode(t) }
        }
    }
}

@Composable
private fun SelectView(
    available: List<String>,
    supportedCounts: List<Int>,
    selected: androidx.compose.runtime.snapshots.SnapshotStateList<String>,
    countOk: Boolean,
    mode: Transport,
    onSetMode: (Transport) -> Unit,
    onStart: () -> Unit
) {
    SectionLabel("Transport")
    TransportToggle(mode, onSetMode)
    Spacer(Modifier.height(2.dp))
    SectionLabel("What to request")
    Text("Choose the attributes the holder should prove in zero-knowledge.", fontSize = 13.sp, color = Aadhaar.Muted)
    Card(
        shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = Aadhaar.Surface),
        elevation = CardDefaults.cardElevation(1.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(vertical = 6.dp)) {
            available.forEach { attr ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                        .clickable { if (selected.contains(attr)) selected.remove(attr) else selected.add(attr) }
                        .padding(horizontal = 6.dp)
                ) {
                    Checkbox(
                        checked = selected.contains(attr),
                        onCheckedChange = { if (it) selected.add(attr) else selected.remove(attr) },
                        colors = CheckboxDefaults.colors(checkedColor = Aadhaar.Navy)
                    )
                    Text(humanize(attr), fontSize = 15.sp, color = Aadhaar.Ink)
                }
            }
        }
    }
    if (!countOk) {
        Text("This proof size isn't supported. Pick ${supportedCounts.joinToString(" or ")} attribute(s).",
            fontSize = 12.sp, color = Aadhaar.Red)
    }
    PrimaryButton("Request from holder", enabled = countOk && selected.isNotEmpty()) { onStart() }
    Spacer(Modifier.height(8.dp))
}

@Composable
private fun SendView(mode: Transport, qr: Bitmap?, selected: List<String>, onRequestSameDevice: () -> Unit, onReset: () -> Unit) {
    // Show exactly what's being requested — for every transport (NFC, Bluetooth, online).
    SectionLabel("Requesting")
    Card(
        shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = Aadhaar.Surface),
        elevation = CardDefaults.cardElevation(1.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            selected.forEach { attr ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(7.dp).clip(CircleShape).background(Aadhaar.Navy))
                    Spacer(Modifier.width(12.dp))
                    Text(humanize(attr), fontSize = 15.sp, fontWeight = FontWeight.Medium, color = Aadhaar.Ink)
                }
            }
        }
    }
    Spacer(Modifier.height(4.dp))

    when (mode) {
        Transport.NFC -> {
            Text("Ready to tap", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = Aadhaar.Navy)
            Text("Ask the holder to open Share → \"Tap verifier (NFC)\" and hold their phone to the back of this device. Keep both phones together while it shares.",
                fontSize = 13.sp, color = Aadhaar.Muted)
            Text("Waiting for the holder's tap…", fontSize = 12.sp, color = Aadhaar.Muted)
        }
        Transport.ONLINE -> {
            SaffronButton("Send to holder on this device") { onRequestSameDevice() }
            qr?.let {
                SectionLabel("Cross-device")
                Text("Scan this from the holder's Share screen.", fontSize = 12.sp, color = Aadhaar.Muted)
                QrCard(it)
            }
            Text("Waiting for the holder's response…", fontSize = 12.sp, color = Aadhaar.Muted)
        }
        Transport.BLE -> {
            qr?.let {
                SectionLabel("Offline (Bluetooth)")
                Text("Scan this from the holder's Share screen. Stay nearby.", fontSize = 12.sp, color = Aadhaar.Muted)
                QrCard(it)
            }
            Text("Waiting for the holder's response…", fontSize = 12.sp, color = Aadhaar.Muted)
        }
    }
    OutlineActionButton("Cancel") { onReset() }
}

@Composable
private fun QrCard(qr: Bitmap) {
    Card(
        shape = androidx.compose.foundation.shape.RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = Aadhaar.Surface),
        elevation = CardDefaults.cardElevation(1.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Box(Modifier.fillMaxWidth().padding(16.dp), contentAlignment = Alignment.Center) {
            Image(qr.asImageBitmap(), contentDescription = "QR", modifier = Modifier.size(260.dp))
        }
    }
}

@Composable
private fun ResultView(result: ZkVerifier.Result, onReset: () -> Unit) {
    val ok = result.success
    Spacer(Modifier.height(24.dp))
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (ok) {
            LottieSuccess(size = 160)
            Text("Verified", fontSize = 26.sp, fontWeight = FontWeight.Bold, color = Aadhaar.Success)
        } else {
            Text("Not verified", fontSize = 26.sp, fontWeight = FontWeight.Bold, color = Aadhaar.Red)
        }
    }
    if (ok) {
        if (result.disclosedAttributes.isNotEmpty()) {
            Card(
                shape = androidx.compose.foundation.shape.RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = Aadhaar.Surface),
                elevation = CardDefaults.cardElevation(1.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    result.disclosedAttributes.forEach { (k, v) ->
                        Column {
                            Text(humanize(k), fontSize = 12.sp, color = Aadhaar.Muted)
                            Text(v, fontSize = 17.sp, fontWeight = FontWeight.SemiBold, color = Aadhaar.Ink)
                        }
                    }
                }
            }
        }
        Text("Issued by UIDAI", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = Aadhaar.Success)
        Text("Proven in zero-knowledge and bound to the holder's device.", fontSize = 12.sp, color = Aadhaar.Muted)
    } else {
        Text(result.message, fontSize = 14.sp, color = Aadhaar.Red)
    }
    Spacer(Modifier.height(8.dp))
    PrimaryButton("New request") { onReset() }
}
