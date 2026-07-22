package com.example.mdocverifier.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.content.Context
import android.os.ParcelUuid
import android.util.Log
import com.example.mdocverifier.VerifierCrypto
import com.example.mdocverifier.ZkVerifier
import org.json.JSONArray
import org.json.JSONObject
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.buildCborArray
import org.multipaz.mdoc.zkp.ZkSystemParamValue
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID

/**
 * OpenID4VP-over-BLE verifier (GATT peripheral). Advertises the OpenID4VP service, serves the
 * (encrypted) authorization request, receives the encrypted vp_token from the wallet, and verifies
 * the longfellow ZK proof. Happy-path implementation of the openid4vp_ble draft (no retransmission
 * negotiation / gzip); the session transcript is a BLE-specific handover both sides derive.
 */
@SuppressLint("MissingPermission")
class BleVerifierServer(
    private val context: Context,
    private val verifierName: String,
    private val claims: List<Pair<String, String>>,
    private val docType: String,
    private val onStatus: (String) -> Unit,
    private val onResult: (ZkVerifier.Result) -> Unit
) {
    private companion object { const val TAG = "ZK_BLE_VERIFIER"; const val CLIENT_ID = "mdoc-zk-verifier" }

    private val keyPair = BleCrypto.newKeyPair()
    private val nonce = randomHex(16)
    // The request is a signed ES256 JWS with the verifier certificate in the x5c header, so the
    // wallet can verify the signature and pin the certificate before trusting the request. (If the
    // signing key isn't loaded, fall back to plain JSON — an unsigned request the wallet still reads.)
    private val requestPlain: ByteArray = buildRequest().toByteArray()

    private var gattServer: BluetoothGattServer? = null
    private var advertiser: android.bluetooth.le.BluetoothLeAdvertiser? = null
    private var device: BluetoothDevice? = null
    private var reportChar: BluetoothGattCharacteristic? = null
    private var disconnectChar: BluetoothGattCharacteristic? = null

    // Session state (populated after Identify).
    private var iv: ByteArray? = null
    private var skWallet: ByteArray? = null
    private var encryptedRequest: ByteArray? = null
    private var transcript: ByteArray? = null
    private val submitChunks = sortedMapOf<Int, ByteArray>()
    private var serverMtu = 23
    private var requestCursor = 0 // paging position for a multi-page (>512 byte) request read

    /** OPENID4VP://connect?name=<verifier>&key=<hex X25519 pubkey> — rendered as a QR. */
    fun engagementUri(): String =
        "${BleProtocol.QR_PREFIX}?name=${enc(verifierName)}&key=${BleCrypto.toHex(keyPair.publicRaw)}"

    fun start() {
        val mgr = context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        val adapter = mgr.adapter
        gattServer = mgr.openGattServer(context, callback)

        val service = BluetoothGattService(BleProtocol.SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        service.addCharacteristic(readChar(BleProtocol.REQUEST_SIZE))
        service.addCharacteristic(readChar(BleProtocol.REQUEST))
        service.addCharacteristic(writeChar(BleProtocol.IDENTIFY))
        service.addCharacteristic(writeChar(BleProtocol.CONTENT_SIZE))
        service.addCharacteristic(writeChar(BleProtocol.SUBMIT_VC))
        service.addCharacteristic(writeChar(BleProtocol.TRANSFER_SUMMARY_REQUEST))
        reportChar = notifyChar(BleProtocol.TRANSFER_SUMMARY_REPORT).also { service.addCharacteristic(it) }
        disconnectChar = notifyChar(BleProtocol.DISCONNECT).also { service.addCharacteristic(it) }
        gattServer?.addService(service)

        advertiser = adapter.bluetoothLeAdvertiser
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setConnectable(true).setTimeout(0)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH).build()
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(BleProtocol.SERVICE_UUID)).build()
        advertiser?.startAdvertising(settings, data, advCallback)
        onStatus("Waiting for a wallet to connect over Bluetooth")
        Log.d(TAG, "Advertising; engagement=${engagementUri()}")
    }

    fun stop() {
        runCatching { advertiser?.stopAdvertising(advCallback) }
        runCatching { gattServer?.close() }
        gattServer = null
    }

    private val advCallback = object : AdvertiseCallback() {
        override fun onStartFailure(errorCode: Int) { Log.e(TAG, "advertise failed: $errorCode") }
    }

    private val callback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(dev: BluetoothDevice, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                device = dev; onStatus("Wallet connected")
            }
        }

        override fun onMtuChanged(dev: BluetoothDevice, mtu: Int) { serverMtu = mtu }

        override fun onCharacteristicReadRequest(dev: BluetoothDevice, requestId: Int, offset: Int, ch: BluetoothGattCharacteristic) {
            when (ch.uuid) {
                BleProtocol.REQUEST_SIZE -> {
                    val size = encryptedRequest?.size ?: 0
                    requestCursor = 0 // holder is (re)starting a request read sequence
                    gattServer?.sendResponse(dev, requestId, 0, 0, intToBytes(size))
                }
                BleProtocol.REQUEST -> {
                    // A characteristic value is capped at 512 bytes, so a larger request is paged: each
                    // read returns the next page (<= MTU-3 so it fits one PDU) and advances the cursor.
                    val data = encryptedRequest ?: ByteArray(0)
                    val page = (serverMtu - 3).coerceIn(20, 509)
                    val start = requestCursor
                    val end = minOf(start + page, data.size)
                    val slice = if (start < data.size) data.copyOfRange(start, end) else ByteArray(0)
                    requestCursor = end
                    gattServer?.sendResponse(dev, requestId, 0, 0, slice)
                }
                else -> gattServer?.sendResponse(dev, requestId, 0, offset, ByteArray(0))
            }
        }

        override fun onCharacteristicWriteRequest(
            dev: BluetoothDevice, requestId: Int, ch: BluetoothGattCharacteristic,
            preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray
        ) {
            try {
                when (ch.uuid) {
                    BleProtocol.IDENTIFY -> onIdentify(value)
                    BleProtocol.SUBMIT_VC -> BleProtocol.decodeChunk(value)?.let { (seq, payload) -> submitChunks[seq] = payload }
                    BleProtocol.TRANSFER_SUMMARY_REQUEST -> finalize(dev)
                    BleProtocol.CONTENT_SIZE -> { /* expected size; not needed for happy path */ }
                }
            } catch (e: Exception) {
                Log.e(TAG, "write handling failed", e)
                onResult(ZkVerifier.Result(false, "BLE transfer failed: ${e.message}", null, emptyMap(), null, null, false))
            }
            if (responseNeeded) gattServer?.sendResponse(dev, requestId, 0, offset, null)
        }
    }

    /** Identify = wallet X25519 public key (32) || wallet nonce (12). Derive keys + encrypt request. */
    private fun onIdentify(value: ByteArray) {
        require(value.size >= 44) { "short Identify" }
        val walletPub = value.copyOfRange(0, 32)
        iv = value.copyOfRange(32, 44)
        val shared = BleCrypto.sharedSecret(keyPair.priv, walletPub)
        skWallet = BleCrypto.deriveKey(shared, "SKWallet")
        val skVerifier = BleCrypto.deriveKey(shared, "SKVerifier")
        transcript = sessionTranscript(walletPub)
        encryptedRequest = BleCrypto.encrypt(skVerifier, iv!!, requestPlain)
        onStatus("Wallet identified; serving request")
    }

    private fun finalize(dev: BluetoothDevice) {
        onStatus("Verifying proof")
        val encrypted = BleProtocol.reassemble(submitChunks)
        // The holder sends the raw DeviceResponse bytes (no base64/JSON wrapper) over BLE.
        val deviceResponse = BleCrypto.decrypt(skWallet!!, iv!!, encrypted)
        val result = ZkVerifier.verifyDeviceResponse(deviceResponse, transcript!!)
        notify(reportChar, byteArrayOf(0)) // empty report = all chunks received
        notify(disconnectChar, byteArrayOf(0))
        onResult(result)
    }

    private fun notify(ch: BluetoothGattCharacteristic?, value: ByteArray) {
        val d = device ?: return
        val c = ch ?: return
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            runCatching { gattServer?.notifyCharacteristicChanged(d, c, false, value) }
        } else {
            @Suppress("DEPRECATION")
            runCatching { c.value = value; gattServer?.notifyCharacteristicChanged(d, c, false) }
        }
    }

    // ---- request + transcript ----

    private fun buildRequest(): String {
        val payload = JSONObject().apply {
            put("client_id", CLIENT_ID)
            put("nonce", nonce)
            put("dcql_query", dcql())
        }
        return if (VerifierCrypto.ready()) VerifierCrypto.signRequest(payload) else payload.toString()
    }

    private fun dcql(): JSONObject {
        val claimsArr = JSONArray()
        claims.forEach { (ns, el) -> claimsArr.put(JSONObject().put("path", JSONArray().put(ns).put(el))) }
        // Keep the request small (a BLE characteristic maxes at 512 bytes). Only advertise the
        // system + spec id; the holder selects the matching circuit itself.
        val zkType = JSONArray()
        ZkVerifier.zkSystem.systemSpecs.firstOrNull { it.getParam<Long>("num_attributes") == claims.size.toLong() }?.let { spec ->
            zkType.put(JSONObject().put("system", spec.system).put("id", spec.id))
        }
        val meta = JSONObject().put("doctype_value", docType).put("zk_system_type", zkType)
        val cred = JSONObject().put("id", "aadhaar_zk").put("format", "mso_mdoc_zk").put("meta", meta).put("claims", claimsArr)
        return JSONObject().put("credentials", JSONArray().put(cred))
    }

    /** BLE session transcript: [null, null, ["OpenID4VPBLEHandover", SHA256(clientId|nonce|vPub|wPub)]]. */
    private fun sessionTranscript(walletPub: ByteArray): ByteArray {
        val info = (CLIENT_ID + nonce + BleCrypto.toHex(keyPair.publicRaw) + BleCrypto.toHex(walletPub)).toByteArray()
        val digest = MessageDigest.getInstance("SHA-256").digest(info)
        return Cbor.encode(buildCborArray {
            add(Simple.NULL); add(Simple.NULL)
            add(buildCborArray { add("OpenID4VPBLEHandover"); add(digest) })
        })
    }

    // ---- helpers ----
    private fun readChar(uuid: UUID) = BluetoothGattCharacteristic(uuid,
        BluetoothGattCharacteristic.PROPERTY_READ, BluetoothGattCharacteristic.PERMISSION_READ)
    private fun writeChar(uuid: UUID) = BluetoothGattCharacteristic(uuid,
        BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
        BluetoothGattCharacteristic.PERMISSION_WRITE)
    private fun notifyChar(uuid: UUID) = BluetoothGattCharacteristic(uuid,
        BluetoothGattCharacteristic.PROPERTY_NOTIFY, BluetoothGattCharacteristic.PERMISSION_READ).apply {
        addDescriptor(BluetoothGattDescriptor(
            UUID.fromString("00002902-0000-1000-8000-00805f9b34fb"),
            BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE))
    }
    private fun intToBytes(v: Int) = byteArrayOf((v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())
    private fun enc(s: String) = java.net.URLEncoder.encode(s, "UTF-8")
    private fun randomHex(n: Int) = ByteArray(n).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
}
