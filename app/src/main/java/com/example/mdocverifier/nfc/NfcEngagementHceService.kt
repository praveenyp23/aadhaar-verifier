package com.example.mdocverifier.nfc

import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import android.util.Log

/**
 * NFC engagement for OpenID4VP-over-BLE: emulates an NFC Forum Type 4 Tag whose NDEF content is a
 * single URI record holding the verifier's `OPENID4VP://connect?...` engagement URL. The holder taps
 * (NFC reader), reads the URL, and starts the BLE flow. NFC carries only the tiny engagement; the
 * proof itself goes over BLE (Phase B).
 */
class NfcEngagementHceService : HostApduService() {

    companion object {
        private const val TAG = "ZK_NFC_ENGAGE"
        /** Set by the verifier UI when Bluetooth mode starts. */
        @Volatile var engagementUrl: String = ""

        private val OK = byteArrayOf(0x90.toByte(), 0x00)
        private val FAIL = byteArrayOf(0x6A.toByte(), 0x82.toByte())
        // Proprietary AID (see nfc_engagement_apdu.xml) — avoids the standard NDEF AID collision.
        private val NDEF_AID = byteArrayOf(0xF0.toByte(), 0x4D, 0x44, 0x4F, 0x43, 0x56)
        private const val CC_FILE = 0xE103
        private const val NDEF_FILE = 0xE104
    }

    private var selectedFile = 0

    override fun processCommandApdu(apdu: ByteArray?, extras: Bundle?): ByteArray {
        apdu ?: return FAIL
        // SELECT by name (NDEF application)
        if (apdu.size >= 5 && apdu[1] == 0xA4.toByte() && apdu[2] == 0x04.toByte()) {
            return if (containsAid(apdu)) OK else FAIL
        }
        // SELECT by file id
        if (apdu.size >= 7 && apdu[1] == 0xA4.toByte() && apdu[2] == 0x00.toByte()) {
            selectedFile = ((apdu[5].toInt() and 0xFF) shl 8) or (apdu[6].toInt() and 0xFF)
            return OK
        }
        // READ BINARY
        if (apdu.size >= 5 && apdu[1] == 0xB0.toByte()) {
            val offset = ((apdu[2].toInt() and 0xFF) shl 8) or (apdu[3].toInt() and 0xFF)
            val le = apdu[4].toInt() and 0xFF
            val file = when (selectedFile) {
                CC_FILE -> capabilityContainer()
                NDEF_FILE -> ndefFile()
                else -> return FAIL
            }
            val end = minOf(offset + le, file.size)
            if (offset > file.size) return FAIL
            return file.copyOfRange(offset, end) + OK
        }
        return FAIL
    }

    override fun onDeactivated(reason: Int) { selectedFile = 0 }

    private fun containsAid(apdu: ByteArray): Boolean {
        val lc = apdu[4].toInt() and 0xFF
        if (apdu.size < 5 + lc) return false
        val aid = apdu.copyOfRange(5, 5 + lc)
        return aid.contentEquals(NDEF_AID)
    }

    private fun capabilityContainer(): ByteArray = byteArrayOf(
        0x00, 0x0F,                 // CCLEN
        0x20,                       // mapping version 2.0
        0x00, 0x3B,                 // MLe
        0x00, 0x34,                 // MLc
        0x04, 0x06,                 // NDEF File Control TLV
        0xE1.toByte(), 0x04,        // NDEF file id
        0x00, 0xFF.toByte(),        // max NDEF size
        0x00,                       // read access
        0xFF.toByte()               // write access (no write)
    )

    private fun ndefFile(): ByteArray {
        val msg = ndefUriMessage(engagementUrl)
        return byteArrayOf((msg.size shr 8).toByte(), msg.size.toByte()) + msg
    }

    /** Single NDEF URI record (no URI-abbreviation prefix). */
    private fun ndefUriMessage(url: String): ByteArray {
        val uri = byteArrayOf(0x00) + url.toByteArray()  // 0x00 = no abbreviation
        val header = 0xD1.toByte()                        // MB+ME+SR, TNF=well-known
        return byteArrayOf(header, 0x01, uri.size.toByte(), 0x55) + uri  // type 'U'
    }
}
