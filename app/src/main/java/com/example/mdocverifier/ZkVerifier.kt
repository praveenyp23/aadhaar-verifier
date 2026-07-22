package com.example.mdocverifier

import android.content.Context
import android.util.Log
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Verifies a longfellow ZK proof carried in an ISO 18013-5 `DeviceResponse` (the `zkDocuments`
 * entry of an OpenID4VP `vp_token`). Verification has two parts:
 *  1. Issuer trust — the Document Signer certificate in `msoX5chain` is validated against the bundled
 *     UIDAI IACA trust anchor (signature, validity, issuer match). The IACA itself is never sent by the
 *     holder; the verifier holds it out-of-band (res/raw/uidai_iaca_cert).
 *  2. Proof — [LongfellowZkSystem.verifyProof] checks, in zero-knowledge: the issuer signature over the
 *     MSO, the disclosed attribute digests, AND a device signature over the session transcript.
 */
object ZkVerifier {

    private const val TAG = "ZK_VERIFY"

    /** The UIDAI IACA root, loaded once from res/raw. The trust anchor for issuer (Document Signer) certs. */
    @Volatile private var iacaCert: X509Certificate? = null

    /** Loads the UIDAI IACA trust anchor. Call once at startup (before any verification). */
    fun init(context: Context) {
        if (iacaCert != null) return
        iacaCert = runCatching {
            context.resources.openRawResource(R.raw.uidai_iaca_cert).use {
                CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
            }
        }.onFailure { Log.e(TAG, "failed to load UIDAI IACA trust anchor", it) }.getOrNull()
    }

    data class Result(
        val success: Boolean,
        val message: String,
        val docType: String?,
        val disclosedAttributes: Map<String, String>,
        val zkSystemSpecId: String?,
        val issuerCertSubject: String?,
        val holderBound: Boolean
    )

    val zkSystem: LongfellowZkSystem by lazy {
        LongfellowZkSystem().apply { addDefaultCircuits() }
    }

    /** Extracts the first zkDocument from a DeviceResponse and verifies it against [transcript]. */
    fun verifyDeviceResponse(deviceResponseBytes: ByteArray, transcript: ByteArray): Result {
        val zkDoc = try {
            val dr = Cbor.decode(deviceResponseBytes)
            val zkDocs = dr.getOrNull("zkDocuments")?.asArray
                ?: return fail("DeviceResponse has no zkDocuments (verifier requested a ZK proof).")
            if (zkDocs.isEmpty()) return fail("DeviceResponse zkDocuments is empty.")
            ZkDocument.fromDataItem(zkDocs.first())
        } catch (e: Exception) {
            return fail("Malformed DeviceResponse/ZkDocument: ${e.message}")
        }

        val specId = zkDoc.documentData.zkSystemSpecId
        val spec = zkSystem.systemSpecs.firstOrNull { it.id == specId }
            ?: return fail("No circuit for spec '$specId'", zkDoc.documentData.docType, specId)

        val issuerSubject = runCatching {
            zkDoc.documentData.msoX5chain?.certificates?.firstOrNull()?.subject?.name
        }.getOrNull()

        // Issuer trust: the Document Signer certificate must chain to the bundled UIDAI IACA.
        val (trusted, trustDetail) = validateIssuer(zkDoc.documentData.msoX5chain)
        if (!trusted) {
            Log.e(TAG, "Issuer certificate rejected: $trustDetail")
            return Result(false, "Issuer certificate not trusted: $trustDetail",
                zkDoc.documentData.docType, emptyMap(), specId, issuerSubject, false)
        }

        return try {
            zkSystem.verifyProof(zkDoc, spec, Cbor.decode(transcript))
            Log.d(TAG, "Proof VERIFIED; issuer $trustDetail")
            Result(
                success = true,
                message = "Proof verified in zero-knowledge (issuer signature, disclosed attributes, and holder binding), " +
                    "and the issuer certificate was validated against the UIDAI IACA.",
                docType = zkDoc.documentData.docType,
                disclosedAttributes = extractAttributes(zkDoc.documentData.issuerSigned),
                zkSystemSpecId = specId,
                issuerCertSubject = issuerSubject,
                holderBound = true
            )
        } catch (e: Exception) {
            Log.e(TAG, "Proof verification FAILED", e)
            Result(false, "Proof verification failed: ${e.message}", zkDoc.documentData.docType,
                emptyMap(), specId, issuerSubject, false)
        }
    }

    /**
     * Validates the issuer's Document Signer certificate (the leaf of `msoX5chain`) against the bundled
     * UIDAI IACA: it must be within its validity period, signed by the IACA, and name the IACA as issuer.
     * Returns (trusted, human-readable detail).
     */
    private fun validateIssuer(chain: X509CertChain?): Pair<Boolean, String> {
        val iaca = iacaCert ?: return false to "IACA trust anchor not loaded"
        val leaf = chain?.certificates?.firstOrNull() ?: return false to "no issuer certificate in msoX5chain"
        return try {
            val bs = leaf.encoded
            val der = ByteArray(bs.size) { bs[it] }
            val ds = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            ds.checkValidity()                    // throws if expired or not yet valid
            ds.verify(iaca.publicKey)             // throws if not signed by the IACA
            if (ds.issuerX500Principal != iaca.subjectX500Principal)
                return false to "Document Signer issuer does not match the IACA subject"
            true to "validated against UIDAI IACA (${ds.subjectX500Principal.name})"
        } catch (e: Exception) {
            false to (e.message ?: e.javaClass.simpleName)
        }
    }

    private fun fail(msg: String, docType: String? = null, specId: String? = null) =
        Result(false, msg, docType, emptyMap(), specId, null, false)

    private fun extractAttributes(issuerSigned: Map<String, Map<String, DataItem>>): Map<String, String> {
        val out = linkedMapOf<String, String>()
        issuerSigned.forEach { (_, elements) ->
            elements.forEach { (name, value) -> out[name] = render(value) }
        }
        return out
    }

    private fun render(di: DataItem): String =
        runCatching { di.asTstr }
            .recoverCatching { di.asBoolean.toString() }
            .recoverCatching { di.asNumber.toString() }
            .getOrElse { runCatching { Cbor.toDiagnostics(di) }.getOrDefault(di.toString()) }
}
