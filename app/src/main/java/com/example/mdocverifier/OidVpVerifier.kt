package com.example.mdocverifier

import android.util.Base64
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.buildCborArray
import org.multipaz.mdoc.zkp.ZkSystemParamValue
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * OpenID4VP verifier for longfellow **ZK** mdoc presentations, using an always-on public **relay**
 * (a dumb mailbox — no verification) so the flow works across the internet, not just the LAN.
 *
 * Flow (OpenID4VP 1.0, `direct_post`, `redirect_uri` client-id scheme):
 *  1. Build the authorization Request Object and `PUT` it to `RELAY/req/{id}` (served at `request_uri`).
 *  2. Show `openid4vp://?client_id=…&request_uri=RELAY/req/{id}` as a QR / same-device intent.
 *  3. The holder fetches the request, and `direct_post`s its `vp_token` to `response_uri = RELAY/resp/{id}`.
 *  4. We poll `GET RELAY/resp/{id}`, pull the proof, and **verify it in-app** ([ZkVerifier]).
 *
 * Compliance: `request_uri` by reference, `response_mode=direct_post`, DCQL, correct content-types,
 * OpenID4VPHandover transcript binding, and the `redirect_uri` client-id scheme (`client_id == response_uri`)
 * — the spec-sanctioned way to send an unsigned request without a PKI. Higher-assurance options
 * (signed `x509_san_dns` request objects, encrypted `direct_post.jwt` responses) are left as upgrades.
 */
class OidVpVerifier(private val onResult: (ZkVerifier.Result) -> Unit) {

    companion object {
        private const val TAG = "ZK_VERIFIER"
        const val DOCTYPE_AADHAAR = "in.gov.uidai.aadhaar.1"
        /** Always-on relay mailbox (Cloudflare Worker). See relay/worker.js. */
        const val RELAY_BASE = "https://oid4vp-relay.praveen-mdoc.workers.dev"
        private const val POLL_INTERVAL_MS = 300L      // tiny guard between long-poll cycles
        private const val POLL_TIMEOUT_MS = 180_000L
        private const val LONGPOLL_READ_MS = 35_000    // must exceed the relay's 25s long-poll hold
    }

    var engagementUri: String = ""
        private set
    var baseUrl: String = RELAY_BASE
        private set

    private var nonce: String = ""
    private var responseUri: String = ""
    private var requestUri: String = ""
    private var requestJwt: String = ""
    private var transcript: ByteArray = ByteArray(0)
    private var encKey: VerifierCrypto.EncKey? = null

    @Volatile private var polling = false
    private var pollThread: Thread? = null

    /** Builds the request, uploads it to the relay, and starts polling. Returns the engagement URI. */
    fun start(claims: List<Pair<String, String>>, docType: String = DOCTYPE_AADHAAR): String {
        val sessionId = randomHex(16)
        responseUri = "$RELAY_BASE/resp/$sessionId"
        requestUri = "$RELAY_BASE/req/$sessionId"
        nonce = randomHex(16)
        // OpenID4VP 1.0 x509_san_dns Client Identifier Prefix (§5.9.3): the prefix is carried INSIDE
        // client_id (not a separate client_id_scheme). The part after the prefix ("aadhaar-verifier")
        // is the DNS SAN in the signing cert. Request is SIGNED (x5c); response ENCRYPTED (direct_post.jwt).
        val clientId = "x509_san_dns:aadhaar-verifier"
        val ek = VerifierCrypto.newEncKey(); encKey = ek
        requestJwt = buildSignedRequest(clientId, nonce, responseUri, docType, claims, ek)
        transcript = sessionTranscript(clientId, nonce, responseUri, ek.thumbprint())
        engagementUri = "openid4vp://?client_id=" + enc(clientId) + "&request_uri=" + enc(requestUri)
        Log.d(TAG, "relay session=$sessionId engagement=$engagementUri")
        startWorker()
        return engagementUri
    }

    fun stop() {
        polling = false
        pollThread?.interrupt()
        pollThread = null
    }

    /** Off-thread: upload the request to the relay, then poll the relay for the holder's proof. */
    private fun startWorker() {
        polling = true
        pollThread = Thread {
            try {
                putRequest(requestUri, requestJwt)
                val deadline = System.currentTimeMillis() + POLL_TIMEOUT_MS
                while (polling && System.currentTimeMillis() < deadline) {
                    val body = getResponse(responseUri)
                    if (body != null) { polling = false; handleFormResponse(body); return@Thread }
                    Thread.sleep(POLL_INTERVAL_MS)
                }
                if (polling) onResult(errResult("Timed out waiting for the holder's response."))
            } catch (_: InterruptedException) {
                // stopped by stop()
            } catch (e: Exception) {
                Log.e(TAG, "relay worker failed", e)
                onResult(errResult("Relay error: ${e.message}"))
            }
        }.also { it.isDaemon = true; it.start() }
    }

    private fun handleFormResponse(formBody: String) {
        // direct_post.jwt: response=<JWE>. (Fallback: unencrypted vp_token=<json>.)
        val params = formBody.split("&").mapNotNull {
            val i = it.indexOf('=')
            if (i < 0) null else it.substring(0, i) to URLDecoder.decode(it.substring(i + 1), "UTF-8")
        }.toMap()
        val jwe = params["response"]
        val ek = encKey
        if (jwe != null && ek != null) {
            val decrypted = try {
                JSONObject(VerifierCrypto.decryptResponse(jwe, ek))
            } catch (e: Exception) {
                return onResult(errResult("Failed to decrypt direct_post.jwt response: ${e.message}"))
            }
            Log.d(TAG, "Decrypted direct_post.jwt response")
            val vt = decrypted.opt("vp_token")
                ?: return onResult(errResult("decrypted response has no vp_token"))
            handleVpToken(vt.toString())
            return
        }
        val vpToken = params["vp_token"] ?: return onResult(errResult("no response/vp_token in body"))
        handleVpToken(vpToken)
    }

    private fun handleVpToken(vpToken: String) {
        // vp_token is a JSON object keyed by the DCQL credential id; value is base64url(DeviceResponse).
        val obj = JSONObject(vpToken)
        val key = obj.keys().asSequence().firstOrNull()
            ?: return onResult(errResult("vp_token had no credential entry"))
        val b64 = obj.getString(key)
        val deviceResponse = Base64.decode(b64, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        onResult(ZkVerifier.verifyDeviceResponse(deviceResponse, transcript))
    }

    // ---- relay HTTP (client) ----

    private fun putRequest(url: String, jwt: String) {
        val c = URL(url).openConnection() as HttpURLConnection
        try {
            c.requestMethod = "PUT"
            c.doOutput = true
            c.connectTimeout = 15000; c.readTimeout = 15000
            c.setRequestProperty("Content-Type", "application/oauth-authz-req+jwt")
            c.outputStream.use { it.write(jwt.toByteArray()) }
            check(c.responseCode in 200..299) { "relay PUT /req failed: HTTP ${c.responseCode}" }
        } finally { c.disconnect() }
    }

    /** Polls the relay mailbox: returns the form body once the proof is present, or null while empty (204). */
    private fun getResponse(url: String): String? {
        val c = URL(url).openConnection() as HttpURLConnection
        try {
            c.requestMethod = "GET"; c.connectTimeout = 15000; c.readTimeout = LONGPOLL_READ_MS
            val code = c.responseCode
            if (code == 204 || code == 404) return null
            check(code in 200..299) { "relay GET /resp HTTP $code" }
            return c.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
        } finally { c.disconnect() }
    }

    // ---- OpenID4VP request object (unsigned JWT; redirect_uri client-id scheme) ----

    private fun buildSignedRequest(
        clientId: String, nonce: String, responseUri: String, docType: String,
        claims: List<Pair<String, String>>, ek: VerifierCrypto.EncKey
    ): String {
        // client_metadata (OpenID4VP 1.0 §5.1, §11): the ephemeral encryption key the Holder encrypts the
        // response to, plus the supported content-encryption algs. 1.0-final advertises the JWE `enc`
        // list as `encrypted_response_enc_values_supported`; the key-agreement `alg` (ECDH-ES) is taken
        // from the JWK itself.
        val clientMetadata = JSONObject().apply {
            put("jwks", JSONObject().put("keys", JSONArray().put(ek.publicJwkJson())))
            put("encrypted_response_enc_values_supported", JSONArray().put("A256GCM"))
            put("vp_formats", JSONObject().put("mso_mdoc_zk", JSONObject()))
        }
        // OpenID4VP 1.0 Authorization Request. The x509_san_dns prefix lives in client_id (§5.9.3), so
        // there is no separate client_id_scheme member.
        val payload = JSONObject().apply {
            put("response_type", "vp_token")
            put("response_mode", "direct_post.jwt")
            put("client_id", clientId)
            put("nonce", nonce)
            put("response_uri", responseUri)
            put("client_metadata", clientMetadata)
            put("dcql_query", dcqlQuery(docType, claims))
        }
        // Signed ES256 JWS with the verifier certificate in the x5c header.
        return VerifierCrypto.signRequest(payload)
    }

    private fun dcqlQuery(docType: String, claims: List<Pair<String, String>>): JSONObject {
        val claimsArr = JSONArray()
        claims.forEach { (ns, el) -> claimsArr.put(JSONObject().put("path", JSONArray().put(ns).put(el))) }

        val zkSystemType = JSONArray()
        val spec = ZkVerifier.zkSystem.systemSpecs
            .firstOrNull { it.getParam<Long>("num_attributes") == claims.size.toLong() }
        if (spec != null) {
            val entry = JSONObject().put("system", spec.system).put("id", spec.id)
            spec.params.forEach { (k, v) ->
                when (v) {
                    is ZkSystemParamValue.StringValue -> entry.put(k, v.value)
                    is ZkSystemParamValue.LongValue -> entry.put(k, v.value)
                    is ZkSystemParamValue.DoubleValue -> entry.put(k, v.value)
                    is ZkSystemParamValue.BooleanValue -> entry.put(k, v.value)
                }
            }
            zkSystemType.put(entry)
        }

        val meta = JSONObject().put("doctype_value", docType).put("zk_system_type", zkSystemType)
        val cred = JSONObject()
            .put("id", "aadhaar_zk")
            .put("format", "mso_mdoc_zk")
            .put("meta", meta)
            .put("claims", claimsArr)
        return JSONObject().put("credentials", JSONArray().put(cred))
    }

    /**
     * OpenID4VP session transcript, byte-identical to what the holder computes:
     * `[ null, null, [ "OpenID4VPHandover", SHA256( [clientId, nonce, null, responseUri] ) ] ]`.
     */
    private fun sessionTranscript(
        clientId: String, nonce: String, responseUri: String, readerThumbprint: ByteArray?
    ): ByteArray {
        val handoverInfo = Cbor.encode(buildCborArray {
            add(clientId)
            add(nonce)
            // For an encrypted (direct_post.jwt) response the verifier's encryption-key thumbprint is bound in.
            if (readerThumbprint == null) add(Simple.NULL) else add(Bstr(readerThumbprint))
            add(responseUri)
        })
        val digest = MessageDigest.getInstance("SHA-256").digest(handoverInfo)
        return Cbor.encode(buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            add(buildCborArray {
                add("OpenID4VPHandover")
                add(digest)
            })
        })
    }

    private fun errResult(msg: String) =
        ZkVerifier.Result(false, msg, null, emptyMap(), null, null, false)

    private fun b64url(s: String) =
        Base64.encodeToString(s.toByteArray(), Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")

    private fun randomHex(n: Int): String {
        val b = ByteArray(n).also { SecureRandom().nextBytes(it) }
        return b.joinToString("") { "%02x".format(it) }
    }
}
