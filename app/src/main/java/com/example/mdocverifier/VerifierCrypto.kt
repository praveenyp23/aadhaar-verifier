package com.example.mdocverifier

import android.content.Context
import android.util.Base64
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDHDecrypter
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import org.json.JSONObject
import java.security.KeyFactory
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPrivateKey
import java.security.spec.PKCS8EncodedKeySpec

/**
 * Verifier-side JOSE crypto for the high-assurance OpenID4VP flow:
 *  - signs the Authorization Request as an ES256 JWS with the verifier certificate in the `x5c` header
 *    (so the holder can verify the signature and pin the certificate);
 *  - generates a per-session ephemeral encryption key advertised in `client_metadata.jwks`, and
 *    decrypts the `direct_post.jwt` (JWE, ECDH-ES / A256GCM) response.
 *
 * The signing key/cert are bundled in res/raw (verifier_signing_key = PKCS#8 EC private key,
 * verifier_cert = the matching X.509 certificate). In production the signing key would live server-side.
 */
object VerifierCrypto {

    @Volatile private var signingKey: ECPrivateKey? = null
    @Volatile private var cert: X509Certificate? = null
    @Volatile private var x5c: com.nimbusds.jose.util.Base64? = null

    /** Loads the verifier signing key + certificate once. Call at startup. */
    fun init(context: Context) {
        if (signingKey != null) return
        runCatching {
            val pem = context.resources.openRawResource(R.raw.verifier_signing_key).bufferedReader().readText()
            val der = Base64.decode(
                pem.replace("-----BEGIN PRIVATE KEY-----", "")
                    .replace("-----END PRIVATE KEY-----", "")
                    .replace(Regex("\\s"), ""),
                Base64.DEFAULT
            )
            signingKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(der)) as ECPrivateKey
            val c = context.resources.openRawResource(R.raw.verifier_cert).use {
                CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
            }
            cert = c
            x5c = com.nimbusds.jose.util.Base64.encode(c.encoded)
        }
    }

    /** True once the signing material is loaded. */
    fun ready(): Boolean = signingKey != null && x5c != null

    /**
     * Signs the Authorization Request payload as an ES256 JWS with the verifier cert in `x5c`.
     * The result is the compact `header.payload.signature` request object served at request_uri.
     */
    fun signRequest(payload: JSONObject): String {
        val header = JWSHeader.Builder(JWSAlgorithm.ES256)
            .type(JOSEObjectType("oauth-authz-req+jwt"))
            .x509CertChain(listOf(x5c!!))
            .build()
        return JWSObject(header, Payload(payload.toString())).apply {
            sign(ECDSASigner(signingKey!!))
        }.serialize()
    }

    /** A per-session response-encryption key: the public JWK goes in client_metadata; the private half decrypts. */
    class EncKey(val ecKey: ECKey) {
        /** The public JWK (JSON) to advertise in client_metadata.jwks. */
        fun publicJwkJson(): JSONObject = JSONObject(ecKey.toPublicJWK().toJSONString())
        /** RFC 7638 SHA-256 thumbprint bytes — folded into the session transcript. */
        fun thumbprint(): ByteArray = ecKey.computeThumbprint().decode()
        /** The kid (thumbprint string) for the JWK. */
        fun kid(): String = ecKey.keyID ?: ecKey.computeThumbprint().toString()
    }

    /** Generates a fresh ECDH-ES encryption key for a session. */
    fun newEncKey(): EncKey {
        val k = ECKeyGenerator(Curve.P_256)
            .keyUse(KeyUse.ENCRYPTION)
            .algorithm(JWEAlgorithm.ECDH_ES)
            .keyIDFromThumbprint(true)
            .generate()
        return EncKey(k)
    }

    /** Decrypts a `direct_post.jwt` JWE (ECDH-ES / A256GCM) response, returning the plaintext JSON. */
    fun decryptResponse(jweCompact: String, enc: EncKey): String {
        val jwe = JWEObject.parse(jweCompact)
        jwe.decrypt(ECDHDecrypter(enc.ecKey.toECPrivateKey()))
        return jwe.payload.toString()
    }
}
