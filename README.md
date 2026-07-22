# Aadhaar Verifier

An Android verifier for Aadhaar mobile documents (mdoc). It requests attributes from a resident's
wallet using OpenID4VP with DCQL and verifies the response on the device, including zero-knowledge
proofs produced by Google longfellow-zk (via OpenWallet Foundation Multipaz). Verification is
performed entirely in-application; no server participates in establishing trust.

Three transports are supported: online over the internet through a relay, offline over Bluetooth Low
Energy, and NFC engagement that hands off to Bluetooth.

The wallet counterpart is the **Aadhaar Holder** application. The two applications are delivered as
independent repositories and share no code module. The complete wire protocol between them is
specified in [docs/HOLDER_VERIFIER_PROTOCOL.md](docs/HOLDER_VERIFIER_PROTOCOL.md).

- **Package:** `com.example.mdocverifier`
- **Minimum SDK:** 29 · **Target SDK:** 34 · **Compile SDK:** 36
- **Language / UI:** Kotlin, Jetpack Compose (Material 3)
- **Zero-knowledge engine:** Google longfellow-zk via OpenWallet Foundation Multipaz

---

## Contents

1. [Overview](#1-overview)
2. [Verification](#2-verification)
3. [Transports](#3-transports)
4. [Repository structure](#4-repository-structure)
5. [User interface](#5-user-interface)
6. [Design system](#6-design-system)
7. [The online relay](#7-the-online-relay)
8. [Build](#8-build)
9. [Configuration](#9-configuration)
10. [Permissions](#10-permissions)
11. [Dependencies](#11-dependencies)
12. [Security](#12-security)
13. [Documentation](#13-documentation)
14. [Terminology](#14-terminology)

---

## 1. Overview

The operator selects the attributes to request and a transport, and the application constructs an
OpenID4VP request and presents it as a QR code, a same-device intent, or an NFC engagement. The
wallet returns a response; the application verifies it and reports the outcome along with the
disclosed claims.

For a zero-knowledge request the application receives the requested attribute values and becomes
cryptographically assured that they are genuinely issuer-signed and bound to the resident's device,
without receiving the issuer's signature or any other attribute. For the online transport, the relay
is a store-and-forward mailbox and performs no verification.

---

## 2. Verification

Verification is implemented in `ZkVerifier.verifyDeviceResponse(deviceResponseBytes, transcript)`:

1. Decode the `DeviceResponse` and take the first entry of `zkDocuments`.
2. Read `documentData.zkSystemSpecId` (the circuit identifier used by the holder) and resolve the
   matching bundled circuit specification. If the holder used a circuit this application does not
   bundle, verification fails at this step.
3. **Validate issuer trust** (`ZkVerifier.validateIssuer`). Validate the Document Signer certificate
   from `msoX5chain` against the bundled UIDAI IACA: within validity, signed by the IACA, and issuer
   name matching the IACA subject. If this fails the presentation is rejected before the proof is even
   checked.
4. Invoke `LongfellowZkSystem.verifyProof(zkDocument, spec, transcript)`. This is the cryptographic
   check; it throws on any invalid proof. It verifies, in zero-knowledge, that a valid issuer
   signature exists over an MSO committing to the disclosed attributes, that the disclosed attribute
   digests match the MSO, and that a device signature over the session transcript is valid against
   the device key in the MSO.
5. If no exception is raised, the result reports success, the disclosed attributes, the issuer
   certificate subject, and holder binding. The result screen shows the disclosed values and, upon
   successful verification, an **"Issued by UIDAI"** confirmation.

The `transcript` passed to verification is the one the application computed independently for the
session. Because the proof is bound to that transcript, a proof from another session, verifier, or
channel does not verify. The verification steps are shown with real code and a real, decoded
request/response in the protocol specification, section 13; the transcript construction is in
sections 8 and 9.

---

## 3. Transports

The application supports three transports. They differ only in how the request and the response travel
between the two devices; the request and the response themselves are identical in all three.

- **Online** — the two devices do not communicate directly. The request and the response are exchanged
  through a small store-and-forward server on the internet (the relay, section 7): this application
  uploads the request and later downloads the response, while the holder downloads the request and
  uploads the response. The devices may be on different networks and any distance apart, provided both
  have internet. The engagement QR contains an HTTPS web address (the relay session).
- **Offline (Bluetooth)** — the holder connects directly to this device over Bluetooth and sends the
  response device-to-device, with no server and no internet; the devices must be within Bluetooth
  range. The engagement QR contains this device's Bluetooth key rather than a web address.
- **Offline (NFC tap)** — the same as Bluetooth, except the engagement is delivered by the holder
  tapping the two phones together (this application emulates an NFC tag). NFC carries only the
  engagement; the response is transferred over Bluetooth.

The OpenID4VP request and the `vp_token` response are identical across transports; only the transport
envelope differs.

**Online (relay).** `OidVpVerifier.kt` constructs a session identifier, sets `response_uri` and
`request_uri` on the relay, and builds a **signed** request object (ES256 JWS with the verifier
certificate in `x5c`, `x509_san_dns` client identifier) that asks for an **encrypted** response
(`direct_post.jwt`), together with the session transcript. It uploads the request, presents an
`openid4vp://?client_id=…&request_uri=…` engagement, and long-polls for the response. On arrival it
decrypts the `direct_post.jwt` JWE, decodes the `DeviceResponse`, and verifies it.

**Bluetooth Low Energy.** `ble/BleVerifierServer.kt` acts as the GATT peripheral. The engagement
`OPENID4VP://connect?name=…&key=<X25519 public key>` is presented as a QR code. An X25519 to
HKDF-SHA256 to AES-256-GCM channel carries the paged request and the chunked response, which is
decrypted and verified. The transcript variant is `OpenID4VPBLEHandover`.

**NFC engagement.** `nfc/NfcEngagementHceService.kt` emulates an NFC Forum Type-4 tag under the AID
`F04D444F4356` and serves the `OPENID4VP://connect` engagement, after which the exchange proceeds
over Bluetooth.

Byte-level detail — GATT UUIDs, the APDU sequence, cryptographic parameters, and chunk framing — is
specified in the protocol document, sections 5 and 6.

---

## 4. Repository structure

```
.
├── settings.gradle.kts               # includes :app
├── build.gradle.kts
├── gradle.properties
├── gradlew · gradlew.bat · gradle/   # Gradle wrapper
├── docs/
│   ├── HOLDER_VERIFIER_PROTOCOL.md    # complete wire protocol
│   ├── HOLDER_VERIFIER_PROTOCOL.pdf
│   └── Verifier-README.pdf            # PDF render of this README
│
└── app/                              # application module (com.example.mdocverifier)
    └── src/main/
        ├── AndroidManifest.xml
        ├── java/com/example/mdocverifier/
        │   ├── MainActivity.kt                 # attribute selection, engagement, result
        │   ├── OidVpVerifier.kt                # online OpenID4VP: request, relay, polling
        │   ├── ZkVerifier.kt                   # zero-knowledge proof verification
        │   ├── ble/                            # zero-knowledge Bluetooth peripheral (protocol, crypto)
        │   ├── nfc/NfcEngagementHceService.kt  # NFC engagement (HCE)
        │   └── ui/AadhaarUi.kt                 # design system
        └── res/                                # fonts, Lottie, NFC AID filter
```

---

## 5. User interface

The interface is implemented in Jetpack Compose (Material 3). The application is a single activity,
`MainActivity.kt`, rendering three states, plus one host-card-emulation service for NFC.

### Navigation

```
Select   — transport (Online · BLE · NFC) and the attributes to request → Request from holder
   ↓
Send     — transport-specific engagement:
             Online — same-device intent and a QR code for cross-device
             BLE    — a QR code for the holder to scan
             NFC    — a prompt to tap
   ↓
Result   — Verified, with the disclosed attributes, or Not verified with the reason → New request
```

### Surfaces

| Surface | Description |
|---|---|
| `SelectView` | Transport toggle and attribute selection |
| `SendView` | Engagement (QR, same-device intent, or tap prompt) and the requested claims |
| `ResultView` | Verification outcome, disclosed attributes, and reset |
| `QrCard` | Centred QR image |
| `TransportToggle` / `TransportChip` | Transport selector |

The set of requestable attributes is defined at the top of `MainActivity.kt`. The supported attribute
counts are loaded from the bundled circuits at startup; a selection with no matching circuit is
reported before a request is issued.

State:

```kotlin
val selectedState   = mutableStateListOf("age_above18")       // requested attributes
val modeState       = mutableStateOf(Transport.ONLINE)        // ONLINE | BLE | NFC
val engagementState = mutableStateOf<String?>(null)           // engagement URI
val qrState         = mutableStateOf<Bitmap?>(null)           // QR image
val resultState     = mutableStateOf<ZkVerifier.Result?>(null) // verification outcome
```

### Controls and actions

Every interactive control and the action it triggers.

**Selection screen (`SelectView`).**

| Control | Action |
|---|---|
| **Online** chip | Sets the transport to `ONLINE`; the request will be delivered through the relay |
| **Bluetooth** chip | Sets the transport to `BLE`; the request will be delivered over an offline Bluetooth channel |
| **NFC (tap)** chip | Sets the transport to `NFC`; the engagement will be served from an emulated NFC tag |
| Attribute checkboxes | Toggle each Aadhaar attribute in the requested set. The selected count is validated against the bundled circuit counts; an unsupported count is reported and blocks the request |
| **Request from holder** | For `ONLINE`, calls `startOnline`: builds the OpenID4VP request via `OidVpVerifier.start`, uploads it to the relay, and displays the engagement QR. For `BLE`/`NFC`, calls `startBle`: starts `BleVerifierServer` advertising and sets the NFC engagement URL on `NfcEngagementHceService`. The screen then advances to the engagement view |

**Engagement screen (`SendView`).**

| Control | Action |
|---|---|
| **Send to holder on this device** (online) | Fires an `ACTION_VIEW` intent for the `openid4vp://` engagement, opening the holder application on the same device |
| Engagement QR | Displayed for the holder to scan from its Share screen (online cross-device, or Bluetooth) |
| "Ready to tap" prompt (NFC) | Waits for the holder to read the emulated NFC tag |
| **Cancel** | Stops the verifier and the Bluetooth server, clears state, and returns to the selection screen |

While the engagement is shown, the application polls (online) or listens (Bluetooth) for the holder's
response and verifies it on arrival.

**Result screen (`ResultView`).**

| Control | Action |
|---|---|
| Result | On success, shows **Verified**, the disclosed attributes, and **Issued by UIDAI**; on failure, shows **Not verified** with the reason |
| **New request** | Clears all state and returns to the selection screen |

---

## 6. Design system

Visual constants and reusable composables are defined in `app/.../ui/AadhaarUi.kt`.

- **Palette (`Aadhaar` object):** `Navy #083459`, `NavyDark #010F2A`, `Bg #FAF4EE`,
  `Success`/`Green #2EAE7D`, `Red #DA251D`, `Saffron #FDB913`, `Ink #23313C`, `Muted #757575`.
- **Typography:** the Manrope family; `AadhaarTheme` applies it as the default without imposing a
  text colour.
- **Composables:** `PrimaryButton` and `SaffronButton` (primary actions), `BrandTopBar`,
  `SectionLabel`, `LottieSuccess` (`R.raw.success_anim`), and `TransportChip` (the transport toggle).
- **Assets:** `res/raw/success_anim.json`, the Manrope fonts, and `res/xml/nfc_engagement_apdu.xml`
  (the NFC AID filter).

---

## 7. The online relay

The online transport requires a public HTTPS endpoint reachable by both devices. That endpoint is a
separate, small piece of infrastructure — a Cloudflare Worker backed by a Durable Object (SQLite)
acting as a store-and-forward mailbox that performs no verification. It is not part of this
repository; the application requires only its base URL, configured as `RELAY_BASE` in
`OidVpVerifier.kt`. A running instance is available at
`https://oid4vp-relay.praveen-mdoc.workers.dev`.

The application depends on four routes:

| Method and path | Caller | Result |
|---|---|---|
| `PUT /req/{id}` | Verifier (writes the request) | `{"status":"stored"}` |
| `GET /req/{id}` | Holder (reads the request) | the request JWT, or `404` |
| `POST /resp/{id}` | Holder (posts the proof) | `{"status":"ok"}` |
| `GET /resp/{id}` | Verifier (polls for the proof) | the `vp_token`, or `204` |

An empty `GET /resp/{id}` remains open until the holder posts, then returns immediately; the
application's `LONGPOLL_READ_MS` must exceed the relay's hold. Entries expire after fifteen minutes.
The response is stored as a SQLite blob. Any endpoint honouring the four-route contract is
compatible; the relay is not tied to a specific provider. The Worker script and its deployment
instructions are maintained separately from this application repository.

---

## 8. Build

**Requirements:** JDK 17; Android SDK 36; a device or emulator with the `arm64-v8a` or `x86_64` ABI
(required by the longfellow native library).

The zero-knowledge engine is native (compiled C/C++) code, which runs only on the CPU architecture
(Android **ABI**) it was compiled for. The `multipaz-longfellow` dependency provides the compiled
library (`libzkp.so`) for `arm64-v8a` (64-bit ARM) and `x86_64` (64-bit Intel/AMD) only, and the
application module sets `ndk { abiFilters = ["arm64-v8a", "x86_64"] }` accordingly. The application
therefore runs on 64-bit ARM devices and x86_64 emulators.

```bash
./gradlew :app:assembleDebug           # build the debug APK
./gradlew :app:installDebug            # install on a connected device
# artifact: app/build/outputs/apk/debug/app-debug.apk
```

For headless or CI builds, provide `local.properties` with `sdk.dir=/path/to/Android/sdk` (this file
is not tracked). To exercise the online transport end to end, set `RELAY_BASE` in `OidVpVerifier.kt`
to a reachable relay.

---

## 9. Configuration

| Setting | Location | Notes |
|---|---|---|
| Relay base URL | `app/.../OidVpVerifier.kt` (`RELAY_BASE`) | Point to your own endpoint for production |
| Requestable attributes | attribute list in `MainActivity.kt` | Add or remove Aadhaar elements |
| Document type | `OidVpVerifier.DOCTYPE_AADHAAR` | `in.gov.uidai.aadhaar.1` |
| Bluetooth client identifier | `ble/BleVerifierServer.kt` | Enters the Bluetooth transcript |
| Polling and long-poll timings | `OidVpVerifier.kt` | Must exceed the relay hold |
| Theme, colours, typography | `app/.../ui/AadhaarUi.kt` | Single source of truth |

---

## 10. Permissions

Declared in `app/src/main/AndroidManifest.xml`:

- Bluetooth (`BLUETOOTH_CONNECT`, `BLUETOOTH_SCAN`, `BLUETOOTH_ADVERTISE`) for the Bluetooth
  peripheral, requested at runtime on Android 12 and above.
- NFC for engagement.
- Internet for the online transport.

The manifest registers `NfcEngagementHceService` with the AID `F04D444F4356`
(`res/xml/nfc_engagement_apdu.xml`).

---

## 11. Dependencies

Principal libraries (`app/build.gradle.kts`):

- Multipaz: `multipaz` and `multipaz-longfellow` — the zero-knowledge verification engine.
- BouncyCastle for X25519 and HKDF.
- ZXing for QR generation.
- Jetpack Compose, Material 3, Lottie, and Kotlin coroutines.

The toolchain uses Kotlin 2.2, as required by `multipaz-longfellow`, with the Kotlin Compose plugin.

---

## 12. Security

- **In-application verification.** `LongfellowZkSystem.verifyProof` throws on any invalid proof;
  success is reported only when it does not.
- **Replay and channel binding.** Each proof is verified against the transcript the application
  computed for the session and cannot be replayed elsewhere.
- **Issuer trust anchor (IACA).** The application bundles the UIDAI IACA root
  (`app/src/main/res/raw/uidai_iaca_cert`) and, before checking a proof, validates the Document Signer
  certificate carried in `msoX5chain` against it — the DS certificate must be within its validity
  period, signed by the IACA, and name the IACA as issuer. If this fails the presentation is rejected
  ("Issuer certificate not trusted: …"). The IACA is never transmitted by the holder; only the DS
  certificate is. See `ZkVerifier.validateIssuer` and the protocol document, section 5.4.
- **Relay trust boundary.** The relay only forwards data and can, at most, deny service.

The current build reports success and displays the disclosed attributes but does not reconcile the
disclosed set against the requested set. A production deployment should compare
`Result.disclosedAttributes` against the requested attributes and apply policy accordingly. This is
described in the protocol document, section 14.

The request is a **signed** OpenID4VP request object (ES256 JWS, verifier certificate in `x5c`,
`x509_san_dns` client identifier), and the online response is **encrypted** (`direct_post.jwt`, JWE
ECDH-ES / A256GCM). The holder verifies the signature and pins the certificate before releasing data.
On the wire the online flow follows OpenID4VP 1.0; the protocol document, section 15, is a
clause-by-clause conformance map.

---

## 13. Documentation

- [docs/HOLDER_VERIFIER_PROTOCOL.md](docs/HOLDER_VERIFIER_PROTOCOL.md) — the complete holder-verifier
  wire protocol, with real request and response captures and the zero-knowledge engine inputs and
  outputs.

Standards: ISO/IEC 18013-5 and 18013-7, OpenID4VP 1.0, OAuth JAR (RFC 9101), Google longfellow-zk,
and OpenWallet Foundation Multipaz.

---

## 14. Terminology

| Term | Definition |
|---|---|
| OpenID4VP | The presentation request and response protocol |
| DCQL | The query language carried in the request |
| vp_token | The response object carrying the DeviceResponse |
| DeviceResponse | The ISO 18013-5 response container; its `zkDocuments` entry carries the zero-knowledge proof |
| Circuit | A longfellow circuit for a fixed attribute count, identified by a deterministic identifier |
| Transcript | The per-session value to which the proof is bound |
| Relay | The store-and-forward mailbox used by the online transport |
