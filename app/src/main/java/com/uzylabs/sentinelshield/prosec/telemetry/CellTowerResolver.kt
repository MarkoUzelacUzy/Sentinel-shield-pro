package com.uzylabs.sentinelshield.prosec.telemetry

import com.uzylabs.sentinelshield.prosec.model.CellCoordinates
import com.uzylabs.sentinelshield.prosec.model.CellEvidence
import com.uzylabs.sentinelshield.prosec.model.TowerLocationConfidence
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

data class TowerLookupOutcome(
    val coordinates: CellCoordinates?,
    val confidence: TowerLocationConfidence,
    val samplesCount: Int?,
    val statusDetail: String,
    val attribution: String = "Cell data © OpenCelliD (CC BY-SA 4.0)",
    val tokenTierUsed: String = "PRIMARY",
    val failedOver: Boolean = false
)

/**
 * Resolves verified geographic coordinates for cell towers via OpenCellID REST API v2.
 * Uses user-configured OpenCellID API keys (primary with automatic secondary failover),
 * enforces a 1-second rate limit, classifies explicit TowerLocationConfidence,
 * and never invents tower coordinates.
 */
class CellTowerResolver {

    private val rateMutex = Mutex()
    @Volatile
    private var lastRequestAtMs: Long = 0L

    companion object {
        fun classifyConfidence(samplesCount: Int?, rangeMeters: Float?): TowerLocationConfidence {
            if (samplesCount == null && rangeMeters == null) {
                return TowerLocationConfidence.UNKNOWN_LOCATION
            }
            val samples = samplesCount ?: 0
            val range = rangeMeters ?: Float.MAX_VALUE
            return if (samples >= 5 && range <= 3000f) {
                TowerLocationConfidence.VERIFIED_DATABASE_LOCATION
            } else {
                TowerLocationConfidence.DATABASE_LOCATION_LIMITED_CONFIDENCE
            }
        }

        fun isRateLimitOrQuotaExhausted(statusDetail: String): Boolean {
            val upper = statusDetail.uppercase()
            return upper.contains("429") ||
                upper.contains("LIMIT") ||
                upper.contains("RATE") ||
                upper.contains("QUOTA") ||
                upper.contains("TOO MANY REQUESTS") ||
                upper.contains("BALANCE") ||
                upper.contains("401") ||
                upper.contains("INVALID KEY")
        }
    }

    suspend fun resolveWithDualKeys(
        cell: CellEvidence,
        primaryKey: String,
        secondaryKey: String,
        skipPrimary: Boolean = false
    ): TowerLookupOutcome {
        val cleanPrimary = primaryKey.trim()
        val cleanSecondary = secondaryKey.trim()

        if (cleanPrimary.isEmpty() && cleanSecondary.isEmpty()) {
            return TowerLookupOutcome(
                coordinates = null,
                confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                samplesCount = null,
                statusDetail = "API_KEY_NOT_CONFIGURED",
                tokenTierUsed = "NONE"
            )
        }

        if (skipPrimary || cleanPrimary.isEmpty()) {
            val outcome = resolveWithKey(cell, cleanSecondary)
            return outcome.copy(tokenTierUsed = "SECONDARY", failedOver = skipPrimary && cleanPrimary.isNotEmpty())
        }

        val primaryOutcome = resolveWithKey(cell, cleanPrimary)
        if (!isRateLimitOrQuotaExhausted(primaryOutcome.statusDetail) || cleanSecondary.isEmpty()) {
            return primaryOutcome.copy(tokenTierUsed = "PRIMARY")
        }

        // Automatic failover to secondary token on rate limit or quota exhaustion
        val secondaryOutcome = resolveWithKey(cell, cleanSecondary)
        return secondaryOutcome.copy(
            tokenTierUsed = "SECONDARY",
            failedOver = true,
            statusDetail = "${secondaryOutcome.statusDetail} [FAILOVER_FROM_PRIMARY]"
        )
    }

    suspend fun resolveWithKey(
        cell: CellEvidence,
        apiKey: String
    ): TowerLookupOutcome = withContext(Dispatchers.IO) {
        val trimmedKey = apiKey.trim()
        if (trimmedKey.isEmpty()) {
            return@withContext TowerLookupOutcome(
                coordinates = null,
                confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                samplesCount = null,
                statusDetail = "API_KEY_NOT_CONFIGURED"
            )
        }

        val mcc = cell.mcc?.toIntOrNull() ?: return@withContext TowerLookupOutcome(
            coordinates = null,
            confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
            samplesCount = null,
            statusDetail = "MISSING_MCC"
        )
        val mnc = cell.mnc?.toIntOrNull() ?: return@withContext TowerLookupOutcome(
            coordinates = null,
            confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
            samplesCount = null,
            statusDetail = "MISSING_MNC"
        )
        val lac = cell.areaCode ?: return@withContext TowerLookupOutcome(
            coordinates = null,
            confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
            samplesCount = null,
            statusDetail = "MISSING_TAC_OR_LAC"
        )
        val cellId = cell.cellId ?: return@withContext TowerLookupOutcome(
            coordinates = null,
            confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
            samplesCount = null,
            statusDetail = "MISSING_CELL_ID"
        )

        val radioParam = when (cell.technology.uppercase()) {
            "NR" -> "&radio=NR"
            "LTE" -> "&radio=LTE"
            "WCDMA", "UMTS" -> "&radio=UMTS"
            "GSM" -> "&radio=GSM"
            else -> ""
        }

        // Enforce 1-second minimum spacing across OpenCellID HTTP requests
        rateMutex.withLock {
            val elapsed = System.currentTimeMillis() - lastRequestAtMs
            if (elapsed < 1000L) {
                kotlinx.coroutines.delay(1000L - elapsed)
            }
            lastRequestAtMs = System.currentTimeMillis()
        }

        val encodedKey = URLEncoder.encode(trimmedKey, "UTF-8")
        val queryUrl =
            "https://opencellid.org/cell/get?key=$encodedKey&mcc=$mcc&mnc=$mnc&lac=$lac&cellid=$cellId$radioParam&format=json"

        var conn: HttpURLConnection? = null
        try {
            conn = (URL(queryUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = 5000
                readTimeout = 5000
                requestMethod = "GET"
                setRequestProperty("User-Agent", "SentinelShield-PRO/1.0")
            }

            val code = conn.responseCode
            val body = if (code in 200..299) {
                conn.inputStream.bufferedReader().use { it.readText() }
            } else {
                conn.errorStream?.bufferedReader()?.use { it.readText() } ?: ""
            }

            if (code != 200 || body.isBlank()) {
                return@withContext TowerLookupOutcome(
                    coordinates = null,
                    confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                    samplesCount = null,
                    statusDetail = "HTTP_$code"
                )
            }

            val json = JSONObject(body)
            if (json.has("error")) {
                return@withContext TowerLookupOutcome(
                    coordinates = null,
                    confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                    samplesCount = null,
                    statusDetail = json.optString("error", "OPENCELLID_ERROR")
                )
            }

            if (json.has("lat") && json.has("lon")) {
                val lat = json.getDouble("lat")
                val lon = json.getDouble("lon")
                val range = json.optDouble("range", 1500.0).toFloat()
                val samples = if (json.has("samples")) json.optInt("samples") else null
                val confidence = classifyConfidence(samples, range)
                return@withContext TowerLookupOutcome(
                    coordinates = CellCoordinates(
                        latitude = lat,
                        longitude = lon,
                        accuracyMeters = range,
                        provenance = "opencellid_${confidence.name.lowercase()}",
                        source = "OpenCellID API"
                    ),
                    confidence = confidence,
                    samplesCount = samples,
                    statusDetail = "VERIFIED_HTTP_200"
                )
            }

            TowerLookupOutcome(
                coordinates = null,
                confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                samplesCount = null,
                statusDetail = "CELL_NOT_IN_OPENCELLID"
            )
        } catch (e: Exception) {
            TowerLookupOutcome(
                coordinates = null,
                confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                samplesCount = null,
                statusDetail = "NETWORK_ERROR: ${e.javaClass.simpleName}"
            )
        } finally {
            conn?.disconnect()
        }
    }

    /**
     * Free, open-source BeaconDB (MLS successor) cell tower geolocation.
     * Requires zero API key, always passes considerIp=false, and rejects any ipf fallback.
     */
    suspend fun resolveWithBeaconDb(cell: CellEvidence): TowerLookupOutcome = withContext(Dispatchers.IO) {
        val payload = buildBeaconDbCellPayload(cell)
            ?: return@withContext TowerLookupOutcome(
                coordinates = null,
                confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                samplesCount = null,
                statusDetail = "BEACONDB_MISSING_CELL_FIELDS",
                attribution = BEACONDB_ATTRIBUTION,
                tokenTierUsed = "BEACONDB"
            )

        rateMutex.withLock {
            val elapsed = System.currentTimeMillis() - lastRequestAtMs
            if (elapsed < 1000L) {
                kotlinx.coroutines.delay(1000L - elapsed)
            }
            lastRequestAtMs = System.currentTimeMillis()
        }

        var conn: HttpURLConnection? = null
        try {
            conn = (URL(BEACONDB_ENDPOINT).openConnection() as HttpURLConnection).apply {
                connectTimeout = 6000
                readTimeout = 6000
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", BEACONDB_USER_AGENT)
            }
            conn.outputStream.use { out ->
                out.write(payload.toString().toByteArray(Charsets.UTF_8))
            }

            val code = conn.responseCode
            val body = if (code in 200..299) {
                conn.inputStream.bufferedReader().use { it.readText() }
            } else {
                conn.errorStream?.bufferedReader()?.use { it.readText() } ?: ""
            }

            parseBeaconDbResponse(httpCode = code, body = body)
        } catch (e: Exception) {
            TowerLookupOutcome(
                coordinates = null,
                confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                samplesCount = null,
                statusDetail = "BEACONDB_NETWORK_ERROR: ${e.javaClass.simpleName}",
                attribution = BEACONDB_ATTRIBUTION,
                tokenTierUsed = "BEACONDB"
            )
        } finally {
            conn?.disconnect()
        }
    }

    /**
     * Pure JSON helpers exposed for deterministic unit testing without network calls.
     */
    internal object BeaconDbCodec {
        const val BEACONDB_ENDPOINT = "https://api.beacondb.net/v1/geolocate"
        const val BEACONDB_ATTRIBUTION = "Cell data © BeaconDB (CC0 / ODbL)"
        const val BEACONDB_USER_AGENT = "SentinelShield-PRO/1.0.5 (Android Anti-Spyware; free-osint)"

        fun mapRadioType(technology: String): String? = when (technology.uppercase()) {
            "NR", "5G" -> "nr"
            "LTE", "4G" -> "lte"
            "WCDMA", "UMTS", "3G" -> "wcdma"
            "GSM", "2G" -> "gsm"
            else -> null
        }

        fun buildCellPayload(cell: CellEvidence): JSONObject? {
            val mcc = cell.mcc?.toIntOrNull() ?: return null
            val mnc = cell.mnc?.toIntOrNull() ?: return null
            val lac = cell.areaCode ?: return null
            val cellId = cell.cellId ?: return null
            val radioType = mapRadioType(cell.technology) ?: return null

            val tower = JSONObject().apply {
                put("radioType", radioType)
                put("mobileCountryCode", mcc)
                put("mobileNetworkCode", mnc)
                put("locationAreaCode", lac)
                put("cellId", cellId)
                cell.signalDbm?.let { put("signalStrength", it) }
            }
            val towers = org.json.JSONArray().put(tower)
            return JSONObject().apply {
                put("considerIp", false)
                put("cellTowers", towers)
            }
        }

        fun parseResponse(httpCode: Int, body: String): TowerLookupOutcome {
            if (httpCode == 404) {
                return TowerLookupOutcome(
                    coordinates = null,
                    confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                    samplesCount = null,
                    statusDetail = "BEACONDB_NOT_FOUND",
                    attribution = BEACONDB_ATTRIBUTION,
                    tokenTierUsed = "BEACONDB"
                )
            }
            if (httpCode !in 200..299 || body.isBlank()) {
                return TowerLookupOutcome(
                    coordinates = null,
                    confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                    samplesCount = null,
                    statusDetail = "BEACONDB_HTTP_$httpCode",
                    attribution = BEACONDB_ATTRIBUTION,
                    tokenTierUsed = "BEACONDB"
                )
            }
            val json = JSONObject(body)
            // Strict anti-IP-fallback gate: never present user's IP city as a cell tower location
            val fallback = json.optString("fallback", "").lowercase()
            if (fallback.isNotEmpty()) {
                return TowerLookupOutcome(
                    coordinates = null,
                    confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                    samplesCount = null,
                    statusDetail = "BEACONDB_REJECTED_FALLBACK_$fallback".uppercase(),
                    attribution = BEACONDB_ATTRIBUTION,
                    tokenTierUsed = "BEACONDB"
                )
            }
            val loc = json.optJSONObject("location") ?: return TowerLookupOutcome(
                coordinates = null,
                confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                samplesCount = null,
                statusDetail = "BEACONDB_NO_LOCATION",
                attribution = BEACONDB_ATTRIBUTION,
                tokenTierUsed = "BEACONDB"
            )
            if (!loc.has("lat") || !loc.has("lng")) {
                return TowerLookupOutcome(
                    coordinates = null,
                    confidence = TowerLocationConfidence.UNKNOWN_LOCATION,
                    samplesCount = null,
                    statusDetail = "BEACONDB_INVALID_LOCATION",
                    attribution = BEACONDB_ATTRIBUTION,
                    tokenTierUsed = "BEACONDB"
                )
            }
            val lat = loc.getDouble("lat")
            val lng = loc.getDouble("lng")
            val accuracy = json.optDouble("accuracy", 2500.0).toFloat()
            val confidence = if (accuracy <= 2500f) {
                TowerLocationConfidence.VERIFIED_DATABASE_LOCATION
            } else {
                TowerLocationConfidence.DATABASE_LOCATION_LIMITED_CONFIDENCE
            }
            return TowerLookupOutcome(
                coordinates = CellCoordinates(
                    latitude = lat,
                    longitude = lng,
                    accuracyMeters = accuracy,
                    provenance = "beacondb_${confidence.name.lowercase()}",
                    source = "BeaconDB API"
                ),
                confidence = confidence,
                samplesCount = null,
                statusDetail = "BEACONDB_VERIFIED_HTTP_200",
                attribution = BEACONDB_ATTRIBUTION,
                tokenTierUsed = "BEACONDB"
            )
        }
    }

    private val BEACONDB_ENDPOINT get() = BeaconDbCodec.BEACONDB_ENDPOINT
    private val BEACONDB_ATTRIBUTION get() = BeaconDbCodec.BEACONDB_ATTRIBUTION
    private val BEACONDB_USER_AGENT get() = BeaconDbCodec.BEACONDB_USER_AGENT

    private fun buildBeaconDbCellPayload(cell: CellEvidence): JSONObject? =
        BeaconDbCodec.buildCellPayload(cell)

    private fun parseBeaconDbResponse(httpCode: Int, body: String): TowerLookupOutcome =
        BeaconDbCodec.parseResponse(httpCode, body)
}
