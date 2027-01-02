package com.uzylabs.sentinelshield.prosec.telemetry

import com.uzylabs.sentinelshield.prosec.model.CellEntity
import java.util.Locale

data class EncryptionProfile(
    val label: String,
    val isWeakOrUnencrypted: Boolean,
    val isEstimated: Boolean,
    val summary: String
)

/**
 * Pure offline, zero-dependency catalog for MCC/MNC mobile network operators,
 * radio band descriptions, and honest air-interface encryption profiles.
 * Focuses on Croatia (219), neighboring EU/Balkans, and major global carriers.
 */
object OfflineCarrierAndBandCatalog {

    private val TEST_MCCS = setOf("000", "001", "999")

    private val MCC_MNC_CARRIERS: Map<String, String> = mapOf(
        // Croatia (219)
        "219-01" to "HT HR",
        "219-1" to "HT HR",
        "219-02" to "Telemach HR",
        "219-2" to "Telemach HR",
        "219-10" to "A1 HR",
        "219-12" to "Telemach HR (Tele2)",
        // Slovenia (293)
        "293-40" to "A1 SI",
        "293-41" to "Telekom SI",
        "293-64" to "T-2 SI",
        "293-70" to "Telemach SI",
        // Bosnia & Herzegovina (218)
        "218-03" to "HT Eronet",
        "218-3" to "HT Eronet",
        "218-05" to "m:tel BA",
        "218-5" to "m:tel BA",
        "218-90" to "BH Telecom",
        // Serbia (220)
        "220-01" to "Yettel RS",
        "220-1" to "Yettel RS",
        "220-03" to "mts RS",
        "220-3" to "mts RS",
        "220-05" to "A1 RS",
        "220-5" to "A1 RS",
        // Montenegro (297)
        "297-01" to "Telekom ME",
        "297-1" to "Telekom ME",
        "297-02" to "One ME",
        "297-2" to "One ME",
        "297-03" to "m:tel ME",
        "297-3" to "m:tel ME",
        // Austria (232)
        "232-01" to "A1 AT",
        "232-03" to "Magenta AT",
        "232-05" to "Drei AT",
        "232-10" to "Drei AT",
        // Italy (222)
        "222-01" to "TIM IT",
        "222-10" to "Vodafone IT",
        "222-50" to "Iliad IT",
        "222-88" to "WINDTRE IT",
        // Hungary (216)
        "216-01" to "Yettel HU",
        "216-30" to "Telekom HU",
        "216-70" to "One HU",
        // Germany (262)
        "262-01" to "Telekom DE",
        "262-02" to "Vodafone DE",
        "262-03" to "O2 DE",
        "262-23" to "1&1 DE",
        // France (208)
        "208-01" to "Orange FR",
        "208-10" to "SFR FR",
        "208-15" to "Free FR",
        "208-20" to "Bouygues FR",
        // Switzerland (228)
        "228-01" to "Swisscom CH",
        "228-02" to "Sunrise CH",
        "228-03" to "Salt CH",
        // UK (234)
        "234-10" to "O2 UK",
        "234-15" to "Vodafone UK",
        "234-20" to "Three UK",
        "234-30" to "EE UK",
        // USA (310/311)
        "310-120" to "T-Mobile US",
        "310-260" to "T-Mobile US",
        "310-410" to "AT&T US",
        "311-480" to "Verizon US",
        // Spain (214)
        "214-01" to "Vodafone ES",
        "214-03" to "Orange ES",
        "214-07" to "Movistar ES",
        // Poland (260)
        "260-01" to "Plus PL",
        "260-02" to "T-Mobile PL",
        "260-03" to "Orange PL",
        "260-06" to "Play PL",
        // Czechia (230)
        "230-01" to "T-Mobile CZ",
        "230-02" to "O2 CZ",
        "230-03" to "Vodafone CZ",
        // Slovakia (231)
        "231-01" to "Orange SK",
        "231-02" to "Telekom SK",
        "231-06" to "O2 SK",
        // Netherlands (204)
        "204-04" to "Vodafone NL",
        "204-08" to "KPN NL",
        "204-16" to "Odido NL",
        // North Macedonia (294)
        "294-01" to "Telekom MK",
        "294-03" to "A1 MK",
        // Albania (276)
        "276-01" to "One AL",
        "276-02" to "Vodafone AL"
    )

    private val MCC_COUNTRIES: Map<String, String> = mapOf(
        "219" to "HR",
        "293" to "SI",
        "218" to "BA",
        "220" to "RS",
        "297" to "ME",
        "232" to "AT",
        "222" to "IT",
        "216" to "HU",
        "262" to "DE",
        "208" to "FR",
        "228" to "CH",
        "234" to "UK",
        "310" to "US",
        "311" to "US",
        "214" to "ES",
        "260" to "PL",
        "230" to "CZ",
        "231" to "SK",
        "204" to "NL",
        "294" to "MK",
        "276" to "AL"
    )

    fun resolveCarrierName(
        mcc: String?,
        mnc: String?,
        fallbackOperator: String? = null
    ): String {
        val cleanMcc = mcc?.trim()?.takeIf { it.isNotEmpty() }
        val cleanMnc = mnc?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanMcc != null && cleanMcc in TEST_MCCS) {
            return "TEST/RESERVED ($cleanMcc-${cleanMnc ?: "?"})"
        }
        if (cleanMcc != null && cleanMnc != null) {
            val paddedMnc = cleanMnc.padStart(2, '0')
            MCC_MNC_CARRIERS["$cleanMcc-$cleanMnc"]?.let { return it }
            MCC_MNC_CARRIERS["$cleanMcc-$paddedMnc"]?.let { return it }
            MCC_MNC_CARRIERS["$cleanMcc-${cleanMnc.trimStart('0').ifEmpty { "0" }}"]?.let { return it }
        }
        val cleanFallback = fallbackOperator?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanFallback != null) return cleanFallback
        if (cleanMcc != null && cleanMnc != null) {
            val country = MCC_COUNTRIES[cleanMcc]
            return if (country != null) "Carrier $country ($cleanMcc-$cleanMnc)" else "Carrier $cleanMcc-$cleanMnc"
        }
        return "Carrier Network"
    }

    fun formatTechnologyLabel(technology: String): String = when (technology.uppercase(Locale.US)) {
        "NR", "5G" -> "5G NR"
        "LTE", "4G" -> "4G LTE"
        "WCDMA", "UMTS", "3G" -> "3G UMTS"
        "GSM", "2G" -> "2G GSM"
        "CDMA" -> "2G CDMA"
        else -> technology.uppercase(Locale.US).ifBlank { "CELL" }
    }

    fun formatBandLabel(technology: String, channelNumber: Int?): String {
        if (channelNumber == null || channelNumber <= 0) return "Band N/A"
        val raw = getBandDescription(technology, channelNumber)
        return raw
            .replace("Band 20 (800 MHz DD)", "Band 20 (800 MHz EU)")
            .replace("Band 28 (700 MHz APT)", "Band 28 (700 MHz)")
    }

    /**
     * Derives an honest encryption profile. Android without root does not expose raw baseband
     * ciphering indicators (e.g. exact EEA1 vs EEA2 or A5/0 vs A5/1 negotiation) on most devices,
     * so when no explicit cipheringAlgorithm is reported by the modem, the label reflects the
     * standard baseline posture for that radio generation and flags legacy 2G/downgrade risks.
     */
    fun describeEncryptionProfile(
        technology: String,
        cipheringAlgorithm: String?,
        isCipheringEncrypted: Boolean,
        mcc: String? = null
    ): EncryptionProfile {
        val cleanMcc = mcc?.trim()
        val explicit = cipheringAlgorithm?.trim()?.uppercase(Locale.US)?.takeIf { it.isNotEmpty() }
        val isNullCipher = !isCipheringEncrypted || explicit in setOf("A5/0", "NULL", "NONE", "UNENCRYPTED", "EEA0", "NEA0")

        if (isNullCipher) {
            return EncryptionProfile(
                label = "${explicit ?: "A5/0"} UNENCRYPTED • RIZIK",
                isWeakOrUnencrypted = true,
                isEstimated = explicit == null,
                summary = "Null ili nešifrirana zračna veza — potencijalni IMSI-catcher / presretanje."
            )
        }
        if (cleanMcc != null && cleanMcc in TEST_MCCS) {
            return EncryptionProfile(
                label = "TEST MCC $cleanMcc • SUMNJIVO",
                isWeakOrUnencrypted = true,
                isEstimated = true,
                summary = "Rezervirani testni MCC kod u aktivnom broadcastu."
            )
        }
        if (explicit != null) {
            val weak = explicit.contains("A5/0") || explicit.contains("A5/1") || explicit.contains("A5/2")
            return EncryptionProfile(
                label = if (weak) "$explicit WEAK • RIZIK" else "$explicit ENCRYPTED",
                isWeakOrUnencrypted = weak,
                isEstimated = false,
                summary = if (weak) "Slaba šifra prijavljena od modema." else "Aktivna enkripcija prijavljena od modema."
            )
        }

        return when (technology.uppercase(Locale.US)) {
            "NR", "5G" -> EncryptionProfile(
                label = "NEA2 (AES-128/256) • SUCI",
                isWeakOrUnencrypted = false,
                isEstimated = true,
                summary = "Standardni 5G NR profil (procjena; Android bez roota ne čita baseband ključ)."
            )
            "LTE", "4G" -> EncryptionProfile(
                label = "EEA2 (AES-128) ENCRYPTED",
                isWeakOrUnencrypted = false,
                isEstimated = true,
                summary = "Standardni 4G LTE profil (procjena; Android bez roota ne čita baseband ključ)."
            )
            "WCDMA", "UMTS", "3G" -> EncryptionProfile(
                label = "UEA1/UEA2 (3G LEGACY)",
                isWeakOrUnencrypted = false,
                isEstimated = true,
                summary = "3G profil — provjeriti postoji li neželjeni downgrade s 4G/5G."
            )
            "GSM", "CDMA", "2G" -> EncryptionProfile(
                label = "A5/1 WEAK • DOWNGRADE RIZIK",
                isWeakOrUnencrypted = true,
                isEstimated = true,
                summary = "2G mreža nema uzajamnu autentifikaciju tornja i osjetljiva je na IMSI-catcher."
            )
            else -> EncryptionProfile(
                label = "UNKNOWN CIPHER PROFILE",
                isWeakOrUnencrypted = false,
                isEstimated = true,
                summary = "Modem nije prijavio tehnologiju ili indikator enkripcije."
            )
        }
    }

    fun formatCellSectorSummary(cell: CellEntity): String {
        val sectorId = cell.pci ?: cell.cellId?.let { (it and 0xFF).toInt() }
        val sectorPart = sectorId?.let { "Sector #$it" } ?: "Sector #?"
        val bandPart = formatBandLabel(cell.technology, cell.channelNumber)
        val enc = describeEncryptionProfile(
            technology = cell.technology,
            cipheringAlgorithm = cell.cipheringAlgorithm,
            isCipheringEncrypted = cell.isCipheringEncrypted,
            mcc = cell.mcc
        )
        return "$sectorPart • $bandPart • Enkripcija: ${enc.label}"
    }

    /**
     * Conservative free-space/log-distance RF range estimate strictly marked as EST.
     * Never used to fabricate latitude/longitude coordinates.
     */
    fun estimateDistanceMetersFromRssi(
        rssiDbm: Int?,
        txPowerAt1mDbm: Int = -59,
        pathLossExponent: Double = 2.6
    ): Int? {
        if (rssiDbm == null || rssiDbm >= 0 || rssiDbm < -140) return null
        val exponent = (txPowerAt1mDbm - rssiDbm) / (10.0 * pathLossExponent)
        val meters = Math.pow(10.0, exponent)
        return if (meters.isFinite()) meters.coerceIn(0.5, 5000.0).toInt() else null
    }
}
