package com.uzylabs.sentinelshield.prosec.telemetry

import com.uzylabs.sentinelshield.prosec.model.BleDeviceItem
import com.uzylabs.sentinelshield.prosec.model.WifiScanItem
import java.util.Locale

enum class RfDeviceClass(val displayLabel: String) {
    CELL_TOWER("BAZNA STANICA"),
    NEARBY_PHONE("MOBITEL"),
    BLE_TRACKER("BLE TRACKER"),
    BLE_PERIPHERAL("RF & BLE"),
    WIFI_AP("WI-FI AP"),
    SUSPICIOUS_TOOL("SUMNJIVI RF ALAT")
}

data class BleClassificationResult(
    val deviceClass: RfDeviceClass,
    val vendor: String,
    val label: String,
    val warning: String? = null,
    val isTrackerOrSuspicious: Boolean = false
)

/**
 * Pure offline, zero-dependency IEEE OUI vendor lookup and BLE/Wi-Fi anti-spyware
 * classifier for detecting trackers (AirTag/FindMy, SmartTag, Tile, Chipolo, FMDN),
 * nearby phones, suspicious offensive RF hardware, and router vendors.
 */
object OfflineOuiAndTrackerCatalog {

    // Compact offline IEEE OUI prefixes (first 3 octets uppercase colon-separated)
    private val OUI_VENDORS: Map<String, String> = mapOf(
        // Apple
        "00:1B:63" to "Apple", "28:CF:E9" to "Apple", "3C:15:C2" to "Apple",
        "60:F8:1D" to "Apple", "A4:5E:60" to "Apple", "BC:52:B7" to "Apple",
        "D0:25:98" to "Apple", "F0:18:98" to "Apple", "F4:5C:89" to "Apple",
        // Samsung
        "00:16:32" to "Samsung", "10:1D:C0" to "Samsung", "34:AA:8B" to "Samsung",
        "5C:0A:5B" to "Samsung", "8C:77:12" to "Samsung", "BC:20:A4" to "Samsung",
        "D0:66:7B" to "Samsung", "E4:40:E2" to "Samsung",
        // Google
        "3C:5A:B4" to "Google", "54:60:09" to "Google", "94:EB:2C" to "Google",
        "D8:6C:63" to "Google", "F4:F5:D8" to "Google",
        // Xiaomi
        "0C:1D:AF" to "Xiaomi", "28:6C:07" to "Xiaomi", "64:09:80" to "Xiaomi",
        "78:11:DC" to "Xiaomi", "98:FA:E3" to "Xiaomi", "F8:A4:5F" to "Xiaomi",
        // Huawei
        "00:E0:FC" to "Huawei", "28:31:52" to "Huawei", "48:46:FB" to "Huawei",
        "70:72:3C" to "Huawei", "CC:A2:23" to "Huawei",
        // OnePlus / Motorola / Nokia / Sony
        "94:65:2D" to "OnePlus", "C0:EE:FB" to "OnePlus",
        "E4:90:7E" to "Motorola", "F8:CF:C5" to "Motorola",
        "00:19:4F" to "Nokia", "00:1A:89" to "Nokia",
        "00:1A:80" to "Sony", "30:39:26" to "Sony",
        // Routers & Network Infrastructure
        "00:0C:E7" to "MediaTek", "00:1D:AA" to "DrayTek",
        "14:CC:20" to "TP-Link", "50:C7:BF" to "TP-Link", "98:DA:C4" to "TP-Link",
        "C0:06:C3" to "TP-Link", "E8:48:B8" to "TP-Link",
        "18:E8:29" to "Ubiquiti", "74:83:C2" to "Ubiquiti", "F0:9F:C2" to "Ubiquiti",
        "48:8F:5A" to "MikroTik", "64:D1:54" to "MikroTik", "CC:2D:E0" to "MikroTik",
        "00:04:0E" to "AVM FRITZ!", "34:31:C4" to "AVM FRITZ!", "CC:CE:1E" to "AVM FRITZ!",
        "00:1A:A1" to "Cisco", "F4:CF:E2" to "Cisco",
        "04:D4:C4" to "ASUS", "2C:4D:54" to "ASUS", "B0:6E:BF" to "ASUS",
        "00:14:6C" to "Netgear", "A0:40:A0" to "Netgear",
        // Trackers & IoT / Dev boards
        "E4:21:8D" to "Tile", "C8:B2:9B" to "Tile",
        "24:0A:C4" to "Espressif ESP", "30:AE:A4" to "Espressif ESP", "7C:9E:BD" to "Espressif ESP",
        "B8:27:EB" to "Raspberry Pi", "DC:A6:32" to "Raspberry Pi", "E4:5F:01" to "Raspberry Pi",
        "80:E1:26" to "Flipper Devices", "80:E1:27" to "Flipper Devices",
        "00:13:37" to "Hak5/Lab",
        "00:1A:7D" to "Intel", "3C:F8:62" to "Intel", "A4:4C:C8" to "Intel"
    )

    private val SUSPICIOUS_NAME_KEYWORDS = listOf(
        "flipper", "hak5", "pineapple", "proxmark", "pwnagotchi", "bruce",
        "marauder", "ble spam", "deauth", "sniffer", "spygadget", "hidden cam",
        "tracki", "airtag"
    )

    private val PHONE_NAME_KEYWORDS = listOf(
        "iphone", "galaxy s", "galaxy a", "galaxy z", "galaxy note", "pixel ",
        "xiaomi", "redmi", "poco", "oneplus", "huawei", "honor", "moto g", "xperia",
        "android", "phone", "mobitel"
    )

    fun resolveOuiVendor(macAddress: String?): String {
        val clean = macAddress?.trim()?.uppercase(Locale.US)?.replace("-", ":") ?: return "Unknown"
        if (clean.length < 8) return "Unknown"
        val prefix = clean.substring(0, 8)
        OUI_VENDORS[prefix]?.let { return it }
        return if (isLocallyAdministeredMac(clean)) "Randomized MAC" else "Unknown OUI"
    }

    fun isLocallyAdministeredMac(macAddress: String?): Boolean {
        val clean = macAddress?.trim()?.uppercase(Locale.US)?.replace("-", ":") ?: return false
        if (clean.length < 2) return false
        val firstOctet = clean.substring(0, 2).toIntOrNull(16) ?: return false
        // Bit 1 (0x02) set => locally administered / randomized privacy address
        return (firstOctet and 0x02) != 0
    }

    fun classifyBleDevice(device: BleDeviceItem): BleClassificationResult {
        val nameLower = device.name?.trim()?.lowercase(Locale.US).orEmpty()
        val categoryUpper = device.deviceCategory.uppercase(Locale.US)
        val protocolUpper = device.beaconProtocol?.uppercase(Locale.US).orEmpty()
        val vendor = resolveOuiVendor(device.address)
        val uuidJoined = device.serviceUuids.joinToString(",").uppercase(Locale.US)

        // 1. Offensive / suspicious RF hardware (Flipper Zero, Pineapple, Marauder, etc.)
        if (vendor == "Flipper Devices" ||
            vendor == "Hak5/Lab" ||
            SUSPICIOUS_NAME_KEYWORDS.any { nameLower.contains(it) && it != "airtag" }
        ) {
            return BleClassificationResult(
                deviceClass = RfDeviceClass.SUSPICIOUS_TOOL,
                vendor = vendor,
                label = device.name?.takeIf { it.isNotBlank() } ?: "Suspicious RF Device ($vendor)",
                warning = "Sumnjiv ofenzivni/RF alat u blizini (${device.name ?: vendor}).",
                isTrackerOrSuspicious = true
            )
        }

        // 2. Stalking / item trackers (AirTag/FindMy, SmartTag, Tile, Chipolo, Pebblebee, FMDN)
        val isTracker = categoryUpper.startsWith("TRACKER_") ||
            protocolUpper.contains("FINDMY") ||
            protocolUpper.contains("SMARTTAG") ||
            protocolUpper.contains("TILE") ||
            uuidJoined.contains("FD5A") ||
            uuidJoined.contains("FEED") ||
            nameLower.contains("airtag") ||
            nameLower.contains("smarttag") ||
            nameLower.contains("chipolo") ||
            nameLower.contains("pebblebee") ||
            nameLower.contains("tile")

        if (isTracker) {
            val trackerName = when {
                protocolUpper.contains("FINDMY") || nameLower.contains("airtag") -> "Apple AirTag / FindMy"
                protocolUpper.contains("SMARTTAG") || nameLower.contains("smarttag") -> "Samsung SmartTag"
                protocolUpper.contains("TILE") || nameLower.contains("tile") -> "Tile Tracker"
                nameLower.contains("chipolo") -> "Chipolo Tracker"
                nameLower.contains("pebblebee") -> "Pebblebee Tracker"
                else -> device.beaconProtocol ?: "BLE Tracker"
            }
            val proximityWarning = when {
                (device.rssi ?: -120) >= -65 -> "Vrlo blizak BLE tracker (${device.rssi} dBm) — mogući nadzor!"
                else -> "Detektiran BLE tracker ($trackerName) u dometu."
            }
            return BleClassificationResult(
                deviceClass = RfDeviceClass.BLE_TRACKER,
                vendor = if (trackerName.startsWith("Apple")) "Apple" else if (trackerName.startsWith("Samsung")) "Samsung" else vendor,
                label = device.name?.takeIf { it.isNotBlank() } ?: trackerName,
                warning = proximityWarning,
                isTrackerOrSuspicious = true
            )
        }

        // 3. Nearby Phones (Apple Continuity/Nearby, Google Fast Pair/Nearby, Phone names)
        val isApplePhoneSignal = categoryUpper == "APPLE_BLE" ||
            protocolUpper.contains("CONTINUITY") ||
            protocolUpper.contains("NEARBY ACTION") ||
            vendor == "Apple"
        val isGooglePhoneSignal = categoryUpper == "GOOGLE_FAST_PAIR" ||
            protocolUpper.contains("NEARBY") ||
            uuidJoined.contains("FE2C") ||
            uuidJoined.contains("FE9F")
        val isNamedPhone = PHONE_NAME_KEYWORDS.any { nameLower.contains(it) }

        if (isNamedPhone || isApplePhoneSignal || isGooglePhoneSignal) {
            val displayLabel = device.name?.takeIf { it.isNotBlank() }
                ?: when {
                    isApplePhoneSignal -> "Apple / iOS uređaj"
                    isGooglePhoneSignal -> "Android / Fast Pair uređaj"
                    else -> "Mobitel ($vendor)"
                }
            return BleClassificationResult(
                deviceClass = RfDeviceClass.NEARBY_PHONE,
                vendor = vendor,
                label = displayLabel,
                warning = null,
                isTrackerOrSuspicious = false
            )
        }

        // 4. Generic BLE peripheral
        return BleClassificationResult(
            deviceClass = RfDeviceClass.BLE_PERIPHERAL,
            vendor = vendor,
            label = device.name?.takeIf { it.isNotBlank() }
                ?: device.beaconProtocol?.takeIf { it.isNotBlank() }
                ?: "BLE ${device.address.takeLast(5)}",
            warning = null,
            isTrackerOrSuspicious = false
        )
    }

    fun classifyWifiApWarning(ap: WifiScanItem): String? {
        val ssidLower = ap.ssid.lowercase(Locale.US)
        val capUpper = ap.capabilities.uppercase(Locale.US)
        val isOpen = !capUpper.contains("WPA") && !capUpper.contains("WEP") && !capUpper.contains("SAE")
        return when {
            ssidLower.contains("pineapple") || ssidLower.contains("pwn") || ssidLower.contains("deauth") ->
                "Sumnjiv SSID (${ap.ssid}) — mogući rogue AP."
            capUpper.contains("WEP") ->
                "Slaba WEP enkripcija — nesigurna mreža."
            isOpen && ap.rssi >= -65 ->
                "Otvorena Wi-Fi mreža jakog signala (${ap.rssi} dBm) — rizik presretanja."
            else -> null
        }
    }
}
