package com.uzylabs.sentinelshield.prosec

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import com.uzylabs.sentinelshield.prosec.model.BleDeviceItem
import com.uzylabs.sentinelshield.prosec.model.BleEvidence
import com.uzylabs.sentinelshield.prosec.model.CellEntity
import com.uzylabs.sentinelshield.prosec.model.CellEvidence
import com.uzylabs.sentinelshield.prosec.model.CellularSnapshot
import com.uzylabs.sentinelshield.prosec.model.EvidenceStatus
import com.uzylabs.sentinelshield.prosec.model.GpsEvidence
import com.uzylabs.sentinelshield.prosec.model.LocationVerificationStatus
import com.uzylabs.sentinelshield.prosec.model.NetworkEvidence
import com.uzylabs.sentinelshield.prosec.model.OpenCellIdConfig
import com.uzylabs.sentinelshield.prosec.model.SentinelSystemState
import com.uzylabs.sentinelshield.prosec.model.TowerLocationConfidence
import com.uzylabs.sentinelshield.prosec.model.VpnEvidence
import com.uzylabs.sentinelshield.prosec.model.WifiEvidence
import com.uzylabs.sentinelshield.prosec.telemetry.CellTowerResolver
import com.uzylabs.sentinelshield.prosec.telemetry.OfflineCarrierAndBandCatalog
import com.uzylabs.sentinelshield.prosec.telemetry.OfflineOuiAndTrackerCatalog
import com.uzylabs.sentinelshield.prosec.telemetry.RfDeviceClass
import com.uzylabs.sentinelshield.prosec.ui.screens.RadarScreen
import com.uzylabs.sentinelshield.prosec.ui.screens.buildRadarObservations
import com.uzylabs.sentinelshield.prosec.ui.theme.MyApplicationTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h915dp-xxhdpi")
class OfflineCatalogsAndBeaconDbTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun carrierCatalog_resolvesCroatianRegionalAndTestMccs() {
        assertEquals("HT HR", OfflineCarrierAndBandCatalog.resolveCarrierName("219", "01"))
        assertEquals("Telemach HR", OfflineCarrierAndBandCatalog.resolveCarrierName("219", "2"))
        assertEquals("A1 HR", OfflineCarrierAndBandCatalog.resolveCarrierName("219", "10"))
        assertEquals("Telekom SI", OfflineCarrierAndBandCatalog.resolveCarrierName("293", "41"))
        assertTrue(OfflineCarrierAndBandCatalog.resolveCarrierName("001", "01").startsWith("TEST/RESERVED"))
    }

    @Test
    fun encryptionProfile_honestlyFlagsLegacyAndNullCiphers() {
        val lte = OfflineCarrierAndBandCatalog.describeEncryptionProfile("LTE", null, true, "219")
        assertFalse(lte.isWeakOrUnencrypted)
        assertTrue(lte.isEstimated)
        assertTrue(lte.label.contains("EEA2"))

        val gsm = OfflineCarrierAndBandCatalog.describeEncryptionProfile("GSM", null, true, "219")
        assertTrue(gsm.isWeakOrUnencrypted)
        assertTrue(gsm.label.contains("A5/1"))

        val nullCipher = OfflineCarrierAndBandCatalog.describeEncryptionProfile("LTE", "A5/0", false, "219")
        assertTrue(nullCipher.isWeakOrUnencrypted)
        assertTrue(nullCipher.label.contains("UNENCRYPTED"))
    }

    @Test
    fun ouiAndTrackerCatalog_classifiesTrackersPhonesAndSuspiciousHardware() {
        assertEquals("Apple", OfflineOuiAndTrackerCatalog.resolveOuiVendor("F0:18:98:AA:BB:CC"))
        assertTrue(OfflineOuiAndTrackerCatalog.isLocallyAdministeredMac("DA:12:34:56:78:90"))
        assertFalse(OfflineOuiAndTrackerCatalog.isLocallyAdministeredMac("F0:18:98:AA:BB:CC"))

        val airTag = BleDeviceItem(
            name = null,
            address = "DA:11:22:33:44:55",
            rssi = -58,
            bondState = "NONE",
            type = "LE",
            timestampMs = 1000L,
            deviceCategory = "TRACKER_FINDMY",
            beaconProtocol = "Apple FindMy"
        )
        val tagClass = OfflineOuiAndTrackerCatalog.classifyBleDevice(airTag)
        assertEquals(RfDeviceClass.BLE_TRACKER, tagClass.deviceClass)
        assertTrue(tagClass.isTrackerOrSuspicious)
        assertNotNull(tagClass.warning)

        val flipper = BleDeviceItem(
            name = "Flipper Zero",
            address = "80:E1:26:01:02:03",
            rssi = -64,
            bondState = "NONE",
            type = "LE",
            timestampMs = 1000L,
            deviceCategory = "NAMED_PERIPHERAL"
        )
        val flipperClass = OfflineOuiAndTrackerCatalog.classifyBleDevice(flipper)
        assertEquals(RfDeviceClass.SUSPICIOUS_TOOL, flipperClass.deviceClass)
        assertTrue(flipperClass.isTrackerOrSuspicious)

        val phone = BleDeviceItem(
            name = "Galaxy S24 Ultra",
            address = "5C:0A:5B:12:34:56",
            rssi = -70,
            bondState = "NONE",
            type = "LE",
            timestampMs = 1000L,
            deviceCategory = "NAMED_PERIPHERAL"
        )
        val phoneClass = OfflineOuiAndTrackerCatalog.classifyBleDevice(phone)
        assertEquals(RfDeviceClass.NEARBY_PHONE, phoneClass.deviceClass)
        assertFalse(phoneClass.isTrackerOrSuspicious)
    }

    @Test
    fun beaconDbCodec_disablesIpFallbackAndRejectsIpfResponses() {
        val cell = CellEvidence(
            technology = "LTE",
            registered = true,
            mcc = "219",
            mnc = "10",
            areaCode = 1234,
            cellId = 567890L,
            pci = 12,
            signalDbm = -95,
            signalLevel = 2
        )
        val payload = CellTowerResolver.BeaconDbCodec.buildCellPayload(cell)
        assertNotNull(payload)
        assertFalse(payload!!.getBoolean("considerIp"))
        assertEquals("lte", payload.getJSONArray("cellTowers").getJSONObject(0).getString("radioType"))
        assertEquals(219, payload.getJSONArray("cellTowers").getJSONObject(0).getInt("mobileCountryCode"))

        val ipfRejected = CellTowerResolver.BeaconDbCodec.parseResponse(
            httpCode = 200,
            body = """{"location":{"lat":45.8,"lng":15.9},"accuracy":20000,"fallback":"ipf"}"""
        )
        assertNull(ipfRejected.coordinates)
        assertEquals(TowerLocationConfidence.UNKNOWN_LOCATION, ipfRejected.confidence)
        assertTrue(ipfRejected.statusDetail.contains("REJECTED_FALLBACK"))

        val validTower = CellTowerResolver.BeaconDbCodec.parseResponse(
            httpCode = 200,
            body = """{"location":{"lat":45.23976,"lng":13.62073},"accuracy":650.0}"""
        )
        val validCoords = validTower.coordinates
        assertNotNull(validCoords)
        assertEquals(45.23976, validCoords!!.latitude, 0.0001)
        assertEquals(TowerLocationConfidence.VERIFIED_DATABASE_LOCATION, validTower.confidence)
        assertEquals("BeaconDB API", validCoords.source)
    }

    @Test
    fun radarScreen_rendersScreenshotAlignedModeBarKpisAndBeaconDbPrompt() {
        val nowTs = "2026-12-31T10:00:00Z"
        val unlocatedA1Cell = CellEntity(
            id = "219_10_100_288",
            technology = "LTE",
            registered = true,
            mcc = "219",
            mnc = "10",
            areaCode = 100,
            cellId = 288L,
            pci = 288,
            channelNumber = 3600,
            signalDbm = -114,
            isCipheringEncrypted = true,
            locationVerificationStatus = LocationVerificationStatus.UNVERIFIED_UNKNOWN,
            lastObservationTimestamp = nowTs,
            confidenceLabel = "UNLOCATED",
            provenance = "live_cellular_snapshot"
        )
        val nearbyPhone = BleDeviceItem(
            name = "iPhone 16 Pro",
            address = "F0:18:98:AA:BB:CC",
            rssi = -62,
            bondState = "NONE",
            type = "LE",
            timestampMs = 1000L,
            deviceCategory = "APPLE_BLE",
            beaconProtocol = "Apple Proximity Pairing"
        )
        val smartTag = BleDeviceItem(
            name = null,
            address = "CA:00:11:22:33:44",
            rssi = -59,
            bondState = "NONE",
            type = "LE",
            timestampMs = 1000L,
            deviceCategory = "TRACKER_SMARTTAG",
            beaconProtocol = "Samsung SmartTag"
        )
        val state = SentinelSystemState(
            cellular = CellularSnapshot(
                capturedAt = nowTs,
                status = EvidenceStatus.ACTIVE,
                provenance = "test",
                freshnessMs = 0L
            ),
            cellEntities = listOf(unlocatedA1Cell),
            ble = BleEvidence(
                capturedAt = nowTs,
                status = EvidenceStatus.ACTIVE,
                provenance = "test",
                freshnessMs = 0L,
                devices = listOf(nearbyPhone, smartTag)
            ),
            wifi = WifiEvidence(
                capturedAt = nowTs,
                status = EvidenceStatus.ACTIVE,
                provenance = "test",
                freshnessMs = 0L
            ),
            gps = GpsEvidence(
                capturedAt = nowTs,
                status = EvidenceStatus.ACTIVE,
                provenance = "test",
                freshnessMs = 0L,
                latitude = 45.23976,
                longitude = 13.62073,
                accuracyMeters = 3f
            ),
            network = NetworkEvidence(
                capturedAt = nowTs,
                status = EvidenceStatus.ACTIVE,
                provenance = "test",
                freshnessMs = 0L,
                isConnected = true
            ),
            vpn = VpnEvidence(
                capturedAt = nowTs,
                status = EvidenceStatus.ACTIVE,
                provenance = "test",
                freshnessMs = 0L,
                isVpnActive = false
            )
        )

        val observations = buildRadarObservations(
            cellEntities = state.cellEntities,
            wifi = state.wifi,
            ble = state.ble,
            gps = state.gps
        )
        assertTrue(observations.any { it.label == "4G LTE • A1 HR" && it.details.contains("Band 8 (900 MHz)") })
        assertTrue(observations.any { it.category == "PHONE" })
        assertTrue(observations.any { it.deviceClass == RfDeviceClass.BLE_TRACKER })

        var beaconDbToggled = false
        var selectedFilter = "ALL"

        composeRule.setContent {
            MyApplicationTheme {
                RadarScreen(
                    state = state,
                    selectedCellEntity = null,
                    selectedObservation = null,
                    activeFilter = selectedFilter,
                    onSelectCellEntity = {},
                    onSelectObservation = {},
                    onSetFilter = { selectedFilter = it },
                    onNavigateToMap = {},
                    onRefresh = {},
                    openCellIdConfig = OpenCellIdConfig(
                        externalLookupConsentEnabled = false,
                        beaconDbEnabled = false
                    ),
                    onToggleBeaconDb = { beaconDbToggled = it }
                )
            }
        }

        composeRule.onNodeWithTag("radar_mode_switcher_bar").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_mode_scan_button").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_mode_map_button").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_mode_imsi_button").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_host_gps_label").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_signals_acquired_badge").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_kpi_towers").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_kpi_phones").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_kpi_rf_ble").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_kpi_stingray_risk").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_filter_all").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_filter_cellular").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_filter_phones").assertExists()
        composeRule.onNodeWithTag("radar_beacondb_prompt_banner").assertIsDisplayed()
        composeRule.onNodeWithTag("radar_enable_beacondb_button").performClick()
        assertTrue(beaconDbToggled)
    }
}
