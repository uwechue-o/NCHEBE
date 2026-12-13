package org.nchebe.lab

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class QuantumLabTest {
    @Test fun suiteRunsAndReportsExpectedSizes() {
        var lastStep = 0
        val r = QuantumLab.run(iterations = 3, throughputBytes = 256 * 1024) { s, _ -> lastStep = s }
        assertEquals(9, lastStep)
        assertEquals(1216, r.sizes["xwing.public_key"])
        assertEquals(1120, r.sizes["xwing.ciphertext"])
        assertEquals(1952, r.sizes["mldsa65.public_key"])
        assertEquals(3309, r.sizes["mldsa65.signature"])
        assertTrue(r.timings.all { it.medianMicros > 0 })
        assertTrue(r.toCsv().lines().first() == "metric,unit,value")
    }
}
