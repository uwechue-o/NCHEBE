package org.nchebe.app

import org.nchebe.app.data.MultipartQr
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class MultipartQrTest {
    @Test fun framesReassembleInAnyOrderWithDuplicates() {
        val msg = "nchebe-member1:" + "x".repeat(5500)
        val frames = MultipartQr.split(msg)
        assertEquals(6, frames.size)
        val a = MultipartQr.Assembler()
        var out: String? = null
        for (f in frames.reversed() + frames.first()) out = a.add(f) ?: out
        assertEquals(msg, out)
    }

    @Test fun incompleteReturnsNullAndForeignFramesAreRefused() {
        val a = MultipartQr.Assembler()
        val f1 = MultipartQr.split("a".repeat(2500))
        assertNull(a.add(f1[0]))
        assertFailsWith<IllegalArgumentException> { a.add(MultipartQr.split("b".repeat(2500))[1]) }
    }
}
