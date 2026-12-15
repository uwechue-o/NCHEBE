package org.nchebe.app

import org.nchebe.app.data.MultipartQr
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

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

    @Test fun shortAndEmptyMessagesUseOneFrame() {
        for (msg in listOf("", "x", "y".repeat(MultipartQr.FRAME_CHARS))) {
            val frames = MultipartQr.split(msg)
            assertEquals(1, frames.size)
            assertEquals(msg, MultipartQr.Assembler().add(frames[0]))
        }
        assertEquals(2, MultipartQr.split("z".repeat(MultipartQr.FRAME_CHARS + 1)).size)
    }

    @Test fun progressCountsDistinctFrames() {
        val frames = MultipartQr.split("p".repeat(3500))
        val a = MultipartQr.Assembler()
        a.add(frames[2]); a.add(frames[2]); a.add(frames[0])
        assertEquals(2 to 4, a.progress)
    }

    @Test fun aCorruptedFrameIsCaughtWhenTheMessageIsReassembled() {
        val frames = MultipartQr.split("q".repeat(2500)).toMutableList()
        frames[1] = frames[1].dropLast(1) + "Q"
        val a = MultipartQr.Assembler()
        a.add(frames[0]); a.add(frames[1])
        val e = assertFailsWith<IllegalArgumentException> { a.add(frames[2]) }
        assertTrue("corrupt" in e.message!!)
    }

    @Test fun malformedFramesAreRefused() {
        for (bad in listOf("hello", "NQR1:", "NQR1:1/2", "NQR1:0/2:abcdef:x", "NQR1:3/2:abcdef:x", "NQR1:1/501:abcdef:x")) {
            assertFailsWith<IllegalArgumentException>(bad) { MultipartQr.Assembler().add(bad) }
        }
    }
}
