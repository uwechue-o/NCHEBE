package org.nchebe.app

import org.nchebe.app.data.Exchange
import org.nchebe.app.data.MultipartQr
import org.nchebe.governance.Member
import org.nchebe.governance.Roster
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** The text forms that travel between phones as QR codes or pasted text. */
class ExchangeTest {
    private val ana = TestPerson("Ana")

    @Test fun aRosterChangeSurvivesTextEncoding() {
        val g = ana.genesis()
        val back = Exchange.decodeChange(Exchange.encodeChange(g))
        assertContentEquals(g.encode(), back.encode())
    }

    @Test fun pastedTextWithSurroundingWhitespaceIsAccepted() {
        val text = "\n  " + Exchange.encodeChange(ana.genesis()) + "  \n"
        Exchange.decodeChange(text)
    }

    @Test fun historySurvivesTextAndByteEncodingAndStillReplays() {
        val h = listOf(ana.genesis())
        val fromText = Exchange.decodeHistory(Exchange.encodeHistory(h))
        val fromBytes = Exchange.decodeHistoryBytes(Exchange.encodeHistoryBytes(h))
        for (x in listOf(fromText, fromBytes)) {
            assertEquals(h.size, x.size)
            assertEquals(Roster.replay(h).headHash.toList(), Roster.replay(x).headHash.toList())
        }
    }

    @Test fun theWrongKindOfTextIsRefused() {
        val change = Exchange.encodeChange(ana.genesis())
        val history = Exchange.encodeHistory(listOf(ana.genesis()))
        assertFailsWith<IllegalArgumentException> { Exchange.decodeChange(history) }
        assertFailsWith<IllegalArgumentException> { Exchange.decodeHistory(change) }
        assertFailsWith<IllegalArgumentException> { Exchange.decodeChange("hello") }
    }

    @Test fun aMemberCardSurvivesTheQrLoop() {
        val card = ana.member.encodeCard()
        val frames = MultipartQr.split(card)
        assertEquals((card.length + MultipartQr.FRAME_CHARS - 1) / MultipartQr.FRAME_CHARS, frames.size)
        val a = MultipartQr.Assembler()
        var out: String? = null
        for (f in frames.shuffled()) out = a.add(f) ?: out
        val m = Member.decodeCard(checkNotNull(out))
        assertEquals(ana.member.id, m.id)
        assertEquals(ana.member.ageRecipient, m.ageRecipient)
    }
}
