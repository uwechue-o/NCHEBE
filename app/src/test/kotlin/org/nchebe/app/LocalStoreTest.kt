package org.nchebe.app

import org.nchebe.app.data.LocalStore
import org.nchebe.crypto.age.HybridIdentity
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LocalStoreTest {
    private val tmp: File = Files.createTempDirectory("nchebe-store").toFile()
    private val store = LocalStore(File(tmp, "files"), File(tmp, "cache"))
    private val me = HybridIdentity.generate()

    @AfterTest fun cleanUp() { tmp.deleteRecursively() }

    @Test fun missingRecordsReadAsNull() {
        assertNull(store.readBytes(LocalStore.PROFILE))
        assertNull(store.readSealed(LocalStore.PROFILE, me))
    }

    @Test fun writesReplaceTheOldValueAndLeaveNoTemporaryFile() {
        store.writeBytes("x", byteArrayOf(1, 2, 3))
        store.writeBytes("x", byteArrayOf(4))
        assertContentEquals(byteArrayOf(4), store.readBytes("x"))
        assertFalse(File(store.root, "x.tmp").exists())
    }

    @Test fun sealedRecordsAreAgeFilesOnlyThisPhoneCanOpen() {
        val secret = "roster: Ana, Ben".toByteArray()
        store.writeSealed(LocalStore.HISTORY, secret, me)
        val onDisk = checkNotNull(store.readBytes(LocalStore.HISTORY))
        assertTrue(String(onDisk, Charsets.ISO_8859_1).startsWith("age-encryption.org/v1\n"))
        assertFalse(String(onDisk, Charsets.ISO_8859_1).contains("roster"))
        assertContentEquals(secret, store.readSealed(LocalStore.HISTORY, me))
        assertFails { store.readSealed(LocalStore.HISTORY, HybridIdentity.generate()) }
    }

    @Test fun openedCopiesAreWipedButTheVaultIsKept() {
        File(store.openedDir, "notes.txt").writeText("plain")
        File(store.vaultDir, "abc.age").writeText("sealed")
        store.wipeOpenedCopies()
        assertEquals(0, store.openedDir.listFiles()!!.size)
        assertTrue(File(store.vaultDir, "abc.age").exists())
    }

    @Test fun deleteRemovesARecord() {
        store.writeBytes(LocalStore.PENDING, byteArrayOf(1))
        assertTrue(store.delete(LocalStore.PENDING))
        assertNull(store.readBytes(LocalStore.PENDING))
    }
}
