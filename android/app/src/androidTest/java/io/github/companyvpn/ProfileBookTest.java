package io.github.companyvpn;

import org.junit.Test;
import static org.junit.Assert.*;

public class ProfileBookTest {
    @Test public void existingEncryptedPayloadBecomesFirstProfile() throws Exception {
        Profile old = new Profile();
        old.servers.get(0).host = "192.0.2.1";
        old.servers.get(0).password = "fixture-only";
        old.servers.add(new Profile.Server());
        old.servers.get(1).host = "gateway.example.test";
        old.keycloak = "https://login.example.test/";
        ProfileBook book = ProfileBook.decode(old.encode());
        assertEquals("Default", book.currentName());
        assertEquals(old.encode(), book.current().encode());
        book.rename("Work");
        book.create("Personal");
        assertEquals("", book.current().servers.get(0).password);
        assertEquals("", book.current().servers.get(0).host);
        assertEquals("", book.current().keycloak);
        book.current().servers.get(0).host = "192.0.2.1";
        book.current().servers.get(0).password = "different-fixture";
        book.current().relayUdp = false;
        book.current().useWifiRelay = true;
        book = ProfileBook.decode(book.encode());
        assertEquals("Personal", book.currentName());
        assertFalse(book.current().useWifiRelay);
        assertFalse(book.current().relayUdp);
        assertEquals("different-fixture", book.current().servers.get(0).password);
        book.select("Work");
        assertEquals(old.encode(), book.current().encode());
        book.deleteSelected();
        assertArrayEquals(new String[]{"Personal"}, book.names());
        assertEquals("different-fixture", book.current().servers.get(0).password);
        book.deleteSelected();
        assertEquals("", book.current().servers.get(0).password);
    }

    @Test public void namesMustBeUniqueAndNonempty() {
        ProfileBook book = new ProfileBook();
        book.create("  Office ");
        assertEquals("Office", book.currentName());
        for (String invalid : new String[]{"offICE", " ", "Ho\nme"}) {
            try { book.create(invalid); fail(); } catch (IllegalArgumentException expected) { }
        }
        try { book.rename("Default"); fail(); } catch (IllegalArgumentException expected) { }
        assertArrayEquals(new String[]{"Default", "Office"}, book.names());
    }
}
