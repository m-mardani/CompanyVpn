package io.github.companyvpn;

import android.content.Context;
import android.security.keystore.*;
import android.util.AtomicFile;
import java.io.*;
import java.security.KeyStore;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** Profiles and credentials are encrypted together, with a non-exportable device key. */
public final class ProfileStore {
    private static final String ALIAS="company-connect-profile-v1";
    private final AtomicFile file;
    public ProfileStore(Context c) { file=new AtomicFile(new File(c.getNoBackupFilesDir(),"profile.enc")); }
    private javax.crypto.SecretKey key() throws Exception {
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);
        if(store.containsAlias(ALIAS))return (javax.crypto.SecretKey)store.getKey(ALIAS,null);
        KeyGenerator g=KeyGenerator.getInstance("AES","AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());return g.generateKey();
    }
    public synchronized void save(Profile p) throws Exception {
        ProfileBook book = loadBook();
        book.update(p);
        saveBook(book);
    }
    synchronized void saveBook(ProfileBook book) throws Exception {
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key());
        byte[] iv=cipher.getIV(),body=cipher.doFinal(book.encode().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        FileOutputStream out=null;try {out=file.startWrite();out.write(iv.length);out.write(iv);out.write(body);file.finishWrite(out);}
        catch(Exception e){if(out!=null)file.failWrite(out);throw e;}
    }
    public synchronized Profile load() throws Exception {
        return loadBook().current();
    }
    synchronized ProfileBook loadBook() throws Exception {
        if(!file.getBaseFile().exists())return new ProfileBook();
        try(FileInputStream in=file.openRead()) {
            int n=in.read();if(n!=12)throw new IOException("Invalid encrypted profile.");
            byte[] iv=new byte[n];new DataInputStream(in).readFully(iv);Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,iv));
            return ProfileBook.decode(new String(c.doFinal(readRemaining(in)),java.nio.charset.StandardCharsets.UTF_8));
        }
    }
    private static byte[] readRemaining(InputStream in)throws IOException {
        ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] buffer=new byte[4096];int n;
        while((n=in.read(buffer))!=-1)out.write(buffer,0,n);return out.toByteArray();
    }
    public synchronized void clear() throws Exception { file.delete();KeyStore s=KeyStore.getInstance("AndroidKeyStore");s.load(null);s.deleteEntry(ALIAS); }
}
