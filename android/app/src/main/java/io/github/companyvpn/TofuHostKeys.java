package io.github.companyvpn;

import com.jcraft.jsch.*;

/** A new host is recorded once. A changed key or key algorithm is rejected. */
final class TofuHostKeys implements HostKeyRepository {
    private final HostKeyRepository store;
    private final WifiRelay relay;
    TofuHostKeys(HostKeyRepository delegate) { this(delegate,null); }
    TofuHostKeys(HostKeyRepository delegate,WifiRelay relay) { store=delegate;this.relay=relay; }
    public synchronized int check(String host,byte[] key) {
        if(relay!=null&&!relay.matches(key))return CHANGED;
        int result=store.check(host,key);
        if(result!=NOT_INCLUDED)return result;
        HostKey[] existing=store.getHostKey(host,null);
        if(existing!=null&&existing.length>0)return CHANGED;
        try {store.add(new HostKey(host,key),null);return OK;}
        catch(JSchException invalid){return CHANGED;}
    }
    public void add(HostKey key,UserInfo user){store.add(key,user);}
    public void remove(String host,String type){store.remove(host,type);}
    public void remove(String host,String type,byte[] key){store.remove(host,type,key);}
    public String getKnownHostsRepositoryID(){return store.getKnownHostsRepositoryID();}
    public HostKey[] getHostKey(){return store.getHostKey();}
    public HostKey[] getHostKey(String host,String type){return store.getHostKey(host,type);}
}
