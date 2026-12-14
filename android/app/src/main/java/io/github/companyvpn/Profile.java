package io.github.companyvpn;

import org.json.*;
import java.util.*;

public final class Profile {
    public static final class Server {
        public String name="", host="", user="", password="";
        public int port=22;
        public JSONObject json() throws JSONException {
            return new JSONObject().put("name",name).put("host",host).put("port",port).put("user",user).put("password",password);
        }
        public String alias() { return "["+host.toLowerCase(Locale.ROOT)+"]:"+port; }
    }
    public final List<Server> servers=new ArrayList<>();
    public boolean relayUdp=true;
    // The saved pairing code is inert until the user opts in for this session.
    public boolean useWifiRelay=false;
    public String wifiRelay="", keycloak="", swagger="";
    public Profile() { servers.add(new Server()); }
    public void validate() {
        if(servers.isEmpty()) throw new IllegalArgumentException("Add at least one SSH server.");
        for(int i=0;i<servers.size();i++) {
            Server s=servers.get(i);
            if(s.host.trim().isEmpty()||s.host.contains("\n")||s.host.contains(" ")||s.user.trim().isEmpty()||s.password.isEmpty()||s.port<1||s.port>65535)
                throw new IllegalArgumentException("Complete the host, port, username and password for server "+(i+1)+".");
        }
        relay();
    }
    WifiRelay relay() {
        if(!useWifiRelay)return null;
        if(wifiRelay.isEmpty())throw new IllegalArgumentException("Enter a laptop code or turn off the Wi-Fi relay.");
        Server first=servers.get(0);
        return WifiRelay.parse(wifiRelay,first.host,first.port);
    }
    public String encode() throws JSONException {
        JSONArray a=new JSONArray(); for(Server s:servers)a.put(s.json());
        return new JSONObject().put("servers",a).put("wifiRelay",wifiRelay).put("relayUdp",relayUdp).put("keycloak",keycloak).put("swagger",swagger).toString();
    }
    public static Profile decode(String text) throws JSONException {
        Profile p=new Profile();p.servers.clear();JSONObject root=new JSONObject(text);JSONArray a=root.getJSONArray("servers");
        for(int i=0;i<a.length();i++) { JSONObject v=a.getJSONObject(i);Server s=new Server();
            s.name=v.optString("name");s.host=v.optString("host");s.port=v.optInt("port",22);s.user=v.optString("user");s.password=v.optString("password");p.servers.add(s);
        }
        if(p.servers.isEmpty())p.servers.add(new Server());
        p.wifiRelay=root.optString("wifiRelay");
        p.relayUdp=root.optBoolean("relayUdp",false);
        p.keycloak=root.optString("keycloak");p.swagger=root.optString("swagger");return p;
    }
}
