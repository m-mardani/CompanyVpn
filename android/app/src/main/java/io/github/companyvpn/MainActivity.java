package io.github.companyvpn;

import android.Manifest;
import android.app.*;
import android.content.*;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.*;
import android.os.*;
import android.text.InputType;
import android.view.*;
import android.widget.*;
import java.util.*;

public final class MainActivity extends Activity {
    private static final int PURPLE=0xff7954d1, INK=0xff251d35, PAPER=0xfff5f1eb;
    private LinearLayout content,cards;
    private TextView status;
    private Button toggle,save;
    private CheckBox relayUdp;
    private EditText keycloak,swagger;
    private final List<ServerCard> rows=new ArrayList<>();
    private final Handler handler=new Handler(Looper.getMainLooper());
    private Profile profile=new Profile();
    private final Runnable refresh=new Runnable(){public void run(){
        boolean active=CompanyVpnService.active;status.setText(CompanyVpnService.status);toggle.setText(active?"Disconnect":"Connect");save.setEnabled(!active);relayUdp.setEnabled(!active);
        for(ServerCard r:rows)r.setEnabledDeep(!active);handler.postDelayed(this,500);
    }};
    public void onCreate(Bundle state) {
        super.onCreate(state);getWindow().setStatusBarColor(INK);getWindow().setNavigationBarColor(PAPER);
        try{profile=new ProfileStore(this).load();}catch(Exception e){dialog("The saved profile could not be decrypted. Re-enter your route or clear the saved profile.");}
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.setBackgroundColor(PAPER);
        content=new LinearLayout(this);content.setOrientation(LinearLayout.VERTICAL);content.setPadding(dp(22),dp(26),dp(22),dp(32));scroll.addView(content);setContentView(scroll);
        TextView brand=text("COMPANY CONNECT",13,PURPLE);brand.setLetterSpacing(.15f);content.addView(brand);
        TextView heading=text("Your workspace.\nOne secure route.",31,INK);heading.setTypeface(null,Typeface.BOLD);space(16);content.addView(heading);
        space(12);content.addView(text("Device VPN routes apps and DNS through the final SSH server. Unsupported traffic is blocked while connected.",15,0xff6d6578));
        relayUdp=new CheckBox(this);
        relayUdp.setText("Relay UDP through the final server");
        relayUdp.setChecked(profile.relayUdp);content.addView(relayUdp);
        content.addView(text("Runs a temporary Python 3 command over SSH. Nothing is installed. If unavailable, UDP is blocked.",13,0xff6d6578));
        space(22);status=text(CompanyVpnService.status,16,INK);content.addView(status);
        toggle=button("Connect",v->{if(CompanyVpnService.active)startService(new Intent(this,CompanyVpnService.class).setAction(CompanyVpnService.STOP));else connect();});content.addView(toggle);
        space(24);content.addView(text("CONNECTION ROUTE",13,PURPLE));cards=new LinearLayout(this);cards.setOrientation(LinearLayout.VERTICAL);content.addView(cards);
        for(Profile.Server s:profile.servers)addCard(s);
        content.addView(button("+ Add server",v->{if(!CompanyVpnService.active)addCard(new Profile.Server());}));
        space(22);content.addView(text("OPTIONAL WORKSPACE SITES",13,PURPLE));
        keycloak=field(content,"Keycloak URL (optional)",profile.keycloak,false);swagger=field(content,"Swagger URL (optional)",profile.swagger,false);
        content.addView(button("Open Keycloak",v->openSite(keycloak.getText().toString())));
        content.addView(button("Open Swagger",v->openSite(swagger.getText().toString())));
        save=button("Save route securely",v->{try{new ProfileStore(this).save(collect());toast("Saved in encrypted device storage.");}catch(Exception e){dialog("Could not save your profile securely.");}});content.addView(save);
        content.addView(button("Clear saved profile",v->{if(!CompanyVpnService.active)new AlertDialog.Builder(this).setMessage("Remove this device's saved route, credentials and trusted host keys?")
            .setNegativeButton("Cancel",null).setPositiveButton("Clear",(d,w)->{try{new ProfileStore(this).clear();new java.io.File(getNoBackupFilesDir(),"known_hosts").delete();recreate();}catch(Exception e){dialog("Could not clear the profile.");}}).show();}));
        content.addView(button("Third-party notices",v->{try(java.io.InputStream in=getAssets().open("THIRD_PARTY_NOTICES.txt")){
            java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream();byte[] b=new byte[4096];int n;while((n=in.read(b))!=-1)out.write(b,0,n);dialog(out.toString("UTF-8"));
        }catch(Exception e){dialog("Third-party source and licenses: github.com/m-mardani/CompanyVpn");}}));
        space(14);content.addView(text("Credentials stay on this phone. No software or password files are installed on your SSH servers. Version 0.3.0",12,0xff6d6578));
        if(Build.VERSION.SDK_INT>=33&&checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED)
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},3);
    }
    private void addCard(Profile.Server server){ServerCard row=new ServerCard(server);rows.add(row);cards.addView(row);renumber();}
    private void renumber(){for(int i=0;i<rows.size();i++)rows.get(i).title.setText("Server "+(i+1));}
    private Profile collect(){Profile p=new Profile();p.relayUdp=relayUdp.isChecked();p.servers.clear();for(ServerCard r:rows)p.servers.add(r.read());p.keycloak=keycloak.getText().toString().trim();p.swagger=swagger.getText().toString().trim();return p;}
    private void connect(){try{Profile p=collect();p.validate();new ProfileStore(this).save(p);Intent permission=VpnService.prepare(this);
        if(permission!=null)startActivityForResult(permission,1);else startVpn();
    }catch(Exception e){dialog(e instanceof IllegalArgumentException?e.getMessage():"Could not save credentials securely.");}}
    private void startVpn(){startForegroundService(new Intent(this,CompanyVpnService.class));}
    protected void onActivityResult(int request,int result,Intent data){super.onActivityResult(request,result,data);if(request==1&&result==RESULT_OK)startVpn();}
    protected void onResume(){super.onResume();handler.post(refresh);}
    protected void onPause(){handler.removeCallbacks(refresh);super.onPause();}
    private void openSite(String text){try{Uri uri=Uri.parse(text.trim());if(!"https".equalsIgnoreCase(uri.getScheme())&&!"http".equalsIgnoreCase(uri.getScheme()))throw new IllegalArgumentException();startActivity(new Intent(Intent.ACTION_VIEW,uri));}catch(Exception e){dialog("Enter a valid http:// or https:// site URL.");}}
    private int dp(int n){return Math.round(n*getResources().getDisplayMetrics().density);}
    private void space(int n){View v=new View(this);content.addView(v,new LinearLayout.LayoutParams(1,dp(n)));}
    private TextView text(String value,int size,int color){TextView t=new TextView(this);t.setText(value);t.setTextSize(size);t.setTextColor(color);return t;}
    private Button button(String text,View.OnClickListener action){Button b=new Button(this);b.setText(text);b.setAllCaps(false);b.setTextColor(PURPLE);b.setOnClickListener(action);return b;}
    private EditText field(LinearLayout parent,String label,String value,boolean secret){
        TextView caption=text(label,13,0xff6d6578);caption.setPadding(0,dp(12),0,dp(2));parent.addView(caption);
        EditText e=new EditText(this);e.setSingleLine(true);e.setText(value);e.setTextSize(15);e.setTextColor(INK);e.setSelectAllOnFocus(true);
        e.setInputType(secret?InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD:InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        parent.addView(e,new LinearLayout.LayoutParams(-1,dp(48)));return e;
    }
    private void toast(String text){Toast.makeText(this,text,Toast.LENGTH_SHORT).show();}
    private void dialog(String message){new AlertDialog.Builder(this).setTitle("Company Connect").setMessage(message).setPositiveButton("OK",null).show();}
    private final class ServerCard extends LinearLayout {
        final TextView title;final EditText name,host,port,user,password;
        ServerCard(Profile.Server s){super(MainActivity.this);setOrientation(LinearLayout.VERTICAL);setPadding(dp(16),dp(12),dp(16),dp(12));
            GradientDrawable bg=new GradientDrawable();bg.setColor(Color.WHITE);bg.setCornerRadius(dp(18));setBackground(bg);
            LinearLayout.LayoutParams layout=new LinearLayout.LayoutParams(-1,-2);layout.topMargin=dp(12);setLayoutParams(layout);
            title=text("Server",18,INK);title.setTypeface(null,Typeface.BOLD);addView(title);
            name=field(this,"Name (optional)",s.name,false);host=field(this,"Host or IP address",s.host,false);port=field(this,"SSH port",Integer.toString(s.port),false);port.setInputType(InputType.TYPE_CLASS_NUMBER);
            user=field(this,"Username",s.user,false);password=field(this,"Password",s.password,true);
            CheckBox reveal=new CheckBox(MainActivity.this);reveal.setText("Show password");reveal.setOnCheckedChangeListener((b,on)->password.setTransformationMethod(on?null:android.text.method.PasswordTransformationMethod.getInstance()));addView(reveal);
            LinearLayout actions=new LinearLayout(MainActivity.this);
            actions.addView(button("Move up",v->{int i=rows.indexOf(this);if(i>0){rows.remove(i);rows.add(i-1,this);cards.removeView(this);cards.addView(this,i-1);renumber();}}));
            actions.addView(button("Remove",v->{if(rows.size()>1){rows.remove(this);cards.removeView(this);renumber();}}));addView(actions);
        }
        Profile.Server read(){Profile.Server s=new Profile.Server();s.name=name.getText().toString().trim();s.host=host.getText().toString().trim();s.user=user.getText().toString().trim();s.password=password.getText().toString();try{s.port=Integer.parseInt(port.getText().toString());}catch(NumberFormatException e){s.port=0;}return s;}
        void setEnabledDeep(boolean enabled){enable(this,enabled);}
        void enable(View v,boolean yes){v.setEnabled(yes);if(v instanceof android.view.ViewGroup g)for(int i=0;i<g.getChildCount();i++)enable(g.getChildAt(i),yes);}
    }
}
