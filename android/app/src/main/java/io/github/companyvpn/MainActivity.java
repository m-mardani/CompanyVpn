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
    private CheckBox relayUdp,useWifiRelay;
    private EditText keycloak,swagger,wifiRelay;
    private final List<ServerCard> rows=new ArrayList<>();
    private final Handler handler=new Handler(Looper.getMainLooper());
    private Profile profile=new Profile();
    private ProfileBook book = new ProfileBook();
    private Button profilePicker, newProfile, manageProfile;
    private boolean unreadable;
    private Boolean lastActive;
    private final Runnable refresh=new Runnable(){public void run(){
        boolean active=CompanyVpnService.active;
        String message=CompanyVpnService.status;
        if(!message.contentEquals(status.getText()))status.setText(message);
        if(lastActive==null||lastActive!=active){
            if(active||Boolean.TRUE.equals(lastActive))useWifiRelay.setChecked(active&&CompanyVpnService.viaLaptop);
            toggle.setText(active?"Disconnect":"Connect");save.setEnabled(!active);useWifiRelay.setEnabled(!active);wifiRelay.setEnabled(!active);relayUdp.setEnabled(!active);
            profilePicker.setEnabled(!active && !unreadable);
            newProfile.setEnabled(!active && !unreadable);
            manageProfile.setEnabled(!active);
            save.setEnabled(!active && !unreadable);
            toggle.setEnabled(active || !unreadable);
            for(ServerCard r:rows)r.setEnabledDeep(!active);
            lastActive=active;
        }
        handler.postDelayed(this,500);
    }};
    public void onCreate(Bundle state) {
        super.onCreate(state);getWindow().setStatusBarColor(INK);getWindow().setNavigationBarColor(PAPER);
        try {
            book = new ProfileStore(this).loadBook();
            profile = book.current();
        } catch (Exception e) {
            unreadable = true;
            dialog("Saved profiles could not be decrypted. They have been left untouched.");
        }
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.setBackgroundColor(PAPER);
        content=new LinearLayout(this);content.setOrientation(LinearLayout.VERTICAL);content.setPadding(dp(22),dp(26),dp(22),dp(32));scroll.addView(content);setContentView(scroll);
        TextView brand=text("COMPANY CONNECT",13,PURPLE);brand.setLetterSpacing(.15f);content.addView(brand);
        TextView heading=text("Your workspace.\nOne secure route.",31,INK);heading.setTypeface(null,Typeface.BOLD);space(16);content.addView(heading);
        space(12);
        content.addView(text("CONNECTION PROFILE", 13, PURPLE));
        profilePicker = button(book.currentName() + "  ▾", v -> chooseProfile());
        profilePicker.setContentDescription("Select profile " + book.currentName());
        content.addView(profilePicker);
        LinearLayout profileActions = new LinearLayout(this);
        newProfile = button("+ New profile", v -> nameProfile(false));
        manageProfile = button(unreadable ? "Reset storage" : "Manage", v -> manageProfiles());
        profileActions.addView(newProfile, new LinearLayout.LayoutParams(0, -2, 1));
        profileActions.addView(manageProfile, new LinearLayout.LayoutParams(0, -2, 1));
        content.addView(profileActions);
        space(12);content.addView(text("Connect directly over this device’s current internet connection. Apps and DNS use the final SSH server while connected.",15,0xff6d6578));
        relayUdp=new CheckBox(this);
        relayUdp.setText("Relay UDP through the final server");
        relayUdp.setChecked(profile.relayUdp);content.addView(relayUdp);
        content.addView(text("Runs a temporary Python 3 command over SSH. Nothing is installed. If unavailable, UDP is blocked.",13,0xff6d6578));
        useWifiRelay=new CheckBox(this);
        useWifiRelay.setText("Use laptop relay for this session");
        useWifiRelay.setChecked(profile.useWifiRelay);
        content.addView(useWifiRelay);
        space(22);status=text(CompanyVpnService.status,16,INK);content.addView(status);
        toggle=button("Connect",v->{if(CompanyVpnService.active)startService(new Intent(this,CompanyVpnService.class).setAction(CompanyVpnService.STOP));else connect();});content.addView(toggle);
        space(24);content.addView(text("CONNECTION ROUTE",13,PURPLE));cards=new LinearLayout(this);cards.setOrientation(LinearLayout.VERTICAL);content.addView(cards);
        for(Profile.Server s:profile.servers)addCard(s);
        content.addView(button("+ Add server",v->{if(!CompanyVpnService.active)addCard(new Profile.Server());}));
        LinearLayout relayOptions=new LinearLayout(this);
        relayOptions.setOrientation(LinearLayout.VERTICAL);
        content.addView(relayOptions);
        relayOptions.setVisibility(profile.useWifiRelay?View.VISIBLE:View.GONE);
        useWifiRelay.setOnCheckedChangeListener((button,enabled)->{
            relayOptions.setVisibility(enabled?View.VISIBLE:View.GONE);
            if(enabled&&wifiRelay.getText().length()==0)wifiRelay.requestFocus();
        });
        wifiRelay=field(relayOptions,"Laptop relay code",profile.wifiRelay,false);
        relayOptions.addView(text("Use a code from your trusted laptop on shared Wi-Fi. Mobile data connects directly to the server.",13,0xff6d6578));
        relayOptions.addView(button("Clear relay code",v->{if(!CompanyVpnService.active)wifiRelay.setText("");}));
        space(22);content.addView(text("OPTIONAL WORKSPACE SITES",13,PURPLE));
        keycloak=field(content,"Keycloak URL (optional)",profile.keycloak,false);swagger=field(content,"Swagger URL (optional)",profile.swagger,false);
        content.addView(button("Open Keycloak",v->openSite(keycloak.getText().toString())));
        content.addView(button("Open Swagger",v->openSite(swagger.getText().toString())));
        save=button("Save route securely",v->{try{saveRoute(collect());toast("Saved in encrypted device storage.");}catch(Exception e){dialog("Could not save your profile securely.");}});content.addView(save);
        content.addView(button("Third-party notices",v->{try(java.io.InputStream in=getAssets().open("THIRD_PARTY_NOTICES.txt")){
            java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream();byte[] b=new byte[4096];int n;while((n=in.read(b))!=-1)out.write(b,0,n);dialog(out.toString("UTF-8"));
        }catch(Exception e){dialog("Third-party source and licenses: github.com/m-mardani/CompanyVpn");}}));
        String version="";
        try { version=" Version "+getPackageManager().getPackageInfo(getPackageName(),0).versionName; }
        catch(android.content.pm.PackageManager.NameNotFoundException ignored) {}
        space(14);content.addView(text("Credentials stay on this phone. No software or password files are installed on your SSH servers."+version,12,0xff6d6578));
        if(Build.VERSION.SDK_INT>=33&&checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED)
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},3);
    }
    private void saveRoute(Profile route) throws Exception {
        new ProfileStore(this).save(route);
        book.update(route);
        profile = route;
    }

    private void changeProfile(java.util.function.Consumer<ProfileBook> change) {
        if (CompanyVpnService.active || unreadable) return;
        try {
            ProfileBook next = ProfileBook.decode(book.encode());
            change.accept(next);
            new ProfileStore(this).saveBook(next);
            recreate();
        } catch (IllegalArgumentException e) {
            dialog(e.getMessage());
        } catch (Exception e) {
            dialog("Could not update the encrypted profiles.");
        }
    }

    private void confirmSwitch(Runnable action) {
        try {
            if (profile.encode().equals(collect().encode())) {
                action.run();
                return;
            }
        } catch (Exception ignored) { }
        new AlertDialog.Builder(this).setTitle("Unsaved changes")
            .setMessage("Discard unsaved changes to this profile?")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Discard", (d, w) -> action.run()).show();
    }

    private void chooseProfile() {
        String[] names = book.names();
        new AlertDialog.Builder(this).setTitle("Select profile")
            .setSingleChoiceItems(names, Arrays.asList(names).indexOf(book.currentName()), (d, i) -> {
                d.dismiss();
                if (!names[i].equals(book.currentName()))
                    confirmSwitch(() -> changeProfile(next -> next.select(names[i])));
            }).setNegativeButton("Cancel", null).show();
    }

    private void nameProfile(boolean rename) {
        EditText name = new EditText(this);
        name.setSingleLine(true);
        name.setHint("Profile name");
        name.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        if (rename) name.setText(book.currentName());
        new AlertDialog.Builder(this).setTitle(rename ? "Rename profile" : "New profile")
            .setView(name).setNegativeButton("Cancel", null)
            .setPositiveButton(rename ? "Rename" : "Create", (d, i) -> {
                String value = name.getText().toString();
                if (rename) {
                    try {
                        ProfileBook next = ProfileBook.decode(book.encode());
                        next.rename(value);
                        new ProfileStore(this).saveBook(next);
                        book = next;
                        profilePicker.setText(book.currentName() + "  ▾");
                        profilePicker.setContentDescription("Select profile " + book.currentName());
                    } catch (IllegalArgumentException e) {
                        dialog(e.getMessage());
                    } catch (Exception e) {
                        dialog("Could not rename this profile.");
                    }
                } else confirmSwitch(() -> changeProfile(next -> next.create(value)));
            }).show();
    }

    private void manageProfiles() {
        if (unreadable) {
            clearAll();
            return;
        }
        new AlertDialog.Builder(this).setTitle(book.currentName())
            .setItems(new String[]{"Rename profile", "Delete profile", "Clear all profiles"}, (d, i) -> {
                if (i == 0) nameProfile(true);
                else if (i == 1) new AlertDialog.Builder(this)
                    .setMessage("Delete this profile and its saved credentials on this device?")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Delete", (dialog, w) -> changeProfile(ProfileBook::deleteSelected)).show();
                else clearAll();
            }).show();
    }

    private void clearAll() {
        new AlertDialog.Builder(this).setMessage("Remove all profiles, credentials and trusted host keys on this device?")
            .setNegativeButton("Cancel", null).setPositiveButton("Clear all", (d, w) -> {
                if (CompanyVpnService.active) return;
                try {
                    new ProfileStore(this).clear();
                    new java.io.File(getNoBackupFilesDir(), "known_hosts").delete();
                    recreate();
                } catch (Exception e) {
                    dialog("Could not clear the profiles.");
                }
            }).show();
    }

    private void addCard(Profile.Server server){ServerCard row=new ServerCard(server);rows.add(row);cards.addView(row);renumber();}
    private void renumber(){for(int i=0;i<rows.size();i++)rows.get(i).title.setText("Server "+(i+1));}
    private Profile collect(){Profile p=new Profile();p.useWifiRelay=useWifiRelay.isChecked();p.wifiRelay=wifiRelay.getText().toString().trim();p.relayUdp=relayUdp.isChecked();p.servers.clear();for(ServerCard r:rows)p.servers.add(r.read());p.keycloak=keycloak.getText().toString().trim();p.swagger=swagger.getText().toString().trim();return p;}
    private void connect(){try{Profile p=collect();p.validate();saveRoute(p);Intent permission=VpnService.prepare(this);
        if(permission!=null)startActivityForResult(permission,1);else startVpn();
    }catch(Exception e){dialog(e instanceof IllegalArgumentException?e.getMessage():"Could not save credentials securely.");}}
    private void startVpn(){startForegroundService(new Intent(this,CompanyVpnService.class).putExtra(CompanyVpnService.RELAY,useWifiRelay.isChecked()));}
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
