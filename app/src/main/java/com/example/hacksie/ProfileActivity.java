package com.example.hacksie;

import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.widget.*;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.app.AlertDialog;
import org.json.*;
import java.util.ArrayList;
import java.util.List;

public class ProfileActivity extends AppCompatActivity {
    private LinearLayout content;
    private TextView identity,message;
    private EditText name;
    private Spinner department,role;
    private Button save,logout,passwordButton,deleteButton;
    private final List<Integer> departmentIds=new ArrayList<>(),roleIds=new ArrayList<>();
    private boolean ready=false;
    @Override public void onCreate(Bundle state){super.onCreate(state);if(!ApiClient.signedIn()){backToLogin();return;}
        LinearLayout root=Ui.page(this);ScrollView sc=new ScrollView(this);content=Ui.column(this);sc.addView(content);root.addView(sc);
        Ui.add(content,Ui.button(this,"← Înapoi la task-uri",this::finish));Ui.add(content,Ui.text(this,"Profilul meu",27,true));identity=Ui.text(this,"Se încarcă profilul...",15,false);Ui.add(content,identity);
        Ui.add(content,Ui.button(this,"Light / Dark",()->HackApp.toggle(this)));
        name=Ui.field(this,"Nume complet",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_CAP_WORDS);Ui.add(content,name);
        Ui.add(content,Ui.text(this,"Departament",14,true));department=new Spinner(this);Ui.add(content,department);
        Ui.add(content,Ui.text(this,"Funcție profesională",14,true));role=new Spinner(this);Ui.add(content,role);
        save=Ui.button(this,"Salvează profilul",this::save);Ui.add(content,save);
        passwordButton=Ui.button(this,"Actualizează parola",this::passwordDialog);Ui.add(content,passwordButton);
        deleteButton=Ui.button(this,"Șterge contul",this::deleteDialog);Ui.add(content,deleteButton);
        message=Ui.text(this,"",14,false);Ui.add(content,message);Ui.add(content,Ui.button(this,"Reîncarcă profilul",this::load));
        logout=Ui.button(this,"Delogare",this::logout);Ui.add(content,logout);
        
        load();
    }
    private void busy(boolean b){save.setEnabled(!b&&ready);passwordButton.setEnabled(!b&&ready);deleteButton.setEnabled(!b&&ready);logout.setEnabled(!b);}
    private interface Job{void run()throws Exception;}
    private void work(Job job){busy(true);OnlineLoginActivity.NETWORK.execute(()->{try{job.run();}catch(Exception e){ui(()->{message.setText("Eroare: "+e.getMessage());if(!ApiClient.signedIn())backToLogin();});}finally{ui(()->busy(false));}});}
    private void ui(Runnable r){runOnUiThread(()->{if(!isFinishing()&&!isDestroyed())r.run();});}
    private void load(){ready=false;message.setText("Se sincronizează profilul...");work(()->{
        JSONObject p=new JSONObject(ApiClient.request("/profile","GET",null));JSONArray d=new JSONArray(ApiClient.request("/departments","GET",null)),r=new JSONArray(ApiClient.request("/roles","GET",null));
        ui(()->{try{fill(department,departmentIds,d,"departament");fill(role,roleIds,r,"funcție");showProfile(p);ready=true;message.setText("Profil sincronizat.");}catch(JSONException ex){message.setText("Date de profil invalide.");}});
    });}
    private void fill(Spinner personal,List<Integer> ids,JSONArray data,String type)throws JSONException{
        ids.clear();ids.add(0);List<String> own=new ArrayList<>();own.add("Neselectat – "+type);
        for(int i=0;i<data.length();i++){JSONObject x=data.getJSONObject(i);ids.add(x.getInt("id"));own.add(x.getString("name"));}
        bind(personal,own);
    }
    private void bind(Spinner view,List<String> items){ArrayAdapter<String> a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,items);a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);view.setAdapter(a);}
    private void showProfile(JSONObject p){identity.setText("ID: "+p.optInt("id")+" · "+p.optString("email"));name.setText(p.optString("name"));identity.append("\nAmprentă ML-KEM: "+p.optString("public_key_fingerprint","—"));department.setSelection(Math.max(0,departmentIds.indexOf(p.optInt("department_id",0))));role.setSelection(Math.max(0,roleIds.indexOf(p.optInt("job_role_id",0))));}
    private void save(){if(!ready)return;String n=name.getText().toString().trim();int d=departmentIds.get(department.getSelectedItemPosition()),r=roleIds.get(role.getSelectedItemPosition());if(n.isEmpty()){message.setText("Nume obligatoriu.");return;}work(()->{JSONObject body=new JSONObject().put("name",n).put("department_id",d==0?JSONObject.NULL:d).put("job_role_id",r==0?JSONObject.NULL:r);JSONObject p=new JSONObject(ApiClient.request("/profile","PUT",body));LocalDb.log("PROFILE_UPDATED");ui(()->{showProfile(p);message.setText("Profil salvat pe server.");});});}
    private EditText passwordField(String hint){return Ui.field(this,hint,InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);}
    private void passwordDialog(){LinearLayout c=Ui.column(this);EditText old=passwordField("Parola actuală"),next=passwordField("Parola nouă"),confirm=passwordField("Confirmă parola nouă");Ui.add(c,old);Ui.add(c,next);Ui.add(c,confirm);AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Actualizează parola").setView(c).setNegativeButton("Anulează",null).setPositiveButton("Salvează",null).create();dialog.setOnShowListener(v->dialog.getButton(-1).setOnClickListener(w->{String a=old.getText().toString(),b=next.getText().toString();if(a.isEmpty()||b.isEmpty()){next.setError("Parola nu poate fi goală");return;}if(!b.equals(confirm.getText().toString())){confirm.setError("Parole diferite");return;}dialog.dismiss();work(()->{ApiClient.request("/profile/password","POST",new JSONObject().put("current_password",a).put("new_password",b));LocalDb.log("PASSWORD_CHANGED");ui(()->message.setText("Parola a fost actualizată."));});}));dialog.show();}
    private void deleteDialog(){LinearLayout c=Ui.column(this);Ui.add(c,Ui.text(this,"Contul va fi dezactivat definitiv, sesiunile și cheile locale ML-KEM vor fi șterse. Istoricul rămâne pentru audit. Finalizează responsabilitățile active înainte.",14,false));EditText old=passwordField("Parola actuală");Ui.add(c,old);AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Ștergi definitiv contul?").setView(c).setNegativeButton("Anulează",null).setPositiveButton("Șterge contul",null).create();dialog.setOnShowListener(v->dialog.getButton(-1).setOnClickListener(w->{String pass=old.getText().toString();if(pass.isEmpty()){old.setError("Introdu parola");return;}dialog.dismiss();work(()->{ApiClient.deleteAccount(pass);ui(this::backToLogin);});}));dialog.show();}
    private void logout(){busy(true);OnlineLoginActivity.NETWORK.execute(()->{try{ApiClient.logout();}catch(Exception ignored){}finally{ui(this::backToLogin);}});}
    private void backToLogin(){startActivity(new Intent(this,OnlineLoginActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TASK));finish();}
}
