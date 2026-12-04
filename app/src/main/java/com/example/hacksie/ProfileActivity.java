package com.example.hacksie;

import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.widget.*;
import androidx.appcompat.app.AppCompatActivity;
import org.json.*;
import java.util.ArrayList;
import java.util.List;

public class ProfileActivity extends AppCompatActivity {
    private LinearLayout content,results;
    private TextView identity,message;
    private EditText name;
    private Spinner department,role,filterDepartment,filterRole;
    private Button save,search,logout;
    private final List<Integer> departmentIds=new ArrayList<>(),roleIds=new ArrayList<>();
    private boolean ready=false;
    @Override public void onCreate(Bundle state){super.onCreate(state);if(!ApiClient.signedIn()){backToLogin();return;}
        LinearLayout root=Ui.page(this);ScrollView sc=new ScrollView(this);content=Ui.column(this);sc.addView(content);root.addView(sc);
        Ui.add(content,Ui.text(this,"Profilul meu",27,true));identity=Ui.text(this,"Se încarcă profilul...",15,false);Ui.add(content,identity);
        Ui.add(content,Ui.button(this,"Light / Dark",()->HackApp.toggle(this)));
        name=Ui.field(this,"Nume complet",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_CAP_WORDS);Ui.add(content,name);
        Ui.add(content,Ui.text(this,"Departament",14,true));department=new Spinner(this);Ui.add(content,department);
        Ui.add(content,Ui.text(this,"Funcție profesională",14,true));role=new Spinner(this);Ui.add(content,role);
        save=Ui.button(this,"Salvează profilul",this::save);Ui.add(content,save);
        Ui.add(content,Ui.text(this,"Caută angajați",22,true));filterDepartment=new Spinner(this);filterRole=new Spinner(this);Ui.add(content,filterDepartment);Ui.add(content,filterRole);
        search=Ui.button(this,"Caută",this::search);Ui.add(content,search);results=Ui.column(this);Ui.add(content,results);
        message=Ui.text(this,"",14,false);Ui.add(content,message);Ui.add(content,Ui.button(this,"Reîncarcă profilul",this::load));
        logout=Ui.button(this,"Delogare",this::logout);Ui.add(content,logout);
        Ui.add(content,Ui.text(this,"Task-urile online și cache-ul Room vor fi conectate în etapa următoare. Demo-ul local rămâne separat.",13,false));
        load();
    }
    private void busy(boolean b){save.setEnabled(!b&&ready);search.setEnabled(!b&&ready);logout.setEnabled(!b);}
    private interface Job{void run()throws Exception;}
    private void work(Job job){busy(true);OnlineLoginActivity.NETWORK.execute(()->{try{job.run();}catch(Exception e){ui(()->{message.setText("Eroare: "+e.getMessage());if(!ApiClient.signedIn())backToLogin();});}finally{ui(()->busy(false));}});}
    private void ui(Runnable r){runOnUiThread(()->{if(!isFinishing()&&!isDestroyed())r.run();});}
    private void load(){ready=false;message.setText("Se sincronizează profilul...");work(()->{
        JSONObject p=new JSONObject(ApiClient.request("/profile","GET",null));JSONArray d=new JSONArray(ApiClient.request("/departments","GET",null)),r=new JSONArray(ApiClient.request("/roles","GET",null));
        ui(()->{try{fill(department,filterDepartment,departmentIds,d,"departament");fill(role,filterRole,roleIds,r,"funcție");showProfile(p);ready=true;message.setText("Profil sincronizat.");}catch(JSONException ex){message.setText("Date de profil invalide.");}});
    });}
    private void fill(Spinner personal,Spinner filter,List<Integer> ids,JSONArray data,String type)throws JSONException{
        ids.clear();ids.add(0);List<String> own=new ArrayList<>(),all=new ArrayList<>();own.add("Neselectat – "+type);all.add("Toate – "+type);
        for(int i=0;i<data.length();i++){JSONObject x=data.getJSONObject(i);ids.add(x.getInt("id"));own.add(x.getString("name"));all.add(x.getString("name"));}
        bind(personal,own);bind(filter,all);
    }
    private void bind(Spinner view,List<String> items){ArrayAdapter<String> a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,items);a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);view.setAdapter(a);}
    private void showProfile(JSONObject p){identity.setText("ID: "+p.optInt("id")+" · "+p.optString("email"));name.setText(p.optString("name"));department.setSelection(Math.max(0,departmentIds.indexOf(p.optInt("department_id",0))));role.setSelection(Math.max(0,roleIds.indexOf(p.optInt("job_role_id",0))));}
    private void save(){if(!ready)return;String n=name.getText().toString().trim();int d=departmentIds.get(department.getSelectedItemPosition()),r=roleIds.get(role.getSelectedItemPosition());if(n.isEmpty()){message.setText("Nume obligatoriu.");return;}work(()->{JSONObject body=new JSONObject().put("name",n).put("department_id",d==0?JSONObject.NULL:d).put("job_role_id",r==0?JSONObject.NULL:r);JSONObject p=new JSONObject(ApiClient.request("/profile","PUT",body));ui(()->{showProfile(p);message.setText("Profil salvat pe server.");});});}
    private void search(){if(!ready)return;int d=departmentIds.get(filterDepartment.getSelectedItemPosition()),r=roleIds.get(filterRole.getSelectedItemPosition());String path="/users?limit=100"+(d==0?"":"&department_id="+d)+(r==0?"":"&role_id="+r);work(()->{JSONArray rows=new JSONArray(ApiClient.request(path,"GET",null));ui(()->{results.removeAllViews();Ui.add(results,Ui.text(this,rows.length()+" angajați găsiți (max. 100)",15,true));for(int i=0;i<rows.length();i++){JSONObject p=rows.optJSONObject(i);if(p==null)continue;String dep=p.isNull("department")?"—":p.optString("department"),role=p.isNull("job_role")?"—":p.optString("job_role");Ui.add(results,Ui.text(this,p.optString("name")+" · "+p.optString("email")+"\n"+dep+" / "+role,15,false));}});});}
    private void logout(){busy(true);OnlineLoginActivity.NETWORK.execute(()->{try{ApiClient.logout();}catch(Exception ignored){}finally{ui(this::backToLogin);}});}
    private void backToLogin(){startActivity(new Intent(this,OnlineLoginActivity.class));finish();}
}
