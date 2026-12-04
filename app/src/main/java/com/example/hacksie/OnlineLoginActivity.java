package com.example.hacksie;

import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.widget.*;
import androidx.appcompat.app.AppCompatActivity;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class OnlineLoginActivity extends AppCompatActivity {
    static final ExecutorService NETWORK=Executors.newSingleThreadExecutor();
    private EditText server,name,email,password;
    private Button login,register,demo;
    private TextView message;
    @Override public void onCreate(Bundle b){super.onCreate(b);
        if(ApiClient.signedIn()){openProfile();return;}
        LinearLayout root=Ui.page(this);ScrollView sc=new ScrollView(this);LinearLayout content=Ui.column(this);sc.addView(content);root.addView(sc);
        Ui.add(content,Ui.text(this,"CodeQuest · DarkVeb",28,true));Ui.add(content,Ui.text(this,"Autentificare pe serverul central",16,false));
        Ui.add(content,Ui.button(this,"Light / Dark",()->HackApp.toggle(this)));
        server=Ui.field(this,"Adresa serverului",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_URI);
        server.setText(getSharedPreferences("server_settings",0).getString("url","http://10.0.2.2:8000"));
        Ui.add(content,server);Ui.add(content,Ui.text(this,"Emulator: http://10.0.2.2:8000 · Telefon: HTTPS și IP-ul laptopului",13,false));
        name=Ui.field(this,"Nume complet (pentru cont nou)",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_CAP_WORDS);
        email=Ui.field(this,"Email",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        password=Ui.field(this,"Parolă",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);
        Ui.add(content,name);Ui.add(content,email);Ui.add(content,password);
        login=Ui.button(this,"Logare",()->submit(false));register=Ui.button(this,"Creează cont",()->submit(true));Ui.add(content,login);Ui.add(content,register);
        message=Ui.text(this,"",14,false);Ui.add(content,message);
        demo=Ui.button(this,"Demo local (versiunea anterioară)",()->startActivity(new Intent(this,LoginActivity.class)));Ui.add(content,demo);
    }
    private void submit(boolean create){
        String url=server.getText().toString(),n=name.getText().toString().trim(),e=email.getText().toString().trim(),p=password.getText().toString();
        if(e.isEmpty()||p.isEmpty()||(create&&(n.isEmpty()||p.length()<8))){message.setText("Completează câmpurile; contul nou cere nume și minimum 8 caractere.");return;}
        login.setEnabled(false);register.setEnabled(false);demo.setEnabled(false);message.setText("Conectare...");
        NETWORK.execute(()->{try{ApiClient.login(url,create,n,e,p);runOnUiThread(()->{if(isFinishing()||isDestroyed())return;getSharedPreferences("server_settings",0).edit().putString("url",url.trim()).apply();password.setText("");openProfile();});}
        catch(Exception ex){runOnUiThread(()->{if(isFinishing()||isDestroyed())return;message.setText("Conectare nereușită: "+ex.getMessage());login.setEnabled(true);register.setEnabled(true);demo.setEnabled(true);});}});
    }
    private void openProfile(){startActivity(new Intent(this,ProfileActivity.class));finish();}
}
