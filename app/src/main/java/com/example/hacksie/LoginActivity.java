package com.example.hacksie;
import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.util.Patterns;
import android.widget.*;
import androidx.appcompat.app.AppCompatActivity;
import java.util.Locale;
public class LoginActivity extends AppCompatActivity {
    private EditText email,password;
    @Override public void onCreate(Bundle b){super.onCreate(b);
        if(!getSharedPreferences("session",0).getString("user","").isEmpty() && LocalDb.get(this).store().account(getSharedPreferences("session",0).getString("user",""))!=null){open(getSharedPreferences("session",0).getString("user",""));return;}
        LinearLayout root=Ui.page(this);
        Ui.add(root,Ui.text(this,"HackSie",32,true));
        Ui.add(root,Ui.text(this,"Task Manager · versiune locală",16,false));
        Ui.add(root,Ui.button(this,"Light / Dark",()->HackApp.toggle(this)));
        LinearLayout c=Ui.column(this); Ui.add(c,Ui.text(this,"Autentificare",23,true));
        email=Ui.field(this,"Email",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        password=Ui.field(this,"Parolă",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);
        Ui.add(c,email);Ui.add(c,password);Ui.add(c,Ui.button(this,"Logare",()->submit(false)));Ui.add(c,Ui.button(this,"Creează cont",()->submit(true)));
        Ui.add(root,Ui.card(this,c));Ui.add(root,Ui.text(this,"Conturile și task-urile există doar pe acest telefon. Nu este necesar Firebase.",14,false));
    }
    private void submit(boolean register){String e=email.getText().toString().trim().toLowerCase(Locale.ROOT),p=password.getText().toString();
        if(!Patterns.EMAIL_ADDRESS.matcher(e).matches()||p.length()<8){Ui.toast(this,"Introdu un email valid și o parolă de minimum 8 caractere.");return;}
        Store s=LocalDb.get(this).store();Account a=s.account(e);
        if(register){if(a!=null){Ui.toast(this,"Contul există deja.");return;}a=new Account();a.email=e;a.salt=Passwords.salt();a.passwordHash=Passwords.hash(p,a.salt);s.insertAccount(a);}
        else if(a==null||!Passwords.verify(p,a)){Ui.toast(this,"Email sau parolă incorectă.");return;}
        open(e);
    }
    private void open(String e){getSharedPreferences("session",0).edit().putString("user",e).apply();startActivity(new Intent(this,MainActivity.class));finish();}
}
