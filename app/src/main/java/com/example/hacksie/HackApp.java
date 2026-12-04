package com.example.hacksie;
import android.app.Application;
import android.content.Context;
import androidx.appcompat.app.AppCompatDelegate;
public class HackApp extends Application {
    @Override public void onCreate() { super.onCreate(); ApiClient.init(this); AppCompatDelegate.setDefaultNightMode(getSharedPreferences("settings",0).getInt("theme",AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM)); }
    static void toggle(Context c) {
        boolean dark=(c.getResources().getConfiguration().uiMode & 0x30)==0x20;
        int mode=dark?AppCompatDelegate.MODE_NIGHT_NO:AppCompatDelegate.MODE_NIGHT_YES;
        c.getSharedPreferences("settings",0).edit().putInt("theme",mode).apply();
        AppCompatDelegate.setDefaultNightMode(mode);
    }
}
