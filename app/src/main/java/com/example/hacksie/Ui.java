package com.example.hacksie;

import android.content.Context;
import android.graphics.Typeface;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;

final class Ui {
    static int dp(Context c, int n) { return Math.round(n*c.getResources().getDisplayMetrics().density); }
    static LinearLayout column(Context c) {
        LinearLayout l=new LinearLayout(c); l.setOrientation(LinearLayout.VERTICAL); return l;
    }
    static LinearLayout page(AppCompatActivity a) {
        LinearLayout l=column(a);
        ViewCompat.setOnApplyWindowInsetsListener(l,(v,insets)-> {
            androidx.core.graphics.Insets b=insets.getInsets(WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.ime());
            l.setPadding(b.left+dp(a,16), b.top+dp(a,16), b.right+dp(a,16), b.bottom+dp(a,12));
            return insets;
        });
        a.setContentView(l); ViewCompat.requestApplyInsets(l); return l;
    }
    static void add(LinearLayout l, View v) {
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2); p.bottomMargin=dp(l.getContext(),8); l.addView(v,p);
    }
    static TextView text(Context c,String s,int size,boolean bold) {
        TextView t=new TextView(c); t.setText(s); t.setTextSize(size); if(bold)t.setTypeface(null,Typeface.BOLD); return t;
    }
    static MaterialButton button(Context c,String s,Runnable action) {
        MaterialButton b=new MaterialButton(c); b.setText(s); b.setAllCaps(false); b.setOnClickListener(v->action.run()); return b;
    }
    static EditText field(Context c,String hint,int type) {
        EditText e=new EditText(c); e.setHint(hint); e.setInputType(type); return e;
    }
    static MaterialCardView card(Context c, LinearLayout content) {
        MaterialCardView card=new MaterialCardView(c); card.setRadius(dp(c,16)); card.setCardElevation(dp(c,2));
        int p=dp(c,14); content.setPadding(p,p,p,p); card.addView(content,new ViewGroup.LayoutParams(-1,-2)); return card;
    }
    static void toast(Context c,String s) { Toast.makeText(c,s,Toast.LENGTH_LONG).show(); }
    private Ui() {}
}
