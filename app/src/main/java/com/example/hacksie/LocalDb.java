package com.example.hacksie;
import android.content.Context;
import androidx.room.*;
@Database(entities={Account.class,WorkTask.class,Delegation.class},version=1,exportSchema=false)
public abstract class LocalDb extends RoomDatabase {
    public abstract Store store();
    private static volatile LocalDb instance;
    public static synchronized LocalDb get(Context c) {
        if(instance==null) instance=Room.databaseBuilder(c.getApplicationContext(),LocalDb.class,"hacksie-local.db").allowMainThreadQueries().build();
        return instance;
    }
}
