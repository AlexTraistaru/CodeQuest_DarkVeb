package com.example.hacksie;
import android.content.Context;
import androidx.annotation.NonNull;
import androidx.room.*;
import java.util.List;

@Database(entities={LocalDb.Cache.class,LocalDb.Log.class},version=1,exportSchema=false)
public abstract class LocalDb extends RoomDatabase {
    @Entity(tableName="snapshots") public static class Cache {
        @PrimaryKey @NonNull public String scope="";
        @NonNull public String encrypted="";
    }
    @Entity(tableName="local_audit") public static class Log {
        @PrimaryKey(autoGenerate=true) public long id;
        @NonNull public String scope="";
        @NonNull public String encrypted="";
    }
    @Dao public interface CacheDao {
        @Insert(onConflict=OnConflictStrategy.REPLACE) void put(Cache row);
        @Query("SELECT * FROM snapshots WHERE scope=:scope") Cache get(String scope);
        @Query("DELETE FROM snapshots WHERE scope=:scope") void clear(String scope);
        @Insert void log(Log row);
        @Query("SELECT * FROM local_audit WHERE scope=:scope ORDER BY id DESC LIMIT 100") List<Log> logs(String scope);
        @Query("DELETE FROM local_audit WHERE scope=:scope") void clearLogs(String scope);
    }
    public abstract CacheDao cache();
    private static LocalDb instance;
    static synchronized LocalDb get(Context c){if(instance==null)instance=Room.databaseBuilder(c.getApplicationContext(),LocalDb.class,"codequest-cache-v3.db").build();return instance;}
    static void save(String scope,org.json.JSONObject snapshot)throws Exception{Cache r=new Cache();r.scope=scope;r.encrypted=DeviceCrypto.seal(snapshot.toString(),"cache:"+scope);get(ApiClient.context()).cache().put(r);}
    static org.json.JSONObject load(String scope)throws Exception{Cache r=get(ApiClient.context()).cache().get(scope);return r==null?null:new org.json.JSONObject(DeviceCrypto.unseal(r.encrypted,"cache:"+scope));}
    static void log(String action)throws Exception{Log r=new Log();r.scope=ApiClient.scope();r.encrypted=DeviceCrypto.seal(java.time.Instant.now()+" · "+action,"log:"+r.scope);get(ApiClient.context()).cache().log(r);}
    static void clear(String scope){get(ApiClient.context()).runInTransaction(()->{get(ApiClient.context()).cache().clear(scope);get(ApiClient.context()).cache().clearLogs(scope);});}
}
