package com.example.hacksie;

import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;

/** Network operations run on a single background executor; tokens never stored in cleartext. */
final class ApiClient {
    private static volatile String base, access, refresh;
    private static volatile int uid;
    private static volatile String accountScope;
    private static android.content.Context ctx;
    static android.content.Context context(){return ctx;}
    static String scope(){return accountScope;}
    static int userId(){return uid;}
    static void init(android.content.Context c){ctx=c.getApplicationContext();try{
        String saved=ctx.getSharedPreferences("online_session_v3",0).getString("sealed",null);
        if(saved!=null){JSONObject j=new JSONObject(DeviceCrypto.unseal(saved,"session"));base=normalize(j.getString("base"));access=j.getString("access");refresh=j.getString("refresh");uid=j.getInt("uid");accountScope=DeviceCrypto.scope(base,uid);}
    }catch(Exception e){clear();}}
    private static void persist()throws Exception{String value=DeviceCrypto.seal(new JSONObject().put("base",base).put("access",access).put("refresh",refresh).put("uid",uid).toString(),"session");if(!ctx.getSharedPreferences("online_session_v3",0).edit().putString("sealed",value).commit())throw new IOException("Sesiunea nu a putut fi salvată");}
    static String publicKey(int id)throws Exception{
        JSONObject j=new JSONObject(request("/users/"+id+"/public-key","GET",null));String key=j.getString("public_key_b64"),fp=DeviceCrypto.fingerprint(DeviceCrypto.unb64(key));
        if(!fp.equals(j.getString("public_key_fingerprint")))throw new SecurityException("Amprentă cheie invalidă");
        android.content.SharedPreferences p=ctx.getSharedPreferences("public_key_pins_mlkem_v1",0);String alias=base+"#"+id;String old=p.getString(alias,null);if(old!=null&&!old.equals(fp))throw new SecurityException("Cheia destinatarului s-a schimbat; verificare necesară");p.edit().putString(alias,fp).commit();return key;
    }
    static void ensureKey()throws Exception{
        JSONObject profile=new JSONObject(request("/profile","GET",null));boolean has=profile.optBoolean("has_public_key");DeviceCrypto.Keys pair=DeviceCrypto.keys(scope(),!has);String pub=DeviceCrypto.b64(pair.publicDer);
        if(has){if(!DeviceCrypto.fingerprint(pair.publicDer).equals(profile.getString("public_key_fingerprint")))throw new SecurityException("Contul este asociat altui dispozitiv. Cheia privată nu poate fi recuperată automat.");}
        else request("/profile/public-key","PUT",new JSONObject().put("public_key_b64",pub));
    }
    static class ApiError extends Exception {
        final int status;
        ApiError(int status,String message){super(message);this.status=status;}
    }
    static String normalize(String url) throws Exception {
        URI u=new URI(url.trim());
        String host=u.getHost();
        if(host==null || u.getUserInfo()!=null || u.getQuery()!=null || u.getFragment()!=null ||
            (u.getPath()!=null&&!u.getPath().isEmpty()&&!u.getPath().equals("/"))) throw new Exception("Introdu doar adresa serverului (schema, IP și port).");
        if(!"https".equalsIgnoreCase(u.getScheme()) && !("http".equalsIgnoreCase(u.getScheme()) && "10.0.2.2".equals(host)))
            throw new Exception("Pe telefon folosește HTTPS. HTTP este permis doar pentru emulator.");
        return url.trim().replaceAll("/+$", "");
    }
    static boolean signedIn(){return access!=null;}
    static synchronized void clear(){access=null;refresh=null;base=null;uid=0;accountScope=null;if(ctx!=null)ctx.getSharedPreferences("online_session_v3",0).edit().clear().commit();}
    static synchronized void login(String url,boolean register,String name,String email,String password) throws Exception {
        clear();base=normalize(url);
        JSONObject body=new JSONObject().put("email",email).put("password",password);
        if(register)body.put("name",name);
        try{accept(new JSONObject(send(register?"/auth/register":"/auth/login","POST",body,null)));ensureKey();LocalDb.log(register?"REGISTER":"LOGIN");}
        catch(Exception e){clear();throw e;}
    }
    private static void accept(JSONObject response)throws Exception{access=response.getString("access_token");refresh=response.getString("refresh_token");uid=response.getJSONObject("user").getInt("id");accountScope=DeviceCrypto.scope(base,uid);persist();}
    static synchronized String request(String path,String method,JSONObject body)throws Exception{
        if(access==null)throw new ApiError(401,"Sesiunea a expirat.");
        try{return send(path,method,body,access);}
        catch(ApiError e){if(e.status!=401)throw e;}
        try{accept(new JSONObject(send("/auth/refresh","POST",new JSONObject().put("refresh_token",refresh),null)));}
        catch(ApiError e){if(e.status==401){String old=scope();clear();if(old!=null)LocalDb.clear(old);}throw e;}
        return send(path,method,body,access);
    }
    static org.json.JSONArray allUsers(String filters)throws Exception {
        org.json.JSONArray all=new org.json.JSONArray();
        for(int offset=0;;offset+=200){org.json.JSONArray page=new org.json.JSONArray(request("/users?limit=200&offset="+offset+filters,"GET",null));for(int i=0;i<page.length();i++)all.put(page.getJSONObject(i));if(page.length()<200)return all;}
    }
    static synchronized void deleteAccount(String password)throws Exception{
        String old=scope();request("/profile/delete","POST",new JSONObject().put("password",password));
        clear();if(old!=null){ctx.getSharedPreferences("device_keys_mlkem_v1",0).edit().remove(old).commit();LocalDb.clear(old);}
    }
    static synchronized void logout()throws Exception{
        String old=scope();try{if(access!=null)request("/auth/logout","POST",null);}finally{clear();if(old!=null)LocalDb.clear(old);}
    }
    private static String send(String path,String method,JSONObject body,String token)throws Exception{
        HttpURLConnection c=(HttpURLConnection)new URL(base+path).openConnection();
        try{
            c.setRequestMethod(method);c.setInstanceFollowRedirects(false);c.setConnectTimeout(7000);c.setReadTimeout(10000);
            c.setRequestProperty("Accept","application/json");
            if(token!=null)c.setRequestProperty("Authorization","Bearer "+token);
            if(body!=null){c.setDoOutput(true);c.setRequestProperty("Content-Type","application/json; charset=UTF-8");byte[] bytes=body.toString().getBytes(StandardCharsets.UTF_8);c.setFixedLengthStreamingMode(bytes.length);try(OutputStream out=c.getOutputStream()){out.write(bytes);}}
            int code=c.getResponseCode();InputStream in=(code>=200&&code<300)?c.getInputStream():c.getErrorStream();
            String result="";if(in!=null){try(InputStream stream=in;ByteArrayOutputStream out=new ByteArrayOutputStream()){byte[] b=new byte[4096];int n;while((n=stream.read(b))!=-1)out.write(b,0,n);result=new String(out.toByteArray(),StandardCharsets.UTF_8);}}
            if(code<200||code>=300){String msg="Eroare server ("+code+")";try{Object detail=new JSONObject(result).opt("detail");if(detail instanceof String)msg=(String)detail;else if(code==422)msg="Verifică datele introduse.";}catch(Exception ignored){}throw new ApiError(code,msg);}
            return result;
        }finally{c.disconnect();}
    }
}
