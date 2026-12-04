package com.example.hacksie;

import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;

/** Network operations run on a single background executor; tokens never stored in cleartext. */
final class ApiClient {
    private static String base, access, refresh;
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
    static synchronized boolean signedIn(){return access!=null;}
    static synchronized void clear(){access=null;refresh=null;base=null;}
    static synchronized void login(String url,boolean register,String name,String email,String password) throws Exception {
        clear();base=normalize(url);
        JSONObject body=new JSONObject().put("email",email).put("password",password);
        if(register)body.put("name",name);
        try{accept(new JSONObject(send(register?"/auth/register":"/auth/login","POST",body,null)));}
        catch(Exception e){clear();throw e;}
    }
    private static void accept(JSONObject response)throws Exception{access=response.getString("access_token");refresh=response.getString("refresh_token");}
    static synchronized String request(String path,String method,JSONObject body)throws Exception{
        if(access==null)throw new ApiError(401,"Sesiunea a expirat.");
        try{return send(path,method,body,access);}
        catch(ApiError e){if(e.status!=401)throw e;}
        try{accept(new JSONObject(send("/auth/refresh","POST",new JSONObject().put("refresh_token",refresh),null)));}
        catch(ApiError e){if(e.status==401)clear();throw e;}
        return send(path,method,body,access);
    }
    static synchronized void logout()throws Exception{
        try{if(access!=null)request("/auth/logout","POST",null);}finally{clear();}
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
