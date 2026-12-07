package net.phonebox.monitor;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.*;
import java.io.*;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.*;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.concurrent.*;
import javax.net.ssl.*;
import org.json.*;

public final class Monitor extends Activity {
    private TextView view;
    private ScheduledExecutorService worker;
    private volatile long generation;
    private String last = "";
    private static String stamp(long seconds) {
        return DateTimeFormatter.ofPattern("dd.MM HH:mm 'МСК'").withZone(ZoneId.of("Europe/Moscow")).format(Instant.ofEpochSecond(seconds));
    }
    public void onCreate(Bundle b) {
        super.onCreate(b); getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        LinearLayout box = new LinearLayout(this); box.setOrientation(1); box.setPadding(36,72,36,32);
        Button pair = new Button(this); pair.setText("Сопряжение · выбрать файл Mac");
        pair.setOnClickListener(v -> startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE), 1));
        view = new TextView(this); view.setTextSize(20); box.addView(pair); box.addView(view); setContentView(box);
    }
    private static String read(InputStream is, int max) throws IOException {
        try (InputStream in=is; ByteArrayOutputStream out=new ByteArrayOutputStream()) {
            byte[] buf=new byte[1024]; int n;
            while ((n=in.read(buf))!=-1) { if(out.size()+n>max) throw new IOException(); out.write(buf,0,n); }
            return out.toString("UTF-8");
        }
    }
    protected void onActivityResult(int request,int result,Intent data) {
        super.onActivityResult(request,result,data);
        if(request!=1 || result!=RESULT_OK || data==null || data.getData()==null) return;
        try {
            String raw=read(getContentResolver().openInputStream(data.getData()),2048); JSONObject t=new JSONObject(raw); validate(t);
            getPreferences(0).edit().putString("ticket",raw).apply(); last="";
        } catch(Exception e) { Toast.makeText(this,"Некорректный билет",Toast.LENGTH_LONG).show(); }
    }
    private static void validate(JSONObject t) throws Exception {
        String host=t.getString("host"); if(!android.util.Patterns.IP_ADDRESS.matcher(host).matches() || !host.matches("[0-9.]+") || t.getInt("port")<1 || t.getInt("port")>65535 || !t.getString("pin").matches("[0-9a-f]{64}") || !t.getString("key").matches("[A-Za-z0-9_-]{43}")) throw new IOException();
    }
    private static String fingerprint(X509Certificate cert) throws Exception {
        StringBuilder s=new StringBuilder(); for(byte b: MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())) s.append(String.format(Locale.ROOT,"%02x",b&255)); return s.toString();
    }
    private static JSONObject snapshot(JSONObject t) throws Exception {
        validate(t); final String pin=t.getString("pin");
        X509TrustManager trust=new X509TrustManager(){
            public X509Certificate[] getAcceptedIssuers(){return new X509Certificate[0];}
            public void checkClientTrusted(X509Certificate[] c,String a) throws CertificateException { throw new CertificateException(); }
            public void checkServerTrusted(X509Certificate[] c,String a) throws CertificateException {
                try { c[0].checkValidity(); if(!pin.equals(fingerprint(c[0]))) throw new CertificateException(); }
                catch(Exception e){throw new CertificateException(e);}
            }
        };
        SSLContext ssl=SSLContext.getInstance("TLS"); ssl.init(null,new TrustManager[]{trust},null);
        HttpsURLConnection c=(HttpsURLConnection)new URL("https",t.getString("host"),t.getInt("port"),"/v1/status").openConnection(java.net.Proxy.NO_PROXY);
        try {
            c.setSSLSocketFactory(ssl.getSocketFactory()); c.setHostnameVerifier((host,session)->{try{return pin.equals(fingerprint((X509Certificate)session.getPeerCertificates()[0]));}catch(Exception e){return false;}});
            c.setInstanceFollowRedirects(false); c.setUseCaches(false); c.setConnectTimeout(3500); c.setReadTimeout(3500);
            c.setRequestProperty("Authorization","Bearer "+t.getString("key")); if(c.getResponseCode()!=200) throw new IOException(); return new JSONObject(read(c.getInputStream(),16384));
        } finally { c.disconnect(); }
    }
    protected void onResume(){ super.onResume(); final long gen=++generation; worker=Executors.newSingleThreadScheduledExecutor();
        worker.scheduleWithFixedDelay(()->{
            String ticket=getPreferences(0).getString("ticket",null); String text; String observed=null;
            try {
                if(ticket==null) throw new IOException(); JSONObject s=snapshot(new JSONObject(ticket)); String when=stamp(s.getLong("at"));
                String state=s.optString("attention", ""); String attention=state.equals("waiting")?"Нужен Андрей":state.equals("running")?"Агент работает":state.equals("done")?"Задача завершена":"Луми · нет свежего статуса";
                StringBuilder b=new StringBuilder(attention).append("\n\nРАБОЧЕЕ МЕСТО\n").append(when).append("\n\nCPU  ").append(s.getDouble("cpu")).append("%     RAM  ").append(s.getDouble("ram")).append("%\nСвободно  ").append(s.getLong("free")/(1L<<30)).append(" ГиБ");
                JSONArray net=s.optJSONArray("network"); if(net!=null) b.append("\nСеть ↓ ").append(net.getLong(0)/1024).append("   ↑ ").append(net.getLong(1)/1024).append(" КиБ/с");
                b.append("\n\nCODEX · ОСТАТОК\n"); JSONArray q=s.getJSONArray("quota"); if(q.length()==0) b.append("Нет данных");
                else { long updated=s.getLong("quotaAt"); b.append(s.getLong("at")-updated>180?"Устарело · ":"Обновлено · ").append(stamp(updated)); }
                for(int i=0;i<q.length();i++){JSONObject w=q.getJSONObject(i); int m=w.getInt("minutes"); b.append("\n").append(m==10080?"Неделя":m==300?"5 часов":m+" мин").append(": ").append(w.getDouble("remaining")).append("%"); if(!w.isNull("reset")) b.append("\nСброс · ").append(stamp(w.getLong("reset"))); }
                text=b.toString(); observed=when;
            } catch(Exception e){text=ticket==null?"Выбери билет сопряжения с Mac":"Mac не на связи / сопряжение не подтверждено";}
            final String result=text, at=observed; runOnUiThread(()->{if(generation!=gen)return; if(at!=null)last=at; view.setText(result+(at==null&&!last.isEmpty()?"\nПоследнее обновление: "+last:""));});
        },0,5,TimeUnit.SECONDS);
    }
    protected void onPause(){ ++generation; worker.shutdownNow(); super.onPause(); }
}
