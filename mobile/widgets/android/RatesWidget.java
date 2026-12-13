package kz.zarplata.app;

// Виджет «Курсы валют» на рабочем столе Android: курс Нацбанка РК с нашего сервера.
// Обновляется раз в 30 минут (чаще Android не даёт) и по нажатию на ⟳.

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.widget.RemoteViews;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.text.DecimalFormat;
import java.text.DecimalFormatSymbols;
import java.util.Locale;

public class RatesWidget extends AppWidgetProvider {
    static final String API = "https://zarplata-production-0275.up.railway.app/api/rates";
    static final String REFRESH = "kz.zarplata.app.RATES_REFRESH";
    static final String[] CODES = {"USD", "EUR", "RUB", "CNY"};
    static final String[] SIGNS = {"$", "€", "₽", "¥"};
    static final int[] ROW_CODE = {R.id.c1, R.id.c2, R.id.c3, R.id.c4};
    static final int[] ROW_VAL = {R.id.v1, R.id.v2, R.id.v3, R.id.v4};
    static final int[] ROW_CHG = {R.id.d1, R.id.d2, R.id.d3, R.id.d4};

    @Override
    public void onUpdate(Context ctx, AppWidgetManager mgr, int[] ids) {
        refresh(ctx, mgr, ids);
    }

    @Override
    public void onReceive(Context ctx, Intent intent) {
        super.onReceive(ctx, intent);
        if (REFRESH.equals(intent.getAction())) {
            AppWidgetManager mgr = AppWidgetManager.getInstance(ctx);
            refresh(ctx, mgr, mgr.getAppWidgetIds(new ComponentName(ctx, RatesWidget.class)));
        }
    }

    void refresh(Context ctx, AppWidgetManager mgr, int[] ids) {
        final PendingResult pr = goAsync();
        final Context app = ctx.getApplicationContext();
        new Thread(() -> {
            SharedPreferences sp = app.getSharedPreferences("rates_widget", Context.MODE_PRIVATE);
            String json = null;
            try {
                json = fetch();
                sp.edit().putString("json", json).apply();
            } catch (Exception e) {
                json = sp.getString("json", null); // нет интернета — показываем последние
            }
            for (int id : ids) mgr.updateAppWidget(id, views(app, json));
            pr.finish();
        }).start();
    }

    static String fetch() throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(API).openConnection();
        c.setConnectTimeout(10000);
        c.setReadTimeout(10000);
        try {
            if (c.getResponseCode() != 200) throw new Exception("HTTP " + c.getResponseCode());
            StringBuilder sb = new StringBuilder();
            BufferedReader r = new BufferedReader(new InputStreamReader(c.getInputStream(), "UTF-8"));
            String line;
            while ((line = r.readLine()) != null) sb.append(line);
            return sb.toString();
        } finally {
            c.disconnect();
        }
    }

    static String fmt(double v) {
        DecimalFormatSymbols s = new DecimalFormatSymbols(new Locale("ru"));
        s.setGroupingSeparator(' ');
        return new DecimalFormat(v < 1 ? "0.0000" : "#,##0.00", s).format(v);
    }

    static RemoteViews views(Context ctx, String json) {
        RemoteViews v = new RemoteViews(ctx.getPackageName(), R.layout.rates_widget);
        // нажатие на виджет открывает приложение, на ⟳ — обновляет
        Intent open = ctx.getPackageManager().getLaunchIntentForPackage(ctx.getPackageName());
        if (open != null) v.setOnClickPendingIntent(R.id.root, PendingIntent.getActivity(ctx, 0, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        Intent ref = new Intent(ctx, RatesWidget.class).setAction(REFRESH);
        v.setOnClickPendingIntent(R.id.refresh, PendingIntent.getBroadcast(ctx, 1, ref, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        try {
            JSONObject o = new JSONObject(json), rates = o.getJSONObject("rates");
            v.setTextViewText(R.id.title, "Курс НБ РК · " + o.optString("date", "").replace(".20", "."));
            for (int i = 0; i < CODES.length; i++) {
                JSONObject r = rates.optJSONObject(CODES[i]);
                v.setTextViewText(ROW_CODE[i], SIGNS[i] + " " + CODES[i]);
                if (r == null) { v.setTextViewText(ROW_VAL[i], "—"); v.setTextViewText(ROW_CHG[i], ""); continue; }
                double val = r.getDouble("kzt"), ch = r.optDouble("change", 0);
                v.setTextViewText(ROW_VAL[i], fmt(val) + " ₸");
                boolean up = ch > 0.00005, down = ch < -0.00005;
                v.setTextViewText(ROW_CHG[i], up ? "▲ " + fmt(ch) : down ? "▼ " + fmt(-ch) : "•");
                v.setTextColor(ROW_CHG[i], up ? 0xFF2E9E50 : down ? 0xFFD93025 : 0xFF8A8F98);
            }
        } catch (Exception e) {
            v.setTextViewText(R.id.title, "Курсы: нет связи");
        }
        return v;
    }
}
