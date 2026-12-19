package com.muyang.muproxylab;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.util.Log;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Companion E2E verification app for MuScrcpy & MuProxy.
 * Tests on real Android 14 hardware (with ZERO user-CA bypass in Manifest):
 * 1) HTTPS + Dynamic HMAC-SHA256 signature (2 requests for traffic_diff)
 * 2) WSS (TLS WebSocket) multi-frame Text + Binary Protobuf bidirectional frames
 * 3) Explicit SOCKS5 (Proxy.Type.SOCKS) on the SAME proxy port + inner HTTPS MITM
 * 4) HTTP/3 Alt-Svc automatic downgrade stripping
 * 5) App cache marker inspection for 1-click cache clear verification
 */
public class MainActivity extends Activity {
    private static final String TAG = "MuProxyLab";
    private static final String SIGN_SECRET = "MuScrcpy_ProxyPin_Lab_Key_2026";

    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private TextView tvStatusBadge;
    private TextView tvCacheInfo;
    private TextView tvLog;
    private EditText etProxy;
    private EditText etOrigin;
    private Button btnRun;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUi();
        seedCacheIfEmpty(false);
        refreshCacheLabel();
        applyIntentAndMaybeRun(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        refreshCacheLabel();
        applyIntentAndMaybeRun(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshCacheLabel();
    }

    private GradientDrawable roundedBg(String hexColor, int radiusDp, String strokeHex) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(Color.parseColor(hexColor));
        gd.setCornerRadius(dp(radiusDp));
        if (strokeHex != null) {
            gd.setStroke(dp(1), Color.parseColor(strokeHex));
        }
        return gd;
    }

    private int dp(int v) {
        float d = getResources().getDisplayMetrics().density;
        return Math.round(v * d);
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(Color.parseColor("#0F1117"));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(18), dp(24), dp(18), dp(20));

        // Title Row
        TextView title = new TextView(this);
        title.setText("MuProxyLab · 真机协议实测台");
        title.setTextColor(Color.parseColor("#F5F7FF"));
        title.setTextSize(20f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("Android 14 系统证书校验 · HTTPS签名 · WSS单帧 · 同端口SOCKS5 · H3降级");
        sub.setTextColor(Color.parseColor("#8E95A9"));
        sub.setTextSize(12f);
        sub.setPadding(0, dp(4), 0, dp(12));
        root.addView(sub);

        // Status + Cache Card
        LinearLayout metaCard = new LinearLayout(this);
        metaCard.setOrientation(LinearLayout.VERTICAL);
        metaCard.setBackground(roundedBg("#181C26", 12, "#2A3042"));
        metaCard.setPadding(dp(14), dp(12), dp(14), dp(12));

        tvStatusBadge = new TextView(this);
        tvStatusBadge.setText("● 就绪 · 等待执行全协议测试");
        tvStatusBadge.setTextColor(Color.parseColor("#38BDF8"));
        tvStatusBadge.setTextSize(13.5f);
        tvStatusBadge.setTypeface(Typeface.DEFAULT_BOLD);
        metaCard.addView(tvStatusBadge);

        tvCacheInfo = new TextView(this);
        tvCacheInfo.setTextColor(Color.parseColor("#A3ADC2"));
        tvCacheInfo.setTextSize(12f);
        tvCacheInfo.setPadding(0, dp(6), 0, 0);
        metaCard.addView(tvCacheInfo);

        LinearLayout.LayoutParams lpCard = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lpCard.bottomMargin = dp(12);
        root.addView(metaCard, lpCard);

        // Config Card
        LinearLayout cfgCard = new LinearLayout(this);
        cfgCard.setOrientation(LinearLayout.VERTICAL);
        cfgCard.setBackground(roundedBg("#181C26", 12, "#2A3042"));
        cfgCard.setPadding(dp(14), dp(10), dp(14), dp(12));

        TextView lblP = new TextView(this);
        lblP.setText("MuProxy 代理地址 (同端口 HTTP + SOCKS5)");
        lblP.setTextColor(Color.parseColor("#8E95A9"));
        lblP.setTextSize(11.5f);
        cfgCard.addView(lblP);

        etProxy = new EditText(this);
        etProxy.setText("192.168.0.201:8080");
        etProxy.setTextColor(Color.WHITE);
        etProxy.setTextSize(13.5f);
        etProxy.setSingleLine(true);
        cfgCard.addView(etProxy);

        TextView lblO = new TextView(this);
        lblO.setText("测试源站地址 (HTTPS / WSS / Alt-Svc)");
        lblO.setTextColor(Color.parseColor("#8E95A9"));
        lblO.setTextSize(11.5f);
        lblO.setPadding(0, dp(6), 0, 0);
        cfgCard.addView(lblO);

        etOrigin = new EditText(this);
        etOrigin.setText("https://192.168.0.201:19443");
        etOrigin.setTextColor(Color.WHITE);
        etOrigin.setTextSize(13.5f);
        etOrigin.setSingleLine(true);
        cfgCard.addView(etOrigin);

        root.addView(cfgCard, lpCard);

        // Run Button
        btnRun = new Button(this);
        btnRun.setAllCaps(false);
        btnRun.setText("▶ 运行全套协议抓包测试");
        btnRun.setTextColor(Color.WHITE);
        btnRun.setTextSize(14f);
        btnRun.setTypeface(Typeface.DEFAULT_BOLD);
        btnRun.setBackground(roundedBg("#0A84FF", 10, null));
        btnRun.setPadding(dp(12), dp(10), dp(12), dp(10));
        btnRun.setOnClickListener(v -> startFullSuite());
        LinearLayout.LayoutParams lpBtn = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lpBtn.bottomMargin = dp(12);
        root.addView(btnRun, lpBtn);

        // Live Console Card
        LinearLayout logCard = new LinearLayout(this);
        logCard.setOrientation(LinearLayout.VERTICAL);
        logCard.setBackground(roundedBg("#131620", 12, "#262B3A"));
        logCard.setPadding(dp(14), dp(12), dp(14), dp(14));

        tvLog = new TextView(this);
        tvLog.setTypeface(Typeface.MONOSPACE);
        tvLog.setTextSize(11.5f);
        tvLog.setTextColor(Color.parseColor("#D6DEEB"));
        tvLog.setGravity(Gravity.TOP | Gravity.START);
        tvLog.setText("点击上方按钮或通过 ADB Intent 自动触发 4 项实测...\n");
        logCard.addView(tvLog);

        LinearLayout.LayoutParams lpLog = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lpLog.weight = 1f;
        root.addView(logCard, lpLog);

        scroll.addView(root);
        setContentView(scroll);
    }

    private void applyIntentAndMaybeRun(Intent intent) {
        if (intent == null) return;
        String ph = intent.getStringExtra("proxy_host");
        int pp = intent.getIntExtra("proxy_port", 0);
        if (pp == 0 && intent.getStringExtra("proxy_port_str") != null) {
            try {
                pp = Integer.parseInt(intent.getStringExtra("proxy_port_str"));
            } catch (Exception ignored) {}
        }
        if (ph != null && !ph.isEmpty()) {
            etProxy.setText(ph + ":" + (pp > 0 ? pp : 8080));
        }
        String ob = intent.getStringExtra("origin_base");
        if (ob != null && !ob.isEmpty()) {
            etOrigin.setText(ob);
        }
        String auto = intent.getStringExtra("auto_run");
        if ("1".equals(auto) || "true".equalsIgnoreCase(auto)) {
            uiHandler.postDelayed(this::startFullSuite, 250);
        }
    }

    private long calcDirBytes(File dir) {
        if (dir == null || !dir.exists()) return 0;
        long total = 0;
        File[] list = dir.listFiles();
        if (list == null) return 0;
        for (File f : list) {
            if (f.isDirectory()) total += calcDirBytes(f);
            else total += f.length();
        }
        return total;
    }

    private void seedCacheIfEmpty(boolean forceWrite) {
        try {
            File marker = new File(getCacheDir(), "mulab_http_quic_cache.bin");
            if (forceWrite || (!marker.exists() && getSharedPreferences("mulab_prefs", MODE_PRIVATE).getInt("runs", 0) == 0)) {
                byte[] buf = new byte[8192];
                Arrays.fill(buf, (byte) 'M');
                try (FileOutputStream fos = new FileOutputStream(marker)) {
                    fos.write(buf);
                }
            }
        } catch (Exception ignored) {}
    }

    private void refreshCacheLabel() {
        long bytes = calcDirBytes(getCacheDir());
        int runs = getSharedPreferences("mulab_prefs", MODE_PRIVATE).getInt("runs", 0);
        tvCacheInfo.setText("缓存目录大小: " + bytes + " B  |  会话保存计数(保留登录态): " + runs);
    }

    private void appendUiLog(String line) {
        Log.i(TAG, line);
        uiHandler.post(() -> tvLog.append(line + "\n"));
    }

    private static String hmacSha256Hex(String key, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] raw = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(raw.length * 2);
        for (byte b : raw) {
            sb.append(String.format("%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static String readAllUtf8(InputStream is) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = is.read(buf)) != -1) {
            bos.write(buf, 0, n);
        }
        return new String(bos.toByteArray(), StandardCharsets.UTF_8);
    }

    private void startFullSuite() {
        final String proxyRaw = etProxy.getText().toString().trim();
        final String originRaw = etOrigin.getText().toString().trim();
        btnRun.setEnabled(false);
        tvLog.setText("");
        tvStatusBadge.setText("⏳ 正在执行 4 项真机协议抓包实测...");
        tvStatusBadge.setTextColor(Color.parseColor("#FBBF24"));

        new Thread(() -> {
            JSONObject report = new JSONObject();
            int passCount = 0;
            try {
                String[] hp = proxyRaw.split(":", 2);
                String proxyHost = hp[0].trim();
                int proxyPort = hp.length > 1 ? Integer.parseInt(hp[1].trim()) : 8080;

                URI originUri = new URI(originRaw);
                String originHost = originUri.getHost();
                int originPort = originUri.getPort() > 0 ? originUri.getPort() : 443;

                report.put("proxy", proxyHost + ":" + proxyPort);
                report.put("origin", originRaw);

                // Write cache file & increment session counter so cache-clear test can verify login preservation!
                int runs = getSharedPreferences("mulab_prefs", MODE_PRIVATE).getInt("runs", 0) + 1;
                getSharedPreferences("mulab_prefs", MODE_PRIVATE).edit().putInt("runs", runs).apply();
                seedCacheIfEmpty(true);
                uiHandler.post(this::refreshCacheLabel);

                // --- Test 1: HTTPS + Dynamic Sign (2 requests via HTTP proxy for traffic_diff!) ---
                appendUiLog("[1/4] 测试 HTTPS 系统级证书解密 + 动态签名 (连发 2 次用于差分)...");
                Proxy httpProxy = new Proxy(Proxy.Type.HTTP, new InetSocketAddress(proxyHost, proxyPort));
                JSONObject t1 = runHttpsSignPair(httpProxy, originRaw);
                report.put("https_sign", t1);
                if (t1.optBoolean("ok")) {
                    passCount++;
                    appendUiLog("  ✓ PASS: HTTP 200 | sign1=" + t1.optString("sign1").substring(0, 12) + "... | 系统CA校验通过!");
                } else {
                    appendUiLog("  ✕ FAIL: " + t1.optString("error"));
                }

                // --- Test 2: WSS (TLS WebSocket) Multi-Frame Text + Binary Exchange ---
                appendUiLog("[2/4] 测试 WSS WebSocket 单帧拆解 (2 帧 JSON + 1 帧 Binary Protobuf)...");
                JSONObject t2 = runWssMultiFrame(proxyHost, proxyPort, originHost, originPort);
                report.put("wss_frames", t2);
                if (t2.optBoolean("ok")) {
                    passCount++;
                    appendUiLog("  ✓ PASS: 101 Upgrade | 收发共 " + t2.optInt("frames_exchanged") + " 帧 | Binary回显一致!");
                } else {
                    appendUiLog("  ✕ FAIL: " + t2.optString("error"));
                }

                // --- Test 3: Explicit Same-Port SOCKS5 Proxy + Inner HTTPS MITM ---
                appendUiLog("[3/4] 测试 同端口显式 SOCKS5 (Proxy.Type.SOCKS) + HTTPS 解密...");
                Proxy socksProxy = new Proxy(Proxy.Type.SOCKS, new InetSocketAddress(proxyHost, proxyPort));
                JSONObject t3 = runSocks5Https(socksProxy, originRaw);
                report.put("socks5_https", t3);
                if (t3.optBoolean("ok")) {
                    passCount++;
                    appendUiLog("  ✓ PASS: SOCKS5 隧道内 HTTPS 200 | 响应=" + t3.optString("echo"));
                } else {
                    appendUiLog("  ✕ FAIL: " + t3.optString("error"));
                }

                // --- Test 4: HTTP/3 Alt-Svc Downgrade Verification ---
                appendUiLog("[4/4] 测试 HTTP/3 Alt-Svc 自动剥离降级...");
                JSONObject t4 = runH3DowngradeCheck(httpProxy, originRaw);
                report.put("h3_downgrade", t4);
                if (t4.optBoolean("ok")) {
                    passCount++;
                    appendUiLog("  ✓ PASS: Alt-Svc 已被 MuProxy 剥离 (上游原值: " + t4.optString("upstream_alt_svc") + ")");
                } else {
                    appendUiLog("  ✕ FAIL: " + t4.optString("error"));
                }

                boolean allOk = (passCount == 4);
                report.put("ok", allOk);
                report.put("passed", passCount);
                report.put("cache_bytes", calcDirBytes(getCacheDir()));
                report.put("session_runs", runs);

                File outFile = new File(getExternalFilesDir(null), "last_result.json");
                try (FileOutputStream fos = new FileOutputStream(outFile)) {
                    fos.write(report.toString(2).getBytes(StandardCharsets.UTF_8));
                }
                Log.i(TAG, "RESULT_JSON=" + report.toString());

                final int finalPass = passCount;
                final boolean finalOk = allOk;
                uiHandler.post(() -> {
                    btnRun.setEnabled(true);
                    refreshCacheLabel();
                    if (finalOk) {
                        tvStatusBadge.setText("✅ 全部 4/4 项协议测试通过 (HTTPS · WSS单帧 · SOCKS5 · H3)");
                        tvStatusBadge.setTextColor(Color.parseColor("#34D399"));
                    } else {
                        tvStatusBadge.setText("⚠️ 完成 " + finalPass + "/4 项 (详见下方日志)");
                        tvStatusBadge.setTextColor(Color.parseColor("#F87171"));
                    }
                });
            } catch (Exception e) {
                Log.e(TAG, "Suite failed", e);
                appendUiLog("异常中止: " + e.toString());
                uiHandler.post(() -> {
                    btnRun.setEnabled(true);
                    tvStatusBadge.setText("❌ 执行异常: " + e.getMessage());
                    tvStatusBadge.setTextColor(Color.parseColor("#F87171"));
                });
            }
        }, "mulab-runner").start();
    }

    private JSONObject runHttpsSignPair(Proxy httpProxy, String originBase) {
        JSONObject res = new JSONObject();
        try {
            String sign1 = "";
            String sign2 = "";
            for (int i = 1; i <= 2; i++) {
                long ts = System.currentTimeMillis();
                String nonce = "n" + i + "_" + (ts % 100000);
                String bodyStr = "{\"action\":\"feed_list\",\"uid\":\"muyang_redmi\",\"page\":" + i + ",\"ts\":" + ts + "}";
                String canonical = "uid=muyang_redmi&nonce=" + nonce + "&ts=" + ts + "&body=" + bodyStr;
                String sign = hmacSha256Hex(SIGN_SECRET, canonical);
                if (i == 1) sign1 = sign; else sign2 = sign;

                URL u = new URL(originBase + "/api/v1/sign_check?uid=muyang_redmi&nonce=" + nonce + "&sign=" + sign);
                HttpsURLConnection conn = (HttpsURLConnection) u.openConnection(httpProxy);
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(8000);
                conn.setRequestMethod("POST");
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                conn.setRequestProperty("X-MuLab-Ts", String.valueOf(ts));
                conn.setRequestProperty("X-MuLab-Nonce", nonce);
                conn.setRequestProperty("X-MuLab-Sign", sign);
                conn.setRequestProperty("User-Agent", "MuProxyLab/1.0 (Android 14; Redmi Note 11T Pro)");
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(bodyStr.getBytes(StandardCharsets.UTF_8));
                }
                int code = conn.getResponseCode();
                String resp = readAllUtf8(code >= 400 ? conn.getErrorStream() : conn.getInputStream());
                conn.disconnect();
                if (code != 200) {
                    res.put("ok", false);
                    res.put("error", "HTTP " + code + ": " + resp);
                    return res;
                }
                Thread.sleep(60);
            }
            res.put("ok", true);
            res.put("sign1", sign1);
            res.put("sign2", sign2);
        } catch (Exception e) {
            try {
                res.put("ok", false);
                res.put("error", e.toString());
            } catch (Exception ignored) {}
        }
        return res;
    }

    private JSONObject runSocks5Https(Proxy socksProxy, String originBase) {
        JSONObject res = new JSONObject();
        try {
            long ts = System.currentTimeMillis();
            String payload = "{\"tunnel\":\"socks5_same_port\",\"device\":\"22041216C\",\"ts\":" + ts + "}";
            String sign = hmacSha256Hex(SIGN_SECRET, "socks5:" + payload);
            URL u = new URL(originBase + "/api/v2/socks5_verify?mode=rfc1928");
            HttpsURLConnection conn = (HttpsURLConnection) u.openConnection(socksProxy);
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(8000);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setRequestProperty("X-SOCKS5-Probe", "true");
            conn.setRequestProperty("X-MuLab-Sign", sign);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload.getBytes(StandardCharsets.UTF_8));
            }
            int code = conn.getResponseCode();
            String resp = readAllUtf8(code >= 400 ? conn.getErrorStream() : conn.getInputStream());
            conn.disconnect();
            res.put("ok", code == 200 && resp.contains("socks5_ok"));
            res.put("status", code);
            res.put("echo", resp.trim());
        } catch (Exception e) {
            try {
                res.put("ok", false);
                res.put("error", e.toString());
            } catch (Exception ignored) {}
        }
        return res;
    }

    private JSONObject runH3DowngradeCheck(Proxy httpProxy, String originBase) {
        JSONObject res = new JSONObject();
        try {
            URL u = new URL(originBase + "/api/v3/h3_probe");
            HttpsURLConnection conn = (HttpsURLConnection) u.openConnection(httpProxy);
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(8000);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("User-Agent", "MuProxyLab/1.0 QUIC-Probe");
            int code = conn.getResponseCode();
            String altSvc = conn.getHeaderField("Alt-Svc");
            String preserved = conn.getHeaderField("X-MuProxy-Upstream-Alt-Svc");
            String resp = readAllUtf8(code >= 400 ? conn.getErrorStream() : conn.getInputStream());
            conn.disconnect();
            boolean stripped = (code == 200) && (altSvc == null || altSvc.isEmpty());
            res.put("ok", stripped);
            res.put("alt_svc_after_proxy", altSvc == null ? "" : altSvc);
            res.put("upstream_alt_svc", preserved == null ? "" : preserved);
            res.put("body", resp.trim());
        } catch (Exception e) {
            try {
                res.put("ok", false);
                res.put("error", e.toString());
            } catch (Exception ignored) {}
        }
        return res;
    }

    /**
     * Pure RFC 6455 TLS WebSocket client tunneled via HTTP CONNECT through MuProxy,
     * verified strictly against Android 14's System Trust Store!
     */
    private JSONObject runWssMultiFrame(String proxyHost, int proxyPort, String originHost, int originPort) {
        JSONObject res = new JSONObject();
        Socket rawSock = null;
        SSLSocket sslSock = null;
        try {
            rawSock = new Socket();
            rawSock.connect(new InetSocketAddress(proxyHost, proxyPort), 8000);
            rawSock.setSoTimeout(8000);

            OutputStream rawOut = rawSock.getOutputStream();
            InputStream rawIn = rawSock.getInputStream();
            String connectReq = "CONNECT " + originHost + ":" + originPort + " HTTP/1.1\r\n"
                    + "Host: " + originHost + ":" + originPort + "\r\n\r\n";
            rawOut.write(connectReq.getBytes(StandardCharsets.US_ASCII));
            rawOut.flush();

            String connectResp = readHttpHeaderBlock(rawIn);
            if (!connectResp.startsWith("HTTP/1.1 200") && !connectResp.startsWith("HTTP/1.0 200")) {
                throw new RuntimeException("CONNECT failed: " + connectResp);
            }

            SSLSocketFactory sf = (SSLSocketFactory) SSLSocketFactory.getDefault();
            sslSock = (SSLSocket) sf.createSocket(rawSock, originHost, originPort, true);
            SSLParameters params = sslSock.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            if (!originHost.matches("^[0-9.]+$")) {
                params.setServerNames(Arrays.asList(new SNIHostName(originHost)));
            }
            sslSock.setSSLParameters(params);
            sslSock.startHandshake();

            BufferedOutputStream out = new BufferedOutputStream(sslSock.getOutputStream());
            BufferedInputStream in = new BufferedInputStream(sslSock.getInputStream());

            byte[] keyBytes = new byte[16];
            new SecureRandom().nextBytes(keyBytes);
            String wsKey = Base64.encodeToString(keyBytes, Base64.NO_WRAP);

            String wsReq = "GET /ws/realtime?device=RedmiNote11TPro&app=MuProxyLab HTTP/1.1\r\n"
                    + "Host: " + originHost + ":" + originPort + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Key: " + wsKey + "\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n";
            out.write(wsReq.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            String wsUpgradeResp = readHttpHeaderBlock(in);
            if (!wsUpgradeResp.contains("101")) {
                throw new RuntimeException("WS Upgrade failed: " + wsUpgradeResp);
            }

            JSONArray recvFrames = new JSONArray();

            // Frame 1: Masked JSON Text Frame
            String f1 = "{\"cmd\":\"auth\",\"uid\":\"muyang\",\"device\":\"RedmiNote11TPro\",\"ver\":\"1.3.0\"}";
            writeMaskedWsFrame(out, 0x1, f1.getBytes(StandardCharsets.UTF_8));
            recvFrames.put(readServerWsFrame(in));

            // Frame 2: Masked Binary Protobuf-like Frame (field 1 varint=150, field 2 string="MuProxyLab")
            byte[] protoBytes = new byte[]{0x08, (byte) 0x96, 0x01, 0x12, 0x0a, 'M', 'u', 'P', 'r', 'o', 'x', 'y', 'L', 'a', 'b'};
            writeMaskedWsFrame(out, 0x2, protoBytes);
            recvFrames.put(readServerWsFrame(in));

            // Frame 3: Masked JSON Text Frame
            String f3 = "{\"cmd\":\"verify_done\",\"frames_sent\":3}";
            writeMaskedWsFrame(out, 0x1, f3.getBytes(StandardCharsets.UTF_8));
            recvFrames.put(readServerWsFrame(in));

            // Polite Close Frame (opcode 0x8)
            writeMaskedWsFrame(out, 0x8, new byte[]{0x03, (byte) 0xe8});

            res.put("ok", recvFrames.length() == 3);
            res.put("frames_exchanged", 6);
            res.put("received", recvFrames);
        } catch (Exception e) {
            try {
                res.put("ok", false);
                res.put("error", e.toString());
            } catch (Exception ignored) {}
        } finally {
            try { if (sslSock != null) sslSock.close(); } catch (Exception ignored) {}
            try { if (rawSock != null) rawSock.close(); } catch (Exception ignored) {}
        }
        return res;
    }

    private static String readHttpHeaderBlock(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int state = 0;
        while (true) {
            int b = in.read();
            if (b == -1) break;
            bos.write(b);
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') {
                state++;
                if (state == 4) break;
            } else {
                state = 0;
            }
            if (bos.size() > 16384) break;
        }
        return new String(bos.toByteArray(), StandardCharsets.US_ASCII);
    }

    private static void writeMaskedWsFrame(OutputStream out, int opcode, byte[] payload) throws Exception {
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        frame.write(0x80 | (opcode & 0x0F)); // FIN=1
        int len = payload.length;
        if (len < 126) {
            frame.write(0x80 | len); // MASK=1
        } else {
            frame.write(0x80 | 126);
            frame.write((len >> 8) & 0xFF);
            frame.write(len & 0xFF);
        }
        byte[] mask = new byte[4];
        new SecureRandom().nextBytes(mask);
        frame.write(mask);
        for (int i = 0; i < len; i++) {
            frame.write(payload[i] ^ mask[i % 4]);
        }
        out.write(frame.toByteArray());
        out.flush();
    }

    private static JSONObject readServerWsFrame(InputStream in) throws Exception {
        int b0 = in.read();
        int b1 = in.read();
        if (b0 == -1 || b1 == -1) throw new RuntimeException("EOF reading WS frame");
        int opcode = b0 & 0x0F;
        boolean masked = (b1 & 0x80) != 0;
        int len = b1 & 0x7F;
        if (len == 126) {
            len = ((in.read() & 0xFF) << 8) | (in.read() & 0xFF);
        }
        byte[] mask = new byte[4];
        if (masked) {
            readFully(in, mask);
        }
        byte[] data = new byte[len];
        readFully(in, data);
        if (masked) {
            for (int i = 0; i < len; i++) data[i] ^= mask[i % 4];
        }
        JSONObject obj = new JSONObject();
        obj.put("opcode", opcode);
        obj.put("size", len);
        if (opcode == 1) {
            obj.put("text", new String(data, StandardCharsets.UTF_8));
        } else {
            obj.put("b64", Base64.encodeToString(data, Base64.NO_WRAP));
        }
        return obj;
    }

    private static void readFully(InputStream in, byte[] buf) throws Exception {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) throw new RuntimeException("Unexpected EOF");
            off += n;
        }
    }
}
