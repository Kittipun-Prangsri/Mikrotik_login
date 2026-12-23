require("dotenv").config();

const express = require("express");
const session = require("express-session");
const axios = require("axios");
const crypto = require("crypto");
const path = require("path");
const net = require("net");
const { ensureHotspotUser, getSyncCommands, queueSyncCommand, execMikrotik } = require("./mikrotik");

const app = express();

const pendingAuth = new Map();

app.set("trust proxy", 1);

const PORT = process.env.PORT || 3000;

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(
    session({
        secret: process.env.SESSION_SECRET,
        resave: false,
        saveUninitialized: false,
        proxy: true,
        cookie: {
            secure: true,
            httpOnly: true,
            sameSite: "lax",
            maxAge: 30 * 60 * 1000,
        },
    })
);

app.use(express.static("public"));

app.use((req, res, next) => {
    const start = Date.now();
    res.on("finish", () => {
        console.log(`[${new Date().toLocaleTimeString()}] ${req.method} ${req.originalUrl} -> ${res.statusCode} (${Date.now() - start}ms)`);
    });
    next();
});


// ======================================================
// HOME
// ======================================================

app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "preview.html"));
});

app.get("/preview", (req, res) => {
    res.sendFile(path.join(__dirname, "preview.html"));
});

// ======================================================
// MIKROTIK HTTP PULL SYNC
// ======================================================

app.get("/api/mikrotik/sync", (req, res) => {
    const token = req.query.token;
    const expectedToken = process.env.SESSION_SECRET;
    if (!expectedToken || token !== expectedToken) {
        return res.status(403).type("text/plain").send("# Forbidden\n");
    }
    const cmds = getSyncCommands();
    if (!cmds) {
        return res.type("text/plain").send("# No pending commands\n");
    }
    console.log(`[MikroTik Sync] Dispatching commands to router:\n${cmds}`);
    res.type("text/plain").send(cmds + "\n");
});

// ======================================================
// HELPERS: INPUT VALIDATION & ESCAPING
// ======================================================
// ค่าจาก URL ถูกนำไปใส่ในคำสั่ง RouterOS และ HTML จึงต้องตรวจก่อนใช้ทุกครั้ง

const DEFAULT_DST = "https://khostime.site";

function defaultLinkLogin() {
    return `http://${process.env.HOTSPOT_HOST || '192.168.2.1'}/login`;
}

function cleanMacAddress(value) {
    if (typeof value !== "string") return "";
    const mac = value.trim();
    return /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/.test(mac) ? mac.toUpperCase() : "";
}

function cleanIpAddress(value) {
    if (typeof value !== "string") return "";
    const ip = value.trim();
    return net.isIPv4(ip) ? ip : "";
}

function parseHttpUrl(value) {
    if (typeof value !== "string") return null;
    try {
        const url = new URL(value);
        return (url.protocol === "http:" || url.protocol === "https:") ? url : null;
    } catch (e) {
        return null;
    }
}

// รับเฉพาะหน้า /login ของเราเตอร์: HOTSPOT_HOST, IP วง LAN หรือชื่อใน HOTSPOT_ALLOWED_HOSTS
function cleanLinkLoginUrl(value) {
    const url = parseHttpUrl(value);
    if (url && !url.username && !url.password && url.pathname === "/login") {
        const host = url.hostname;
        const allowed = [process.env.HOTSPOT_HOST, ...(process.env.HOTSPOT_ALLOWED_HOSTS || "").split(",")]
            .map((h) => (h || "").trim().toLowerCase())
            .filter(Boolean);
        const isLanIp = net.isIPv4(host) && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host);
        if (isLanIp || allowed.includes(host)) return url.href;
    }
    if (value) console.warn(`[Validation] Rejected link-login: ${JSON.stringify(value)}`);
    return defaultLinkLogin();
}

function cleanDstUrl(value) {
    const url = parseHttpUrl(value);
    return (url && !url.pathname.endsWith("/status")) ? url.href : DEFAULT_DST;
}

function cleanHotspotUsername(value) {
    if (typeof value === "string" && /^[a-zA-Z0-9_\-.@]{1,64}$/.test(value)) return value;
    return process.env.HOTSPOT_USERNAME || "khoswifi";
}

function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, (c) => (
        { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
    ));
}


function applyRouterCommand(cmd) {
    if (!cmd) return;
    queueSyncCommand(cmd);
    execMikrotik(cmd).catch(() => { });
}

// จำกัดจำนวนครั้งที่ MAC เดียวกันขอเน็ตชั่วคราวได้ (เก็บในหน่วยความจำ รีสตาร์ตแล้วนับใหม่)
const PREAUTH_MAX = Number(process.env.PREAUTH_MAX_PER_HOUR) || 3;
const PREAUTH_WINDOW_MS = 60 * 60 * 1000;
const preAuthHistory = new Map(); // MAC -> เวลาที่ได้รับเน็ตชั่วคราว

function takePreAuthQuota(mac) {
    const now = Date.now();
    const recent = (preAuthHistory.get(mac) || []).filter((t) => now - t < PREAUTH_WINDOW_MS);
    const allowed = recent.length < PREAUTH_MAX;
    if (allowed) recent.push(now);
    preAuthHistory.set(mac, recent);
    return allowed;
}

// ล้างรายการที่หมดอายุ ไม่ให้หน่วยความจำโตไปเรื่อยๆ
setInterval(() => {
    const now = Date.now();
    for (const [mac, times] of preAuthHistory) {
        if (times.every((t) => now - t >= PREAUTH_WINDOW_MS)) preAuthHistory.delete(mac);
    }
}, PREAUTH_WINDOW_MS).unref();

function preAuthBypass(mac, state, ip) {
    const cleanMac = cleanMacAddress(mac);
    if (!cleanMac) return;
    const cleanIp = cleanIpAddress(ip);
    const tag = state ? state.substring(0, 8) : "temp";
    if (!takePreAuthQuota(cleanMac)) {
        console.warn(`[PreAuth Bypass] Limit reached (${PREAUTH_MAX}/hour), no temporary internet for ${cleanMac}`);
        return;
    }
    console.log(`[PreAuth Bypass] Giving temporary internet to ${cleanMac} IP:${cleanIp || 'auto'} (PreAuth-${tag})`);

    // 1. Queue MikroTik command to bypass MAC & IP, and reset host state so RouterOS immediately recognizes bypass
    let addCmd = `:do { /ip hotspot ip-binding remove [find mac-address="${cleanMac}" comment~"^PreAuth-"] } on-error={}\n` +
        `/ip hotspot ip-binding add mac-address=${cleanMac} ${cleanIp ? `address=${cleanIp} ` : ''}type=bypassed comment="PreAuth-${tag}"\n` +
        `:do { /ip hotspot host remove [find mac-address="${cleanMac}"] } on-error={}`;
    applyRouterCommand(addCmd);

    // 2. Schedule auto-revoke after 5 minutes if not completed (ให้เวลาผู้ใช้กรอก OTP จนเสร็จ ไม่หลุดตัด Wi-Fi)
    setTimeout(() => {
        console.log(`[PreAuth Bypass] Timeout (5m) reached, removing bypass for ${cleanMac} (PreAuth-${tag})`);
        const removeCmd = `:do { /ip hotspot ip-binding remove [find comment="PreAuth-${tag}"] } on-error={}`;
        applyRouterCommand(removeCmd);
    }, 5 * 60 * 1000);
}

function removePreAuthBypass(mac) {
    const cleanMac = cleanMacAddress(mac);
    if (!cleanMac) return;
    console.log(`[PreAuth Bypass] Authentication completed, revoking temporary bypass for ${cleanMac}`);
    const removeCmd = `:do { /ip hotspot ip-binding remove [find mac-address="${cleanMac}" comment~"^PreAuth-"] } on-error={}`;
    applyRouterCommand(removeCmd);
}


// ======================================================
// HELPERS: JWT & CID EXTRACTION
// ======================================================

function decodeJwt(token) {
    try {
        if (!token || typeof token !== "string") return null;
        const parts = token.split(".");
        if (parts.length !== 3) return null;
        const payload = Buffer.from(parts[1], "base64").toString("utf8");
        return JSON.parse(payload);
    } catch (e) {
        return null;
    }
}

function find13DigitCid(obj) {
    if (!obj) return "";
    if (typeof obj === "string") {
        const digits = obj.replace(/[^0-9]/g, "");
        if (digits.length === 13) return digits;
        return "";
    }
    const priorityKeys = ["cid", "national_id", "citizen_id", "id_card", "idcard", "pid", "sub"];
    for (const key of priorityKeys) {
        if (obj[key] && typeof obj[key] === "string") {
            const digits = obj[key].replace(/[^0-9]/g, "");
            if (digits.length === 13) return digits;
        }
    }
    for (const [k, v] of Object.entries(obj)) {
        if (typeof v === "string") {
            const digits = v.replace(/[^0-9]/g, "");
            if (digits.length === 13) return digits;
        } else if (typeof v === "object" && v !== null) {
            const res = find13DigitCid(v);
            if (res) return res;
        }
    }
    return "";
}


// ======================================================
// HELPER: RENDER SUCCESS HTML
// ======================================================

function renderSuccessHtml({ provider, linklogin, dst, username, password, displayName, position, hospcode, comment, clientIp }) {
    const cleanLinkLogin = cleanLinkLoginUrl(linklogin);
    const cleanDst = cleanDstUrl(dst);
    // สำหรับฝังใน <script>: เป็น string literal และปิดแท็ก script ไม่ได้
    const scriptDst = JSON.stringify(cleanDst).replace(/</g, "\\u003c");
    const isBypassed = clientIp === "192.168.2.254" || clientIp === (process.env.AUTH_SERVER_IP || "192.168.2.254");


    return `
<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ยืนยันตัวตนสำเร็จ - KHOSTIME WiFi</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600;700&family=Prompt:wght@300;400;500;600;700&display=swap" rel="stylesheet">
<style>
    :root {
        --bg: #e8ecf4;
        --card-bg: #e8ecf4;
        --shadow-light: #ffffff;
        --shadow-dark: #c5cbd7;
        --text-dark: #2c3a4e;
        --text-muted: #7b8a9e;
        --accent-green: #059669;
        --primary-blue: #2563eb;
    }

    * {
        box-sizing: border-box;
        margin: 0;
        padding: 0;
        font-family: 'Poppins', 'Prompt', -apple-system, BlinkMacSystemFont, sans-serif;
    }

    body {
        min-height: 100vh;
        background-color: var(--bg);
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 24px 16px;
        color: var(--text-dark);
        position: relative;
        overflow-x: hidden;
    }

    .ambient-shape {
        position: absolute;
        border-radius: 50%;
        background: linear-gradient(135deg, rgba(255,255,255,0.7), rgba(197, 203, 215, 0.4));
        filter: blur(40px);
        z-index: 0;
        pointer-events: none;
    }
    .shape-1 { width: 320px; height: 320px; top: -60px; left: -80px; }
    .shape-2 { width: 260px; height: 260px; bottom: -40px; right: -60px; }

    .neu-card {
        position: relative;
        z-index: 1;
        width: 100%;
        max-width: 380px;
        background: var(--card-bg);
        border-radius: 42px;
        padding: 40px 30px;
        box-shadow: 16px 16px 36px var(--shadow-dark), -16px -16px 36px var(--shadow-light);
        display: flex;
        flex-direction: column;
        align-items: center;
        text-align: center;
    }

    .neu-avatar {
        width: 80px;
        height: 80px;
        border-radius: 50%;
        background: var(--card-bg);
        box-shadow: inset 5px 5px 10px var(--shadow-dark), inset -5px -5px 10px var(--shadow-light);
        display: flex;
        align-items: center;
        justify-content: center;
        margin-bottom: 24px;
        position: relative;
    }

    .neu-avatar-inner {
        width: 58px;
        height: 58px;
        border-radius: 50%;
        background: var(--accent-green);
        box-shadow: 4px 4px 10px rgba(5, 150, 105, 0.3);
        display: flex;
        align-items: center;
        justify-content: center;
    }

    .neu-avatar-inner svg {
        width: 28px;
        height: 28px;
        stroke: #ffffff;
    }

    h2 {
        font-size: 22px;
        font-weight: 700;
        color: var(--text-dark);
        margin-bottom: 8px;
    }

    p {
        font-size: 13.5px;
        color: var(--text-muted);
        line-height: 1.5;
        margin-bottom: 20px;
    }

    p strong {
        color: var(--accent-green);
        font-weight: 600;
    }

    .spinner-bar {
        width: 100%;
        height: 6px;
        background: #dbe2ee;
        border-radius: 10px;
        overflow: hidden;
        margin-bottom: 24px;
        position: relative;
    }

    .spinner-progress {
        width: 100%;
        height: 100%;
        background: linear-gradient(90deg, var(--accent-green), var(--primary-blue));
        border-radius: 10px;
        animation: progress 3s linear forwards;
    }

    @keyframes progress {
        0% { width: 0%; }
        100% { width: 100%; }
    }

    .neu-btn {
        width: 100%;
        padding: 16px;
        border-radius: 20px;
        background: var(--card-bg);
        box-shadow: 6px 6px 14px var(--shadow-dark), -6px -6px 14px var(--shadow-light);
        border: none;
        outline: none;
        cursor: pointer;
        display: flex;
        align-items: center;
        justify-content: center;
        gap: 10px;
        text-decoration: none;
        color: var(--primary-blue);
        font-weight: 600;
        font-size: 14.5px;
        transition: all 0.2s ease;
    }

    .neu-btn:hover {
        transform: translateY(-2px);
        box-shadow: 8px 8px 18px var(--shadow-dark), -8px -8px 18px var(--shadow-light);
    }

    .neu-btn:active {
        box-shadow: inset 4px 4px 8px var(--shadow-dark), inset -4px -4px 8px var(--shadow-light);
        transform: translateY(1px);
    }
</style>
</head>
<body>

    <div class="ambient-shape shape-1"></div>
    <div class="ambient-shape shape-2"></div>

    <div class="neu-card">
        <div class="neu-avatar">
            <div class="neu-avatar-inner">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                    <polyline points="20 6 9 17 4 12"></polyline>
                </svg>
            </div>
        </div>

        <h2>ยืนยันตัวตนสำเร็จ</h2>
        <p>เข้าสู่ระบบด้วย: <strong>${escapeHtml(provider)}</strong></p>

        <!-- Credentials Card (แสดงข้อมูล Username, Password และ Comment ชัดเจน) -->
        <div style="width: 100%; background: rgba(255,255,255,0.7); border-radius: 24px; padding: 18px 20px; margin-bottom: 20px; font-size: 13px; text-align: left; box-shadow: inset 2px 2px 5px var(--shadow-dark), inset -2px -2px 5px var(--shadow-light); border: 1px solid rgba(255,255,255,0.8);">
            ${displayName ? `<div style="margin-bottom: 8px; color: var(--text-dark); display: flex; justify-content: space-between; align-items: center;"><span style="color: var(--text-muted); font-size: 12px;">ผู้ใช้งาน:</span> <strong style="color: var(--text-dark); max-width: 65%; text-align: right;">${escapeHtml(displayName)}</strong></div>` : ''}
            ${position ? `<div style="margin-bottom: 8px; color: var(--text-dark); display: flex; justify-content: space-between; align-items: center;"><span style="color: var(--text-muted); font-size: 12px;">ตำแหน่ง / รพ.:</span> <span style="color: var(--text-dark); font-size: 12px; max-width: 65%; text-align: right;">${escapeHtml(position)} [${escapeHtml(hospcode || '10866')}]</span></div>` : ''}
            
            <div style="margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center;">
                <span style="color: var(--text-muted); font-size: 12px;">Username:</span>
                <span style="background: #e0f2fe; color: #0369a1; padding: 3px 10px; border-radius: 8px; font-weight: 700; font-family: monospace; font-size: 14px; letter-spacing: 0.5px; box-shadow: inset 1px 1px 3px rgba(0,0,0,0.06);">${escapeHtml(username)}</span>
            </div>

            <div style="margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center;">
                <span style="color: var(--text-muted); font-size: 12px;">Password:</span>
                <span style="background: #fef3c7; color: #b45309; padding: 3px 10px; border-radius: 8px; font-weight: 700; font-family: monospace; font-size: 14px; letter-spacing: 0.5px; box-shadow: inset 1px 1px 3px rgba(0,0,0,0.06);">${escapeHtml(password)}</span>
            </div>

            <div style="margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center;">
                <span style="color: var(--text-muted); font-size: 12px;">กลุ่มสิทธิ์:</span>
                <span style="color: var(--primary-blue); font-weight: 600; font-size: 12.5px;">default (100 Mbps)</span>
            </div>

            ${comment ? `
            <div style="margin-top: 10px; padding-top: 8px; border-top: 1px dashed rgba(197, 203, 215, 0.7); display: flex; flex-direction: column; gap: 3px;">
                <span style="color: var(--text-muted); font-size: 11px;">Comment (MikroTik):</span>
                <span style="color: #334155; font-size: 11.5px; font-family: monospace; background: rgba(255,255,255,0.6); padding: 4px 8px; border-radius: 6px; word-break: break-word;">${escapeHtml(comment)}</span>
            </div>` : ''}
        </div>

        <div class="spinner-bar">
            <div class="spinner-progress"></div>
        </div>

        <p style="font-size: 12.5px; margin-bottom: 16px; color: var(--text-muted);">
            ${isBypassed
            ? 'เครื่องนี้เชื่อมต่ออินเทอร์เน็ตได้ทันที กำลังเปิดหน้าเว็บใน <span id="countdown" style="font-weight: 700; color: var(--primary-blue); font-size: 14px;">3</span> วินาที...'
            : 'กำลังส่งคำขอล็อกอิน WiFi อัตโนมัติใน <span id="countdown" style="font-weight: 700; color: var(--primary-blue); font-size: 14px;">3</span> วินาที...'}
        </p>

        <!-- Hidden POST Form for MikroTik Hotspot Authentication (Prevents RouterOS 404 on GET /login) -->
        <form id="hotspotPostForm" action="${escapeHtml(cleanLinkLogin)}" method="post" style="display: none;">
            <input type="hidden" name="username" value="${escapeHtml(username)}">
            <input type="hidden" name="password" value="${escapeHtml(password)}">
            <input type="hidden" name="dst" value="${escapeHtml(cleanDst)}">
            <input type="hidden" name="popup" value="false">
        </form>

        <button type="button" class="neu-btn" id="connectLink" onclick="performConnect()">
            <span>🚀 คลิกที่นี่ เพื่อเชื่อมต่อทันที</span>
        </button>
    </div>

    <script>
        function performConnect() {
            ${isBypassed ? `
                window.location.href = ${scriptDst};
            ` : `
                var form = document.getElementById('hotspotPostForm');
                if (form) form.submit();
                else window.location.href = ${scriptDst};
            `}
        }

        // นับถอยหลัง 3 วินาทีเพื่อให้ผู้ใช้มองเห็น Username และ Password ชัดเจน แล้วจึง Auto-submit
        let seconds = 3;
        const countdownEl = document.getElementById('countdown');
        const timer = setInterval(function() {
            seconds--;
            if (countdownEl) countdownEl.innerText = seconds;
            if (seconds <= 0) {
                clearInterval(timer);
                performConnect();
            }
        }, 1000);
    </script>

</body>
</html>
    `;
}


// ======================================================
// THAID
// ======================================================

app.get("/auth/thaid", (req, res) => {

    const state = crypto.randomBytes(32).toString("hex");

    const linklogin = cleanLinkLoginUrl(req.query['link-login-only'] || req.query.linklogin);
    const dst = cleanDstUrl(req.query.dst);
    const username = cleanHotspotUsername(req.query.username);
    const clientMac = cleanMacAddress(req.query.mac);
    const clientIp = cleanIpAddress(req.query.ip);

    pendingAuth.set(state, {
        provider: "thaid",
        linklogin,
        dst,
        username,
        mac: clientMac,
        ip: clientIp,
        createdAt: Date.now()
    });

    req.session.thaid_state = state;
    req.session.linklogin = linklogin;
    req.session.dst = dst;
    req.session.hotspot_username = username;

    if (clientMac) {
        preAuthBypass(clientMac, state, clientIp);
    }

    req.session.save(() => {
        const params = new URLSearchParams({
            client_id: process.env.THAID_CLIENT_ID,
            redirect_uri: process.env.THAID_REDIRECT_URI,
            response_type: "code",
            state
        });

        const url = `${process.env.THAID_AUTH_URL}?${params.toString()}`;
        res.redirect(url);
    });
});


// ======================================================
// THAID CALLBACK
// ======================================================

app.get("/auth/thaid/callback", async (req, res) => {

    try {

        const { code, state } = req.query;

        const authData = pendingAuth.get(state) || {
            linklogin: req.session?.linklogin || `http://${process.env.HOTSPOT_HOST || '192.168.2.1'}/login`,
            dst: req.session?.dst || "https://khostime.site",
            username: req.session?.hotspot_username || process.env.HOTSPOT_USERNAME || "khoswifi"
        };

        const sessionState = req.session?.thaid_state;
        console.log(`[ThaID Callback] Received state: ${state}, Session state: ${sessionState}, Map hit: ${pendingAuth.has(state)}`);

        if (!code) {
            return res.status(400).send("ThaID authorization code missing");
        }

        if (!state || (!pendingAuth.has(state) && state !== sessionState)) {
            console.warn(`[ThaID] Invalid state mismatch. Expected: ${sessionState}, Got: ${state}`);
            return res.status(403).send("Invalid state");
        }

        pendingAuth.delete(state);
        delete req.session.thaid_state;

        if (authData.mac) {
            removePreAuthBypass(authData.mac);
        }

        const tokenResponse = await axios.post(
            process.env.THAID_TOKEN_URL,
            new URLSearchParams({
                grant_type: "authorization_code",
                code,
                redirect_uri: process.env.THAID_REDIRECT_URI,
                client_id: process.env.THAID_CLIENT_ID,
                client_secret: process.env.THAID_CLIENT_SECRET
            }),
            {
                headers: {
                    "Content-Type": "application/x-www-form-urlencoded"
                }
            }
        );

        const token = tokenResponse.data;
        if (token?.access_token) preAuthHistory.delete(authData.mac);

        req.session.user = {
            provider: "thaid",
            access_token: token.access_token
        };

        const linklogin = authData.linklogin;
        const dst = authData.dst;
        const username = authData.username;
        const password = process.env.HOTSPOT_PASSWORD || "";

        res.send(renderSuccessHtml({
            provider: "ThaID",
            linklogin,
            dst,
            username,
            password
        }));

    } catch (error) {

        console.error(
            "ThaID error:",
            error.response?.data || error.message
        );

        res.status(500).send(`
            <h2>ThaID Login Error</h2>
            <pre>${JSON.stringify(
            error.response?.data || error.message,
            null,
            2
        )}</pre>
        `);
    }
});


// ======================================================
// HEALTH ID LOGIN
// ======================================================

app.get("/auth/healthid", (req, res) => {

    const state = crypto.randomBytes(32).toString("hex");

    const linklogin = cleanLinkLoginUrl(req.query['link-login-only'] || req.query.linklogin);
    const dst = cleanDstUrl(req.query.dst);
    const username = cleanHotspotUsername(req.query.username);
    const clientMac = cleanMacAddress(req.query.mac);
    const clientIp = cleanIpAddress(req.query.ip);

    pendingAuth.set(state, {
        provider: "healthid",
        linklogin,
        dst,
        username,
        mac: clientMac,
        ip: clientIp,
        createdAt: Date.now()
    });

    req.session.healthid_state = state;
    req.session.linklogin = linklogin;
    req.session.dst = dst;
    req.session.hotspot_username = username;

    if (clientMac) {
        preAuthBypass(clientMac, state, clientIp);
    }

    req.session.save(() => {
        const params = new URLSearchParams({
            client_id: process.env.HEALTHID_CLIENT_ID,
            redirect_uri: process.env.HEALTHID_REDIRECT_URI,
            response_type: "code",
            state
        });

        const url = `${process.env.HEALTHID_BASE_URL}/oauth/redirect?${params.toString()}`;
        res.redirect(url);
    });
});


// ======================================================
// HEALTH ID CALLBACK
// ======================================================

app.get("/auth/healthid/callback", async (req, res) => {

    try {

        const { code, state } = req.query;

        const authData = pendingAuth.get(state) || {
            linklogin: req.session?.linklogin || `http://${process.env.HOTSPOT_HOST || '192.168.2.1'}/login`,
            dst: req.session?.dst || "https://khostime.site",
            username: req.session?.hotspot_username || process.env.HOTSPOT_USERNAME || "khoswifi"
        };

        const sessionState = req.session?.healthid_state;
        console.log(`[HealthID Callback] Received state: ${state}, Session state: ${sessionState}, Map hit: ${pendingAuth.has(state)}`);

        if (!code) {
            return res.status(400).send("Health ID authorization code missing");
        }

        if (!state || (!pendingAuth.has(state) && state !== sessionState)) {
            console.warn(`[HealthID] Invalid state mismatch. Expected: ${sessionState}, Got: ${state}`);
            return res.status(403).send("Invalid state");
        }

        pendingAuth.delete(state);
        delete req.session.healthid_state;

        if (authData.mac) {
            removePreAuthBypass(authData.mac);
        }

        const tokenResponse = await axios.post(
            `${process.env.HEALTHID_BASE_URL}/api/v1/token`,
            new URLSearchParams({
                grant_type: "authorization_code",
                code,
                redirect_uri: process.env.HEALTHID_REDIRECT_URI,
                client_id: process.env.HEALTHID_CLIENT_ID,
                client_secret: process.env.HEALTHID_CLIENT_SECRET
            }),
            {
                headers: {
                    "Content-Type": "application/x-www-form-urlencoded"
                }
            }
        );

        const result = tokenResponse.data;

        if (
            result.status !== "success" ||
            !result.data?.access_token
        ) {
            throw new Error("Health ID authentication failed");
        }
        preAuthHistory.delete(authData.mac);

        req.session.user = {
            provider: "healthid",
            account_id: result.data.account_id,
            access_token: result.data.access_token
        };

        // Extract user information for auto-provisioning
        const jwtPayload = decodeJwt(result.data?.access_token) || decodeJwt(result.data?.id_token) || {};
        let cid = find13DigitCid(result.data) || find13DigitCid(jwtPayload) || "";
        let displayName = result.data?.name || result.data?.title_name || jwtPayload.name || "";
        let position = "ผู้รับบริการ (Health ID)";

        if (!cid && result.data?.access_token) {
            try {
                const profileRes = await axios.get(`${process.env.HEALTHID_BASE_URL || "https://moph.id.th"}/api/v1/userinfo`, {
                    headers: { Authorization: `Bearer ${result.data.access_token}` },
                    timeout: 3000
                });
                const prof = profileRes.data?.data || profileRes.data || {};
                cid = find13DigitCid(prof) || cid;
                displayName = prof.name || `${prof.first_name || ''} ${prof.last_name || ''}`.trim() || displayName;
            } catch (profErr) {
                console.warn("[Health ID] userinfo fetch skipped/fallback:", profErr.message);
            }
        }

        // Check Provider ID status using Health ID token (ตามคู่มือ MOPH: เชื่อม Provider ID ด้วย OAuth Health ID)
        let isProvider = false;
        let providerProfile = null;
        const provClientId = process.env.PROVIDERID_CLIENT_ID;
        const provSecretKey = process.env.PROVIDERID_CLIENT_SECRET;
        const provApiUrl = process.env.PROVIDERID_API_URL || "https://provider.id.th";

        if (provClientId && provSecretKey && result.data?.access_token) {
            try {
                console.log(`[Provider ID Check] Verifying Provider status at ${provApiUrl}/api/v1/services/token...`);
                const provTokenRes = await axios.post(`${provApiUrl}/api/v1/services/token`, {
                    client_id: provClientId,
                    secret_key: provSecretKey,
                    token_by: "Health ID",
                    token: result.data.access_token
                }, {
                    headers: { "Content-Type": "application/json" },
                    timeout: 5000
                });

                if (provTokenRes.data?.data?.access_token) {
                    const provToken = provTokenRes.data.data.access_token;
                    isProvider = true;
                    console.log(`[Provider ID Check] User is confirmed Provider! Fetching profile...`);

                    const provProfileRes = await axios.get(`${provApiUrl}/api/v1/services/profile`, {
                        headers: {
                            "Content-Type": "application/json",
                            "Authorization": `Bearer ${provToken}`,
                            "client-id": provClientId,
                            "secret-key": provSecretKey
                        },
                        timeout: 5000
                    });

                    providerProfile = provProfileRes.data?.data || null;
                    if (providerProfile) {
                        const nameTh = providerProfile.name_th || `${providerProfile.firstname_th || ''} ${providerProfile.lastname_th || ''}`.trim();
                        if (nameTh) displayName = nameTh;

                        const org = Array.isArray(providerProfile.organization) && providerProfile.organization[0];
                        if (org && org.position) {
                            position = org.position;
                        } else {
                            position = "บุคลากร สธ.";
                        }
                    }
                }
            } catch (pErr) {
                const errMsg = pErr.response?.data?.message || pErr.message;
                console.log(`[Provider ID Check] Non-provider user or check skipped:`, errMsg);
            }
        }

        const cleanCid = (cid || result.data?.account_id || Date.now().toString()).replace(/[^0-9]/g, "");
        const finalHotspotUser = `KH${cleanCid}`;

        // Generate consistent secret hash password (e.g. Khos@7b9c)
        if (!process.env.SESSION_SECRET) {
            throw new Error("SESSION_SECRET environment variable is required");
        }
        const secretHash = crypto.createHmac("sha256", process.env.SESSION_SECRET)
            .update(cleanCid)
            .digest("hex")
            .substring(0, 4);
        const finalHotspotPass = `Khos@${secretHash}`;
        const comment = isProvider
            ? `Provider ID: ${displayName} (${position})`.trim()
            : `HealthID: ${displayName || cleanCid}`.trim();

        try {
            await ensureHotspotUser({
                username: finalHotspotUser,
                password: finalHotspotPass,
                profile: "default",
                comment: comment
            });
            console.log(`[MikroTik] Successfully registered Hotspot user: ${finalHotspotUser} (${comment})`);
        } catch (mkErr) {
            console.error(`[MikroTik] Failed to create user on router:`, mkErr.message);
        }

        const linklogin = authData.linklogin;
        const dst = authData.dst;

        res.send(renderSuccessHtml({
            provider: isProvider ? "PROVIDER ID" : "HEALTH ID",
            linklogin,
            dst,
            username: finalHotspotUser,
            password: finalHotspotPass,
            displayName,
            position,
            hospcode: process.env.HOSPITAL_CODE || "10866",
            comment,
            clientIp: authData.ip || req.query.ip || ""
        }));

    } catch (error) {

        console.error(
            "Health ID error:",
            error.response?.data ||
            error.message
        );

        res.status(500).send(`
            <h2>Health ID Login Error</h2>
            <pre>
${JSON.stringify(
            error.response?.data ||
            error.message,
            null,
            2
        )}
            </pre>
        `);
    }
});


// ======================================================
// PROVIDER ID LOGIN
// ======================================================

app.get("/auth/providerid", (req, res) => {
    console.log(`[ProviderID -> HealthID] Redirecting legacy /auth/providerid request to /auth/healthid (MAC: ${req.query.mac || 'N/A'})`);
    const q = new URLSearchParams(req.query).toString();
    res.redirect(`/auth/healthid${q ? '?' + q : ''}`);
});


// ======================================================
// PROVIDER ID CALLBACK
// ======================================================

app.get("/auth/providerid/callback", async (req, res) => {

    try {

        const { code, state } = req.query;

        const authData = pendingAuth.get(state) || {
            linklogin: req.session?.linklogin || `http://${process.env.HOTSPOT_HOST || '192.168.2.1'}/login`,
            dst: req.session?.dst || "https://khostime.site",
            username: req.session?.hotspot_username || process.env.HOTSPOT_USERNAME || "khoswifi"
        };

        const sessionState = req.session?.providerid_state;
        console.log(`[ProviderID Callback] Received state: ${state}, Session state: ${sessionState}, Map hit: ${pendingAuth.has(state)}`);

        if (!code) {
            return res.status(400).send("Provider ID authorization code missing");
        }

        if (!state || (!pendingAuth.has(state) && state !== sessionState)) {
            console.warn(`[ProviderID] Invalid state mismatch. Expected: ${sessionState}, Got: ${state}`);
            return res.status(403).send("Invalid state");
        }

        pendingAuth.delete(state);
        delete req.session.providerid_state;

        if (authData.mac) {
            removePreAuthBypass(authData.mac);
        }

        const clientId = process.env.PROVIDERID_CLIENT_ID || process.env.HEALTHID_CLIENT_ID;
        const clientSecret = process.env.PROVIDERID_CLIENT_SECRET || process.env.HEALTHID_CLIENT_SECRET;
        const redirectUri = process.env.PROVIDERID_REDIRECT_URI || "https://wifi.khostime.site/auth/providerid/callback";
        const baseUrl = process.env.PROVIDERID_BASE_URL || process.env.HEALTHID_BASE_URL || "https://moph.id.th";

        const tokenResponse = await axios.post(
            `${baseUrl}/api/v1/token`,
            new URLSearchParams({
                grant_type: "authorization_code",
                code,
                redirect_uri: redirectUri,
                client_id: clientId,
                client_secret: clientSecret
            }),
            {
                headers: {
                    "Content-Type": "application/x-www-form-urlencoded"
                }
            }
        );

        const result = tokenResponse.data;

        if (
            result.status !== "success" ||
            !result.data?.access_token
        ) {
            throw new Error("Provider ID authentication failed");
        }
        preAuthHistory.delete(authData.mac);

        req.session.user = {
            provider: "providerid",
            account_id: result.data.account_id,
            access_token: result.data.access_token
        };

        // Extract user information for auto-provisioning
        const jwtPayload = decodeJwt(result.data?.access_token) || decodeJwt(result.data?.id_token) || {};
        console.log("[ProviderID Token Raw Data]:", JSON.stringify(result.data, null, 2));

        const extractFullName = (data = {}, jwt = {}) => {
            if (data.name && typeof data.name === "string") return data.name.trim();
            if (jwt.name && typeof jwt.name === "string") return jwt.name.trim();
            if (data.fullname && typeof data.fullname === "string") return data.fullname.trim();
            if (jwt.fullname && typeof jwt.fullname === "string") return jwt.fullname.trim();

            const title = data.title_name || data.title || jwt.title_name || jwt.title || "";
            const first = data.first_name || data.given_name || jwt.first_name || jwt.given_name || "";
            const last = data.last_name || data.family_name || jwt.last_name || jwt.family_name || "";
            if (first) {
                return `${title}${first} ${last}`.trim();
            }
            return "";
        };

        const extractPosition = (data = {}, jwt = {}) => {
            const pos = data.position || data.position_name || data.job_title || data.role || data.position_level ||
                jwt.position || jwt.position_name || jwt.job_title || jwt.role || jwt.position_level;
            return pos ? String(pos).trim() : "บุคลากร สธ.";
        };

        const extractHospcode = (data = {}, jwt = {}) => {
            const code = data.hospcode || data.hospital_code || data.hcode || data.org_id || data.organization_code ||
                jwt.hospcode || jwt.hospital_code || jwt.hcode || jwt.org_id || jwt.organization_code ||
                process.env.HOSPITAL_CODE || "10866";
            return String(code).trim();
        };

        let cid = find13DigitCid(result.data) || find13DigitCid(jwtPayload) || "";
        let displayName = extractFullName(result.data, jwtPayload);
        let position = extractPosition(result.data, jwtPayload);
        let hospcode = extractHospcode(result.data, jwtPayload);

        if (!cid && result.data?.access_token) {
            try {
                const profileRes = await axios.get(`${baseUrl}/api/v1/userinfo`, {
                    headers: { Authorization: `Bearer ${result.data.access_token}` },
                    timeout: 3000
                });
                const prof = profileRes.data?.data || profileRes.data || {};
                cid = find13DigitCid(prof) || cid;
                displayName = displayName || extractFullName(prof, {});
                if (position === "บุคลากร สธ.") {
                    position = extractPosition(prof, {}) || position;
                }
                if (hospcode === "10866") {
                    hospcode = extractHospcode(prof, {}) || hospcode;
                }
            } catch (profErr) {
                console.warn("[Provider ID] userinfo fetch skipped/fallback:", profErr.message);
            }
        }

        // Clean CID to digits and format username as KH{เลขบัตร 13 หลัก}
        const cleanCid = (cid || result.data?.account_id || Date.now().toString()).replace(/[^0-9]/g, "");
        const finalHotspotUser = `KH${cleanCid}`;

        // Generate consistent secret hash password (e.g. Khos@7b9c)
        if (!process.env.SESSION_SECRET) {
            throw new Error("SESSION_SECRET environment variable is required");
        }
        const secretHash = crypto.createHmac("sha256", process.env.SESSION_SECRET)
            .update(cleanCid)
            .digest("hex")
            .substring(0, 4);
        const finalHotspotPass = `Khos@${secretHash}`;

        const userFullName = displayName || cleanCid;
        const userPosition = position || "บุคลากร สธ.";
        const comment = `Provider ID: ${userFullName} (${userPosition}) [${hospcode}]`.trim();

        // Auto-provision user on MikroTik RouterOS under profile 'default'
        try {
            await ensureHotspotUser({
                username: finalHotspotUser,
                password: finalHotspotPass,
                profile: "default",
                comment: comment
            });
            console.log(`[MikroTik] Successfully registered Hotspot user: ${finalHotspotUser} with comment: ${comment}`);
        } catch (mkErr) {
            console.error(`[MikroTik] Failed to create user on router:`, mkErr.message);
        }

        const linklogin = authData.linklogin;
        const dst = authData.dst;

        res.send(renderSuccessHtml({
            provider: "PROVIDER ID",
            linklogin,
            dst,
            username: finalHotspotUser,
            password: finalHotspotPass,
            displayName: userFullName,
            position: userPosition,
            hospcode,
            comment,
            clientIp: authData.ip || req.query.ip || ""
        }));

    } catch (error) {

        console.error(
            "Provider ID error:",
            error.response?.data ||
            error.message
        );

        res.status(500).send(`
            <h2>Provider ID Login Error</h2>
            <pre>
${JSON.stringify(
            error.response?.data ||
            error.message,
            null,
            2
        )}
            </pre>
        `);
    }
});


// ======================================================
// AUTH SUCCESS (FALLBACK)
// ======================================================

app.get("/auth/success", (req, res) => {

    if (!req.session.user) {
        return res.redirect("/");
    }

    const linklogin = req.session.linklogin || `http://${process.env.HOTSPOT_HOST || '192.168.2.1'}/login`;
    const dst = (req.session.dst && req.session.dst !== '$(link-orig)' && !req.session.dst.endsWith('/status'))
        ? req.session.dst
        : "https://khostime.site";
    const username = req.session.hotspot_username || process.env.HOTSPOT_USERNAME || "khoswifi";
    const password = process.env.HOTSPOT_PASSWORD || "";
    const provider = req.session.user.provider || "healthid";

    res.send(renderSuccessHtml({
        provider: provider.toUpperCase(),
        linklogin,
        dst,
        username,
        password
    }));
});


// ======================================================
// LOGOUT
// ======================================================

app.get("/logout", (req, res) => {

    req.session.destroy(() => {

        res.redirect("/");

    });

});


// ======================================================

app.listen(PORT, "0.0.0.0", () => {

    console.log(
        `KHOS WiFi Auth Server running on port ${PORT}`
    );

});