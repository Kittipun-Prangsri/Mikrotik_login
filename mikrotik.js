const { Client } = require("ssh2");

/**
 * Executes a RouterOS command over SSH
 * @param {string} cmd 
 * @returns {Promise<string>}
 */
function execMikrotik(cmd) {
    return new Promise((resolve, reject) => {
        const conn = new Client();
        const host = process.env.MIKROTIK_HOST;
        const port = parseInt(process.env.MIKROTIK_SSH_PORT || "22", 10);
        const username = process.env.MIKROTIK_USER;
        const password = process.env.MIKROTIK_PASSWORD;

        if (!host || !username || !password) {
            return reject(new Error("Missing MIKROTIK_HOST, MIKROTIK_USER, or MIKROTIK_PASSWORD environment variables"));
        }

        const timer = setTimeout(() => {
            conn.end();
            reject(new Error(`MikroTik SSH command timeout (${cmd})`));
        }, 8000);

        conn.on("ready", () => {
            conn.exec(cmd, (err, stream) => {
                if (err) {
                    clearTimeout(timer);
                    conn.end();
                    return reject(err);
                }

                let output = "";
                let errorOutput = "";

                stream.on("close", (code, signal) => {
                    clearTimeout(timer);
                    conn.end();
                    if (code !== 0 && errorOutput) {
                        return reject(new Error(errorOutput));
                    }
                    resolve(output.trim());
                });

                stream.on("data", (chunk) => {
                    output += chunk.toString();
                });

                stream.stderr.on("data", (chunk) => {
                    errorOutput += chunk.toString();
                });
            });
        });

        conn.on("error", (err) => {
            clearTimeout(timer);
            reject(err);
        });

        conn.connect({
            host,
            port,
            username,
            password,
            readyTimeout: 5000
        });
    });
}

/**
 * Escape string for RouterOS CLI so UTF-8 characters (like Thai) and special symbols are preserved
 * @param {string} str
 * @returns {string}
 */
function toRouterOsEscaped(str) {
    if (!str) return "";
    const buf = Buffer.from(String(str), "utf8");
    let res = "";
    for (let i = 0; i < buf.length; i++) {
        const b = buf[i];
        // Escape non-ASCII bytes (> 127), quotes ("), backslashes (\), and dollar signs ($)
        if (b > 127 || b === 0x22 || b === 0x5c || b === 0x24) {
            res += "\\" + b.toString(16).padStart(2, "0").toUpperCase();
        } else {
            res += String.fromCharCode(b);
        }
    }
    return res;
}

const syncQueue = [];

function queueSyncCommand(cmd) {
    syncQueue.push(cmd);
    if (syncQueue.length > 200) syncQueue.shift();
}

function getSyncCommands() {
    if (syncQueue.length === 0) return "";
    const cmds = syncQueue.join("\n");
    syncQueue.length = 0;
    return cmds;
}

/**
 * Ensures a Hotspot user exists in MikroTik under profile "default"
 * @param {Object} params
 * @param {string} params.username - Desired username (e.g. PID_1234567890123)
 * @param {string} params.password - Desired password
 * @param {string} [params.profile="default"] - Hotspot profile name
 * @param {string} [params.comment=""] - Descriptive comment (e.g. Doctor name)
 * @returns {Promise<{username: string, password: string, isNew: boolean}>}
 */
async function ensureHotspotUser({ username, password, profile = "default", comment = "" }) {
    // Sanitize inputs
    const cleanUser = username.replace(/[^a-zA-Z0-9_\-\.@]/g, "");
    const cleanPass = password.replace(/["\\]/g, "");
    const cleanProfile = profile.replace(/[^a-zA-Z0-9_\-]/g, "") || "default";
    const escapedComment = toRouterOsEscaped(comment || "");

    // 1. Always queue command for MikroTik HTTP pull sync (bypasses any firewall restrictions)
    const syncScript = `:do { /ip hotspot user remove [find name="${cleanUser}"] } on-error={}\n/ip hotspot user add name="${cleanUser}" password="${cleanPass}" profile="${cleanProfile}" comment="${escapedComment}"`;
    queueSyncCommand(syncScript);
    console.log(`[MikroTik] Queued sync script for user: ${cleanUser}`);

    // 2. Try direct SSH execution as well (if reachable)
    try {
        const checkCmd = `/ip hotspot user print detail where name="${cleanUser}"`;
        const checkRes = await execMikrotik(checkCmd);
        const exists = checkRes.includes(`name="${cleanUser}"`) || checkRes.includes(`name=${cleanUser}`);

        if (!exists) {
            console.log(`[MikroTik SSH] Creating user: ${cleanUser}`);
            const addCmd = `/ip hotspot user add name="${cleanUser}" password="${cleanPass}" profile="${cleanProfile}" comment="${escapedComment}"`;
            await execMikrotik(addCmd);
        } else {
            console.log(`[MikroTik SSH] Updating user: ${cleanUser}`);
            const setProps = [];
            if (cleanPass) setProps.push(`password="${cleanPass}"`);
            if (escapedComment) setProps.push(`comment="${escapedComment}"`);
            setProps.push(`profile="${cleanProfile}"`);
            await execMikrotik(`/ip hotspot user set [find name="${cleanUser}"] ${setProps.join(" ")}`);
        }
    } catch (sshErr) {
        console.log(`[MikroTik SSH] Direct SSH not available (${sshErr.message}), user ${cleanUser} will be provisioned via Router HTTP Sync.`);
    }

    return { username: cleanUser, password: cleanPass, isNew: true };
}

module.exports = {
    execMikrotik,
    ensureHotspotUser,
    getSyncCommands,
    queueSyncCommand
};

