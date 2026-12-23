require("dotenv").config();
const { Client } = require("ssh2");
const fs = require("fs");
const path = require("path");

const REMOTE_HOST = process.env.DEPLOY_HOST;
const REMOTE_USER = process.env.DEPLOY_USER;
const REMOTE_PASS = process.env.DEPLOY_PASS;
const REMOTE_DIR = process.env.DEPLOY_DIR || "/var/khos-wifi";

if (!REMOTE_HOST || !REMOTE_USER || !REMOTE_PASS) {
    console.error("Missing DEPLOY_HOST, DEPLOY_USER, or DEPLOY_PASS environment variables.");
    process.exit(1);
}

const FILES_TO_UPLOAD = [
    "package.json",
    "package-lock.json",
    "server.js",
    "mikrotik.js",
    ".env",
    "login.html",
    "preview.html",
    "status.html",
    "logout.html",
    "public/login.html"
];

const conn = new Client();

function execCommand(conn, cmd) {
    return new Promise((resolve, reject) => {
        conn.exec(cmd, (err, stream) => {
            if (err) return reject(err);
            let out = "";
            let errOut = "";
            stream.on("data", d => out += d.toString());
            stream.stderr.on("data", d => errOut += d.toString());
            stream.on("close", (code) => {
                if (code !== 0 && errOut) {
                    console.warn(`[WARN code ${code}]:`, errOut.trim());
                }
                resolve(out.trim());
            });
        });
    });
}

function uploadFile(sftp, localPath, remotePath) {
    return new Promise((resolve, reject) => {
        sftp.fastPut(localPath, remotePath, (err) => {
            if (err) return reject(err);
            resolve();
        });
    });
}

async function deploy() {
    console.log(`Connecting to ${REMOTE_USER}@${REMOTE_HOST}...`);
    conn.on("ready", async () => {
        try {
            console.log("✓ Connected successfully!");

            // 1. Create remote directory with proper permissions
            console.log(`Setting up remote directory: ${REMOTE_DIR}...`);
            await execCommand(conn, `echo ${REMOTE_PASS} | sudo -S mkdir -p ${REMOTE_DIR}/public && echo ${REMOTE_PASS} | sudo -S chown -R ${REMOTE_USER}:${REMOTE_USER} ${REMOTE_DIR}`);
            console.log("✓ Directory ready with permissions.");

            // 2. Upload files via SFTP
            console.log("Opening SFTP channel...");
            conn.sftp(async (err, sftp) => {
                if (err) throw err;

                for (const file of FILES_TO_UPLOAD) {
                    const localFile = path.join(__dirname, file);
                    const remoteFile = path.join(REMOTE_DIR, file);
                    if (fs.existsSync(localFile)) {
                        process.stdout.write(`Uploading ${file}... `);
                        await uploadFile(sftp, localFile, remoteFile);
                        console.log("✓ Done");
                    }
                }

                // 3. Install dependencies
                console.log("Installing npm dependencies on server...");
                const npmRes = await execCommand(conn, `cd ${REMOTE_DIR} && npm install --omit=dev 2>&1`);
                console.log(npmRes);

                // 4. Start / Restart with PM2
                console.log("Configuring PM2 service...");
                const pm2Res = await execCommand(conn, `
                    cd ${REMOTE_DIR}
                    echo ${REMOTE_PASS} | sudo -S /bin/pm2 restart khos-wifi --update-env || (echo ${REMOTE_PASS} | sudo -S /bin/pm2 start server.js --name khos-wifi)
                    echo ${REMOTE_PASS} | sudo -S /bin/pm2 save
                `);
                console.log(pm2Res);

                // 5. Verify service status
                console.log("Verifying service status on port 5004...");
                const checkRes = await execCommand(conn, "curl -s -I http://localhost:5004/ | head -n 5");
                console.log("Local response on 192.168.80.88:\n" + checkRes);

                console.log("\n========================================================");
                console.log("🎉 Deployment to /var/khos-wifi completed successfully!");
                console.log("========================================================");

                conn.end();
            });

        } catch (e) {
            console.error("❌ Deployment failed:", e);
            conn.end();
        }
    }).on("error", (err) => {
        console.error("SSH connection error:", err);
    }).connect({
        host: REMOTE_HOST,
        port: 22,
        username: REMOTE_USER,
        password: REMOTE_PASS,
        readyTimeout: 10000
    });
}

deploy();
