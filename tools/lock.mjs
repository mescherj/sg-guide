// Locks the page. Two jobs:
//   node tools/lock.mjs seal <plain.html>   encrypts a new page so only this repo's workflow can open it
//   node tools/lock.mjs publish             runs in GitHub Actions; needs STATICRYPT_PASSWORD
import { readFileSync, writeFileSync, existsSync, rmSync, mkdirSync } from "node:fs";
import * as c from "node:crypto";
import { gzipSync, gunzipSync } from "node:zlib";

const PAGE = "index.html", KEY = "sealed/key.json", NEXT = "sealed/page.bin";
const X = { priv: Buffer.from("302e020100300506032b656e04220420", "hex"), pub: Buffer.from("302a300506032b656e032100", "hex") };
const rawPub = (k) => k.export({ type: "spki", format: "der" }).subarray(-32);
const toPub = (raw) => c.createPublicKey({ key: Buffer.concat([X.pub, raw]), format: "der", type: "spki" });
const aesKey = (priv, pub, eph) =>
    Buffer.from(c.hkdfSync("sha256", c.diffieHellman({ privateKey: priv, publicKey: pub }), eph, "page", 32));

// The workflow's key pair comes from the page password, so the password is the only secret to store.
function pairFrom(password, salt) {
    const seed = c.scryptSync(password, Buffer.from(salt, "hex"), 32, { N: 2 ** 17, r: 8, p: 1, maxmem: 2 ** 28 });
    const priv = c.createPrivateKey({ key: Buffer.concat([X.priv, seed]), format: "der", type: "pkcs8" });
    return { priv, pub: rawPub(c.createPublicKey(priv)).toString("hex") };
}
function seal(html, pubHex) {
    const e = c.generateKeyPairSync("x25519"), eph = rawPub(e.publicKey), iv = c.randomBytes(12);
    const g = c.createCipheriv("aes-256-gcm", aesKey(e.privateKey, toPub(Buffer.from(pubHex, "hex")), eph), iv);
    const body = Buffer.concat([g.update(gzipSync(html, { level: 9 })), g.final()]);
    return Buffer.concat([eph, iv, g.getAuthTag(), body]);
}
function unseal(buf, priv) {
    const eph = buf.subarray(0, 32), d = c.createDecipheriv("aes-256-gcm", aesKey(priv, toPub(eph), eph), buf.subarray(32, 44));
    d.setAuthTag(buf.subarray(44, 60));
    return gunzipSync(Buffer.concat([d.update(buf.subarray(60)), d.final()])).toString("utf8");
}

// StatiCrypt 3 page format: same salt and template as the current page, so saved sign-ins keep working.
const RE_MSG = /("staticryptEncryptedMsgUniqueVariableName":")([0-9a-f]+)(")/, RE_SALT = /"staticryptSaltUniqueVariableName":"([0-9a-f]{32})"/;
const kdf = (p, s, n, h) => c.pbkdf2Sync(p, s, n, 32, h).toString("hex");
const hashPw = (p, s) => kdf(kdf(kdf(p, s, 1000, "sha1"), s, 14000, "sha256"), s, 585000, "sha256");
const sign = (h, m) => c.createHmac("sha256", Buffer.from(h, "hex")).update(m).digest("hex");
function encodePage(html, h) {
    const iv = c.randomBytes(16), a = c.createCipheriv("aes-256-cbc", Buffer.from(h, "hex"), iv);
    const m = iv.toString("hex") + a.update(html, "utf8", "hex") + a.final("hex");
    return sign(h, m) + m;
}
function decodePage(msg, h) {
    const m = msg.slice(64);
    if (sign(h, m) !== msg.slice(0, 64)) return null;
    const d = c.createDecipheriv("aes-256-cbc", Buffer.from(h, "hex"), Buffer.from(m.slice(0, 32), "hex"));
    return d.update(m.slice(32), "hex", "utf8") + d.final("utf8");
}
const stop = (m) => { console.error("::error::" + m); process.exit(1); };

function publish() {
    const pw = process.env.STATICRYPT_PASSWORD;
    if (!pw) stop("The STATICRYPT_PASSWORD secret is missing.");
    const page = readFileSync(PAGE, "utf8"), h = hashPw(pw, page.match(RE_SALT)[1]);
    if (decodePage(page.match(RE_MSG)[2], h) === null) stop("The saved password does not open the current page. Nothing was changed.");
    console.log("Password opens the current page.");
    mkdirSync("sealed", { recursive: true });
    if (!existsSync(KEY)) {
        const salt = c.randomBytes(16).toString("hex");
        writeFileSync(KEY, JSON.stringify({ salt, pub: pairFrom(pw, salt).pub }) + "\n");
        console.log("Public key written.");
    }
    if (existsSync(NEXT)) {
        const key = JSON.parse(readFileSync(KEY, "utf8")), html = unseal(readFileSync(NEXT), pairFrom(pw, key.salt).priv);
        const msg = encodePage(html, h), next = page.replace(RE_MSG, (_, a, _m, z) => a + msg + z);
        if (decodePage(next.match(RE_MSG)[2], h) !== html) stop("Check failed after locking the page. Nothing was changed.");
        writeFileSync(PAGE, next); rmSync(NEXT);
        console.log("New page locked and checked.");
    }
    rmSync("sealed/request", { force: true });
}

const [, , job, file] = process.argv;
if (job === "seal") writeFileSync(NEXT, seal(readFileSync(file, "utf8"), JSON.parse(readFileSync(KEY, "utf8")).pub));
else if (job === "publish") publish();
else stop("Use: seal <file> or publish");
