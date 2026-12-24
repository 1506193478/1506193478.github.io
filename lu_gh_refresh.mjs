// GitHub Actions 巡检 v2：稳健筛选 + 5 节点轮换
// 每 2 小时：逐个存活测试 -> 死则随机扫 140 个 CF IP 用 100MB 文件持续实测(>=25Mbps)补位
// -> 按速度排序后以 5 个为一组、每 2 小时轮换前置顺序（避免单一 IP 被限速拖累整条线路）-> 重写 sub 与 csv
import fs from "node:fs";
import path from "node:path";
import net from "node:net";
import dns from "node:dns/promises";
import { execFileSync, spawn } from "node:child_process";

const ROOT = process.env.LU_ROOT || process.cwd();
const XRAY = process.env.LU_XRAY || path.join(ROOT, "xray", "xray");
const CURL = "curl";
const POOL_FILE = path.join(ROOT, "lu_final_pool.csv");
const COLO_ZH = { HKG: "香港", LAX: "洛杉矶", SEA: "西雅图" };
const PH = "00000000-0000-4000-8000-000000000000";
const MIN_NEW_SPEED = 25;
const MAX_REPLACE = 5;
const ROTATE_BLOCK = 5;

const log = (m) => console.log(`[${new Date().toISOString()}] ${m}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function curl(args, timeoutMs = 20000) {
  try { return execFileSync(CURL, args, { timeout: timeoutMs, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }); }
  catch { return ""; }
}
function loadPool() {
  const txt = fs.readFileSync(POOL_FILE, "utf8").replace(/^\uFEFF/, "");
  const out = [];
  for (const line of txt.split(/\r?\n/)) {
    const m = line.match(/^(\d+),"([^"]+)",([\d.]+),(\d+),([A-Z]+),([^,]*),([\d.]+)$/);
    if (m) out.push({ ip: m[3], port: Number(m[4]), colo: m[5], speed: Number(m[7]) });
  }
  return out;
}
const nameOf = (n, rank) => `${String(rank).padStart(2, "0")}-${n.speed.toFixed(1)}M-${COLO_ZH[n.colo] || n.colo}-${n.ip}${n.port !== 443 ? "-" + n.port : ""}`;

function writeXrayConfig(nodes, portBase, file) {
  const HOST = "lu-edge-pages2.pages.dev";
  const UUID = process.env.LU_UUID || "";
  if (!UUID) throw new Error("LU_UUID secret not set");
  const inbounds = [], outbounds = [], rules = [];
  nodes.forEach((n, i) => {
    const tag = "n" + i;
    inbounds.push({ tag: "in_" + tag, listen: "127.0.0.1", port: portBase + i, protocol: "socks", settings: { auth: "noauth", udp: false } });
    outbounds.push({
      tag: "out_" + tag, protocol: "vless",
      settings: { address: n.ip, port: n.port, id: UUID, encryption: "none", flow: "" },
      streamSettings: { network: "ws", security: "tls", tlsSettings: { serverName: HOST, fingerprint: "chrome", allowInsecure: false }, wsSettings: { path: "/", headers: { Host: HOST } } },
    });
    rules.push({ type: "field", inboundTag: ["in_" + tag], outboundTag: "out_" + tag });
  });
  fs.writeFileSync(file, JSON.stringify({ log: { loglevel: "silent" }, inbounds, outbounds, routing: { domainStrategy: "AsIs", rules } }));
}

async function withXray(nodes, portBase, fn) {
  const conf = path.join(ROOT, "lu_auto_config.json");
  writeXrayConfig(nodes, portBase, conf);
  const proc = spawn(XRAY, ["run", "-c", conf], { cwd: path.dirname(XRAY), stdio: "ignore" });
  await sleep(2500);
  try { return await fn(); } finally { try { proc.kill(); } catch { } await sleep(500); }
}

function latency(socks) {
  const out = curl(["-sS", "-x", `socks5h://127.0.0.1:${socks}`, "-o", "/dev/null", "-w", "%{http_code}|%{time_total}", "--max-time", "7", "https://www.gstatic.com/generate_204"]);
  const p = out.trim().split("|");
  if (p.length < 2 || !["200", "204"].includes(p[0])) return null;
  return Math.round(parseFloat(p[1]) * 1000);
}

function speedTest(socks) {
  const out = curl(["-sS", "-x", `socks5h://127.0.0.1:${socks}`, "-o", "/dev/null", "-w", "%{speed_download}|%{time_total}|%{size_download}", "--max-time", "10", "https://proof.ovh.net/files/100Mb.dat"], 14000);
  const p = out.trim().split("|");
  if (p.length < 3) return 0;
  const mbps = parseFloat(p[0]) * 8 / 1e6;
  return isFinite(mbps) ? Math.round(mbps * 100) / 100 : 0;
}

function getColo(ip, port) {
  const HOST = "lu-edge-pages2.pages.dev";
  const out = curl(["-sS", "--max-time", "9", "--resolve", `${HOST}:${port}:${ip}`, `https://${HOST}:${port}/cdn-cgi/trace`]);
  const m = out.match(/colo=([A-Z]+)/);
  return m ? m[1] : "LAX";
}

// 纯净度闸门（操作者规则）：8 个 DNSBL 全清白(100%) 才允许入池，命中任一个直接丢弃
const DNSBL_ZONES = [
  ["zen.spamhaus.org", 40], ["b.barracudacentral.org", 25], ["bl.spamcop.net", 20],
  ["dnsbl.sorbs.net", 10], ["spam.dnsbl.sorbs.net", 10], ["psbl.surriel.com", 10],
  ["all.s5h.net", 10], ["dnsbl-1.uceprotect.net", 10],
];
async function purityOf(ip) {
  const rev = ip.split(".").reverse().join(".");
  let score = 100;
  const listed = [];
  for (const [zone, pen] of DNSBL_ZONES) {
    try { await dns.resolve4(`${rev}.${zone}`); listed.push(zone); score -= pen; } catch { /* NXDOMAIN = clean */ }
  }
  return { score: Math.max(0, score), listed };
}

function tcpLatency(ip, port = 443, timeout = 1500) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const s = net.connect({ host: ip, port });
    let done = false;
    const fin = (v) => { if (!done) { done = true; s.destroy(); resolve(v); } };
    s.setTimeout(timeout);
    s.once("connect", () => fin(Date.now() - t0));
    s.once("timeout", () => fin(null));
    s.once("error", () => fin(null));
  });
}

function randIPs(n) {
  const ranges = [[104, 16, 104, 27], [172, 64, 172, 71], [162, 158, 162, 159], [188, 114, 188, 119], [141, 101, 141, 101], [108, 162, 108, 162], [173, 245, 173, 245], [104, 28, 104, 31]];
  const set = new Set();
  while (set.size < n) {
    const r = ranges[Math.floor(Math.random() * ranges.length)];
    set.add(`${r[0]}.${r[1]}.${16 + Math.floor(Math.random() * 240)}.${Math.floor(Math.random() * 256)}`);
  }
  return [...set];
}

async function findReplacements(count, pool) {
  const have = new Set(pool.map((p) => p.ip));
  const cands = randIPs(140).filter((ip) => !have.has(ip));
  const results = [];
  for (let i = 0; i < cands.length; i += 70) {
    const chunk = cands.slice(i, i + 70);
    results.push(...(await Promise.all(chunk.map(async (ip) => ({ ip, ms: await tcpLatency(ip) })))));
  }
  const fast = results.filter((x) => x.ms !== null && x.ms <= 600).sort((a, b) => a.ms - b.ms).slice(0, Math.max(10, count * 3));
  log(`TCP 可达 ${results.filter((x) => x.ms !== null).length}/${cands.length}，进入实测 ${fast.length}`);
  const picked = [];
  const nodes = fast.map((f) => ({ ip: f.ip, port: 443 }));
  await withXray(nodes, 11101, async () => {
    for (let i = 0; i < nodes.length && picked.length < count; i++) {
      const sp = speedTest(11101 + i);
      log(`  ${nodes[i].ip} => ${sp} Mbps`);
      if (sp >= MIN_NEW_SPEED) {
        const pu = await purityOf(nodes[i].ip);
        if (pu.listed.length) { log(`  ${nodes[i].ip} 纯净度不达标(${pu.score}% 命中:${pu.listed.join(",")})，丢弃`); continue; }
        picked.push({ ip: nodes[i].ip, port: 443, speed: sp, colo: getColo(nodes[i].ip, 443), purity: pu.score });
      }
    }
  });
  return picked;
}

function rebuild(pool) {
  pool.sort((a, b) => b.speed - a.speed);
  const n = pool.length;
  const off = (Math.floor(Date.now() / 7200000) * ROTATE_BLOCK) % n;
  const rot = pool.slice(off).concat(pool.slice(0, off));

  const csv = ["rank,name,ip,port,colo,city,avg_mbps"];
  rot.forEach((x, i) => csv.push(`${String(i + 1).padStart(2, "0")},"${nameOf(x, i + 1)}",${x.ip},${x.port},${x.colo},${COLO_ZH[x.colo] || ""},${x.speed}`));
  fs.writeFileSync(POOL_FILE, csv.join("\n") + "\n");

  const names = rot.map((x, i) => nameOf(x, i + 1));
  const src = rot.map((x, i) => `vless://${PH}@${x.ip}:${x.port}?encryption=none&security=tls&type=ws&host=example.com&path=%2F#${encodeURIComponent(names[i])}`);
  fs.writeFileSync(path.join(ROOT, "sub"), Buffer.from(src.join("\n") + "\n", "utf8").toString("base64"));
  log(`已重写 sub（${rot.length} 节点，本轮轮换偏移 ${off}，前置组: ${names.slice(0, ROTATE_BLOCK).join(" | ")}）`);
}

(async () => {
  log("=== 巡检开始 ===");
  const pool = loadPool();
  if (!pool.length) { log("节点池为空，退出"); return; }
  const alive = [], dead = [];
  await withXray(pool, 11001, async () => {
    for (let i = 0; i < pool.length; i++) {
      const lat = latency(11001 + i);
      if (lat !== null) alive.push({ ...pool[i], lat });
      else dead.push(pool[i]);
    }
  });
  log(`存活 ${alive.length}/${pool.length}${dead.length ? "；阵亡: " + dead.map((d) => d.ip).join(",") : ""}`);
  if (dead.length) {
    const need = Math.min(dead.length, MAX_REPLACE);
    const fresh = await findReplacements(need, pool);
    const next = [...alive, ...fresh, ...dead.slice(fresh.length)];
    for (const f of fresh) log(`补入 ${f.ip}:${f.port} ${f.speed}Mbps colo=${f.colo}`);
    rebuild(next);
  } else {
    rebuild(pool); // 全活也按当前时间片轮换前置 5 节点
  }
  log("=== 巡检完成 ===");
})().catch((e) => { log("FATAL " + (e && e.stack || e)); process.exitCode = 1; });
