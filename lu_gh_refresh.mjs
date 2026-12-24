// GitHub Actions 巡检：每 2 小时检查节点存活；有阵亡则扫描新 CF IP、实测 >=5Mbps 补位，
// 并更新仓库根目录的 sub（edgetunnel 兼容优选源，占位 UUID，不含真实凭证）。
import fs from "node:fs";
import path from "node:path";
import net from "node:net";
import { execFileSync, spawn } from "node:child_process";

const ROOT = process.env.LU_ROOT || process.cwd();
const XRAY = process.env.LU_XRAY || path.join(ROOT, "xray", "xray");
const CURL = "curl";
const POOL_FILE = path.join(ROOT, "lu_final_pool.csv");
const COLO_ZH = { HKG: "香港", LAX: "洛杉矶", SEA: "西雅图", SJC: "圣何塞", SFO: "旧金山", NRT: "东京", SIN: "新加坡", TPE: "台北" };
const PH = "00000000-0000-4000-8000-000000000000";
const MIN_NEW_SPEED = 5;
const MAX_REPLACE = 5;

const log = (m) => console.log(`[${new Date().toISOString()}] ${m}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function curl(args, timeoutMs = 20000) {
  try {
    return execFileSync(CURL, args, { timeout: timeoutMs, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  } catch { return ""; }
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

function nameOf(n, rank) {
  const city = COLO_ZH[n.colo] || n.colo;
  return `${String(rank).padStart(2, "0")}-${n.speed.toFixed(1)}M-${city}-${n.ip}${n.port !== 443 ? "-" + n.port : ""}`;
}

function writeXrayConfig(nodes, portBase, file) {
  const inbounds = [], outbounds = [], rules = [];
  const HOST = "lu-edge-pages.pages.dev";
  const UUID = process.env.LU_UUID || "";
  if (!UUID) throw new Error("LU_UUID secret not set");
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
  const out = curl(["-sS", "-x", `socks5h://127.0.0.1:${socks}`, "-o", "/dev/null", "-w", "%{speed_download}|%{time_total}|%{size_download}", "--max-time", "12", "https://proof.ovh.net/files/10Mb.dat"], 20000);
  const p = out.trim().split("|");
  if (p.length < 3) return 0;
  const mbps = parseFloat(p[0]) * 8 / 1e6;
  return isFinite(mbps) ? Math.round(mbps * 100) / 100 : 0;
}

function getColo(ip, port) {
  const HOST = "lu-edge-pages.pages.dev";
  const out = curl(["-sS", "--max-time", "9", "--resolve", `${HOST}:${port}:${ip}`, `https://${HOST}:${port}/cdn-cgi/trace`]);
  const m = out.match(/colo=([A-Z]+)/);
  return m ? m[1] : "LAX";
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
    const r = await Promise.all(chunk.map(async (ip) => ({ ip, ms: await tcpLatency(ip) })));
    results.push(...r);
  }
  const fast = results.filter((x) => x.ms !== null && x.ms <= 600).sort((a, b) => a.ms - b.ms).slice(0, Math.max(10, count * 3));
  log(`TCP 可达 ${results.filter((x) => x.ms !== null).length}/${cands.length}，进入实测 ${fast.length}`);
  const picked = [];
  const nodes = fast.map((f, i) => ({ ip: f.ip, port: 443, idx: i }));
  await withXray(nodes, 11101, async () => {
    for (let i = 0; i < nodes.length && picked.length < count; i++) {
      const sp = speedTest(11101 + i);
      log(`  ${nodes[i].ip} => ${sp} Mbps`);
      if (sp >= MIN_NEW_SPEED) picked.push({ ip: nodes[i].ip, port: 443, speed: sp, colo: getColo(nodes[i].ip, 443) });
    }
  });
  return picked;
}

function rebuild(pool) {
  // 保持既有顺序（国内实测排序），新补位节点只追加在末尾，避免美国 runner 测速重排覆盖国内体感
  const csv = ["rank,name,ip,port,colo,city,avg_mbps"];
  pool.forEach((n, i) => csv.push(`${String(i + 1).padStart(2, "0")},"${nameOf(n, i + 1)}",${n.ip},${n.port},${n.colo},${COLO_ZH[n.colo] || ""},${n.speed}`));
  fs.writeFileSync(POOL_FILE, csv.join("\n") + "\n");

  const names = pool.map((n, i) => nameOf(n, i + 1));
  const src = pool.map((n, i) => `vless://${PH}@${n.ip}:${n.port}?encryption=none&security=tls&type=ws&host=example.com&path=%2F#${encodeURIComponent(names[i])}`);
  fs.writeFileSync(path.join(ROOT, "sub"), Buffer.from(src.join("\n") + "\n", "utf8").toString("base64"));
  log(`已重写 lu_final_pool.csv 与 sub（${pool.length} 节点）`);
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
  if (!dead.length) { log("全部存活，无需改动"); return; }
  const need = Math.min(dead.length, MAX_REPLACE);
  const fresh = await findReplacements(need, pool);
  if (!fresh.length) { log("未找到达标替补，仅移除阵亡节点"); rebuild(alive.length ? alive : pool); return; }
  const stillDead = dead.slice(fresh.length);
  const next = [...alive, ...fresh, ...stillDead];
  for (const f of fresh) log(`补入 ${f.ip}:${f.port} ${f.speed}Mbps colo=${f.colo}`);
  rebuild(next);
  log("=== 巡检完成 ===");
})().catch((e) => { log("FATAL " + (e && e.stack || e)); process.exitCode = 1; });
