'use strict';
/*
 * DISMARDA – servidor del catálogo digital.
 * Sirve el catálogo y guarda las imágenes de productos en disco persistente.
 *
 *   GET    /                    catálogo (public/index.html)
 *   GET    /api/images          { "<idProducto>": "<archivo>", ... }
 *   PUT    /api/images/:id      sube/reemplaza (multipart, campo "image")   [admin]
 *   DELETE /api/images/:id      elimina                                     [admin]
 *   GET    /api/auth            valida la clave (cabecera x-admin-key)
 *   GET    /img/:archivo        imagen guardada
 *   GET    /healthz             estado
 *
 * Variables de entorno: ADMIN_KEY (obligatoria), DATA_DIR (ej. /var/data), PORT.
 */
const http = require('http');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const sharp = require('sharp');

const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const IMG_DIR = path.join(DATA_DIR, 'images');
const MAP_FILE = path.join(DATA_DIR, 'images.json');
const INDEX_FILE = path.join(__dirname, 'public', 'index.html');
const ADMIN_KEY = process.env.ADMIN_KEY || '';

const MAX_BODY = 12 * 1024 * 1024; // tamaño máximo aceptado de la subida
const MAX_DIM = 1200;              // lado mayor máximo (px)
const QUALITY = 80;                // calidad WebP
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const FILE_RE = /^([A-Za-z0-9_-]{1,64})-[a-z0-9]{1,12}\.webp$/;

/* ---------- respuestas ---------- */
function send(res, status, obj) {
  const b = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': 'no-store' });
  res.end(b);
}

/* ---------- mapa producto -> archivo (persistente) ---------- */
let map = {};
let chain = Promise.resolve();
const locked = (fn) => { const r = chain.then(fn); chain = r.catch(() => {}); return r; };

async function saveMap() {
  const tmp = MAP_FILE + '.tmp';
  const fh = await fsp.open(tmp, 'w');
  try { await fh.writeFile(JSON.stringify(map, null, 1)); await fh.sync(); } finally { await fh.close(); }
  await fsp.rename(tmp, MAP_FILE);
}

async function rebuildMap() { // si images.json falta o se dañó, se reconstruye desde los archivos
  const out = {}, newest = {};
  let files = [];
try { files = await fsp.readdir(IMG_DIR); } catch (_) {}
for (const f of files) {
  const m = FILE_RE.exec(f); if (!m) continue;
    const t = (await fsp.stat(path.join(IMG_DIR, f))).mtimeMs;
    if (!(m[1] in newest) || t > newest[m[1]]) { newest[m[1]] = t; out[m[1]] = f; }
  }
  return out;
}

async function loadMap() {
try { await fsp.mkdir(IMG_DIR, { recursive: true }); } catch (_) {}
  try {
    const m = JSON.parse(await fsp.readFile(MAP_FILE, 'utf8'));
    if (!m || typeof m !== 'object' || Array.isArray(m)) throw new Error('formato');
    map = m;
  } catch (e) {
    if (e.code !== 'ENOENT') { try { await fsp.rename(MAP_FILE, MAP_FILE + '.corrupt-' + Date.now()); } catch (_) {} }
    map = await rebuildMap();
    if (Object.keys(map).length) await saveMap();
  }
}

/* ---------- autenticación con límite de intentos ---------- */
const WINDOW = 15 * 60 * 1000, MAX_FAILS = 10, MAX_GLOBAL = 100;
const fails = new Map();
let globalFails = [];
const clientIp = (req) => { const x = req.headers['x-forwarded-for']; return (x ? String(x).split(',')[0].trim() : req.socket.remoteAddress) || '?'; };
function limited(ip) {
  const now = Date.now();
  const a = (fails.get(ip) || []).filter((t) => now - t < WINDOW);
  if (a.length) fails.set(ip, a); else fails.delete(ip);
  globalFails = globalFails.filter((t) => now - t < WINDOW);
  return a.length >= MAX_FAILS || globalFails.length >= MAX_GLOBAL;
}
function noteFail(ip) { const now = Date.now(); const a = fails.get(ip) || []; a.push(now); fails.set(ip, a); globalFails.push(now); }
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest();
function auth(req, res) {
  req.resume();
  if (!ADMIN_KEY) { send(res, 503, { error: 'ADMIN_KEY no configurada en el servidor' }); return false; }
  const ip = clientIp(req);
  if (limited(ip)) { send(res, 429, { error: 'Demasiados intentos. Probá más tarde.' }); return false; }
  if (!crypto.timingSafeEqual(sha(req.headers['x-admin-key'] || ''), sha(ADMIN_KEY))) { noteFail(ip); send(res, 401, { error: 'Clave incorrecta' }); return false; }
  return true;
}

/* ---------- lectura del cuerpo y multipart ---------- */
function readBody(req, max) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0, over = false;
    req.on('data', (c) => { if (over) return; n += c.length; if (n > max) { over = true; chunks.length = 0; } else chunks.push(c); });
    req.on('end', () => over ? reject(Object.assign(new Error('grande'), { status: 413 })) : resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
function parseMultipart(buf, ct) {
  const m = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(ct || ''); if (!m) return null;
  const b = Buffer.from('--' + (m[1] || m[2]).trim()), sep = Buffer.concat([Buffer.from('\r\n'), b]);
  let pos = buf.indexOf(b);
  while (pos !== -1) {
    let start = pos + b.length;
    if (buf[start] === 45 && buf[start + 1] === 45) break;
    if (buf[start] === 13 && buf[start + 1] === 10) start += 2;
    const hEnd = buf.indexOf('\r\n\r\n', start); if (hEnd === -1) break;
    const next = buf.indexOf(sep, hEnd + 4); if (next === -1) break;
    if (/name="image"/i.test(buf.slice(start, hEnd).toString('utf8'))) return buf.slice(hEnd + 4, next);
    pos = next + 2;
  }
  return null;
}

/* ---------- operaciones de imágenes ---------- */
async function putImage(req, res, id) {
  if (!auth(req, res)) return;
  let body;
  try { body = await readBody(req, MAX_BODY); } catch (e) { return send(res, e.status || 400, { error: e.status === 413 ? 'Imagen demasiado grande' : 'Error de lectura' }); }
  const ct = req.headers['content-type'] || '';
  const raw = /multipart\/form-data/i.test(ct) ? parseMultipart(body, ct) : (/^image\//i.test(ct) ? body : null);
  if (!raw || !raw.length) return send(res, 400, { error: 'Falta la imagen' });
  let out;
  try {
    out = await sharp(raw, { limitInputPixels: 80e6, failOn: 'none' }).rotate()
      .resize({ width: MAX_DIM, height: MAX_DIM, fit: 'inside', withoutEnlargement: true })
      .webp({ quality: QUALITY, effort: 4 }).toBuffer();
  } catch (e) { return send(res, 400, { error: 'El archivo no es una imagen válida' }); }
  const file = `${id}-${Date.now().toString(36)}.webp`, target = path.join(IMG_DIR, file), tmp = target + '.tmp';
  try {
    const fh = await fsp.open(tmp, 'w');
    try { await fh.writeFile(out); await fh.sync(); } finally { await fh.close(); }
    await fsp.rename(tmp, target);
    const old = await locked(async () => {
      const prev = map[id]; map[id] = file;
      try { await saveMap(); } catch (e) { if (prev === undefined) delete map[id]; else map[id] = prev; throw e; }
      return prev;
    });
    if (old && old !== file && FILE_RE.test(old)) fsp.unlink(path.join(IMG_DIR, old)).catch(() => {});
  } catch (e) {
    fsp.unlink(tmp).catch(() => {}); fsp.unlink(target).catch(() => {});
    console.error('Error guardando imagen:', e);
    return send(res, 500, { error: 'No se pudo guardar' });
  }
  send(res, 200, { id, file, bytes: out.length });
}

async function deleteImage(req, res, id) {
  if (!auth(req, res)) return;
  try {
    const old = await locked(async () => {
      const prev = map[id]; if (prev === undefined) return undefined;
      delete map[id];
      try { await saveMap(); } catch (e) { map[id] = prev; throw e; }
      return prev;
    });
    if (old && FILE_RE.test(old)) fsp.unlink(path.join(IMG_DIR, old)).catch(() => {});
  } catch (e) { console.error('Error eliminando imagen:', e); return send(res, 500, { error: 'No se pudo eliminar' }); }
  send(res, 200, { ok: true });
}

async function serveImage(req, res, file) {
  if (!FILE_RE.test(file)) return send(res, 404, { error: 'No encontrada' });
  try {
    const b = await fsp.readFile(path.join(IMG_DIR, file));
    res.writeHead(200, { 'Content-Type': 'image/webp', 'Content-Length': b.length, 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' });
    res.end(req.method === 'HEAD' ? undefined : b);
  } catch (e) { send(res, 404, { error: 'No encontrada' }); }
}

/* ---------- catálogo ---------- */
let indexRaw = null, indexGz = null;
function loadIndex() { indexRaw = fs.readFileSync(INDEX_FILE); indexGz = zlib.gzipSync(indexRaw, { level: 9 }); }
function serveIndex(req, res) {
  const gz = /\bgzip\b/.test(req.headers['accept-encoding'] || '');
  const b = gz ? indexGz : indexRaw;
  const h = { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': 'no-cache', 'Vary': 'Accept-Encoding' };
  if (gz) h['Content-Encoding'] = 'gzip';
  res.writeHead(200, h);
  res.end(req.method === 'HEAD' ? undefined : b);
}

/* ---------- enrutador ---------- */
const server = http.createServer(async (req, res) => {
  try {
    const { pathname } = new URL(req.url, 'http://localhost');
    const m = req.method;
    if ((m === 'GET' || m === 'HEAD') && (pathname === '/' || pathname === '/index.html')) return serveIndex(req, res);
    if (pathname === '/healthz') return send(res, 200, { ok: true });
    if (pathname === '/api/auth' && m === 'GET') { if (auth(req, res)) send(res, 200, { ok: true }); return; }
    if (pathname === '/api/images' && m === 'GET') return send(res, 200, map);
    let r;
    if ((r = /^\/api\/images\/([^/]+)$/.exec(pathname))) {
      let id; try { id = decodeURIComponent(r[1]); } catch (e) { return send(res, 400, { error: 'Id inválido' }); }
      if (!ID_RE.test(id)) return send(res, 400, { error: 'Id inválido' });
      if (m === 'PUT' || m === 'POST') return putImage(req, res, id);
      if (m === 'DELETE') return deleteImage(req, res, id);
    }
    if ((r = /^\/img\/([^/]+)$/.exec(pathname)) && (m === 'GET' || m === 'HEAD')) return serveImage(req, res, r[1]);
    send(res, 404, { error: 'No encontrado' });
  } catch (e) {
    console.error(e);
    if (!res.headersSent) send(res, 500, { error: 'Error interno' }); else res.end();
  }
});

(async () => {
  loadIndex();
  await loadMap();
  if (!ADMIN_KEY) console.warn('AVISO: ADMIN_KEY no está definida; no se podrán subir ni eliminar imágenes.');
  server.listen(PORT, '0.0.0.0', () => console.log(`DISMARDA escuchando en :${PORT} | datos en ${DATA_DIR} | imágenes: ${Object.keys(map).length}`));
})().catch((e) => { console.error('No se pudo iniciar:', e); process.exit(1); });

for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 5000).unref(); });
