/*
 * Tech Detector Pro - geolocalizzazione e hosting del server
 * Autore: Umberto Meglio - Supporto alla creazione: Claude di Anthropic
 *
 * 1. posizione e proprietario dell'IP (ASN, organizzazione) da ipwho.is
 *    -> parte solo su richiesta dell'utente: l'unico dato inviato e' l'IP del server
 * 2. provider riconosciuto dall'ASN (Aruba, AWS, Azure, Google Cloud, OVH, Hetzner...)
 * 3. region cloud confrontando l'IP con gli elenchi ufficiali di AWS e Google Cloud,
 *    scaricati al massimo una volta a settimana e confrontati in locale
 */
'use strict';
/* global t */

const GEO_API = 'https://ipwho.is/';
const AWS_RANGES = 'https://ip-ranges.amazonaws.com/ip-ranges.json';
const GCP_RANGES = 'https://www.gstatic.com/ipranges/cloud.json';
const DAY = 86400000;

/* ASN -> [provider, tipo]. tipo: cloud | cdn | hosting | isp */
const ASN_PROVIDERS = {
  16509: ['Amazon Web Services', 'cloud'], 14618: ['Amazon Web Services', 'cloud'], 8987: ['Amazon Web Services', 'cloud'],
  8075: ['Microsoft Azure', 'cloud'], 8068: ['Microsoft Azure', 'cloud'], 8069: ['Microsoft Azure', 'cloud'], 12076: ['Microsoft Azure', 'cloud'],
  15169: ['Google Cloud', 'cloud'], 396982: ['Google Cloud', 'cloud'], 19527: ['Google Cloud', 'cloud'],
  31034: ['Aruba', 'hosting'], 39729: ['Register.it', 'hosting'], 12637: ['Seeweb', 'hosting'],
  16276: ['OVHcloud', 'cloud'], 24940: ['Hetzner', 'cloud'], 213230: ['Hetzner Cloud', 'cloud'], 14061: ['DigitalOcean', 'cloud'],
  63949: ['Akamai Cloud (Linode)', 'cloud'], 20473: ['Vultr', 'cloud'], 12876: ['Scaleway', 'cloud'], 51167: ['Contabo', 'cloud'],
  31898: ['Oracle Cloud', 'cloud'], 36351: ['IBM Cloud', 'cloud'], 45102: ['Alibaba Cloud', 'cloud'], 37963: ['Alibaba Cloud', 'cloud'],
  132203: ['Tencent Cloud', 'cloud'], 8560: ['IONOS', 'hosting'], 47583: ['Hostinger', 'hosting'],
  13335: ['Cloudflare', 'cdn'], 209242: ['Cloudflare', 'cdn'], 20940: ['Akamai', 'cdn'], 16625: ['Akamai', 'cdn'], 32787: ['Akamai', 'cdn'],
  54113: ['Fastly', 'cdn'], 60068: ['CDN77', 'cdn'], 22822: ['Edgio', 'cdn'],
  3269: ['TIM', 'isp'], 12874: ['Fastweb', 'isp'], 30722: ['Vodafone Italia', 'isp'], 1267: ['WINDTRE', 'isp']
};
/* se l'ASN non e' in tabella, si prova col nome dell'organizzazione */
const ORG_PROVIDERS = [
  [/amazon|aws/i, 'Amazon Web Services', 'cloud'], [/microsoft|azure/i, 'Microsoft Azure', 'cloud'], [/google/i, 'Google Cloud', 'cloud'],
  [/aruba/i, 'Aruba', 'hosting'], [/register\.it/i, 'Register.it', 'hosting'], [/ovh/i, 'OVHcloud', 'cloud'], [/hetzner/i, 'Hetzner', 'cloud'],
  [/digitalocean/i, 'DigitalOcean', 'cloud'], [/linode/i, 'Akamai Cloud (Linode)', 'cloud'], [/oracle/i, 'Oracle Cloud', 'cloud'],
  [/alibaba|aliyun/i, 'Alibaba Cloud', 'cloud'], [/cloudflare/i, 'Cloudflare', 'cdn'], [/akamai/i, 'Akamai', 'cdn'], [/fastly/i, 'Fastly', 'cdn'],
  [/ionos|1&1/i, 'IONOS', 'hosting'], [/hostinger/i, 'Hostinger', 'hosting'], [/seeweb/i, 'Seeweb', 'hosting'], [/scaleway|online s\.a\.s/i, 'Scaleway', 'cloud']
];

/* nomi leggibili delle region piu' comuni */
const REGION_NAMES = {
  'us-east-1': 'N. Virginia', 'us-east-2': 'Ohio', 'us-west-1': 'N. California', 'us-west-2': 'Oregon', 'ca-central-1': 'Canada',
  'eu-west-1': 'Ireland', 'eu-west-2': 'London', 'eu-west-3': 'Paris', 'eu-central-1': 'Frankfurt', 'eu-central-2': 'Zurich',
  'eu-south-1': 'Milan', 'eu-south-2': 'Spain', 'eu-north-1': 'Stockholm', 'me-south-1': 'Bahrain', 'af-south-1': 'Cape Town',
  'ap-south-1': 'Mumbai', 'ap-southeast-1': 'Singapore', 'ap-southeast-2': 'Sydney', 'ap-northeast-1': 'Tokyo', 'ap-northeast-2': 'Seoul',
  'ap-east-1': 'Hong Kong', 'sa-east-1': 'São Paulo',
  'europe-west1': 'Belgium', 'europe-west2': 'London', 'europe-west3': 'Frankfurt', 'europe-west4': 'Netherlands', 'europe-west6': 'Zurich',
  'europe-west8': 'Milan', 'europe-west9': 'Paris', 'europe-west12': 'Turin', 'europe-north1': 'Finland', 'europe-central2': 'Warsaw',
  'europe-southwest1': 'Madrid', 'us-central1': 'Iowa', 'us-east1': 'South Carolina', 'us-east4': 'N. Virginia', 'us-west1': 'Oregon',
  'asia-east1': 'Taiwan', 'asia-northeast1': 'Tokyo', 'asia-southeast1': 'Singapore', 'asia-south1': 'Mumbai', 'australia-southeast1': 'Sydney'
};

/* ---------- utilità IP ---------- */
function ipv4ToInt(ip) {
  const p = String(ip).split('.');
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || +x > 255)) return null;
  return ((+p[0] << 24) >>> 0) + (+p[1] << 16) + (+p[2] << 8) + +p[3];
}
function isPrivateIp(ip) {
  const n = ipv4ToInt(ip);
  if (n !== null) {
    const inNet = (base, bits) => (n >>> (32 - bits)) === (ipv4ToInt(base) >>> (32 - bits));
    return inNet('10.0.0.0', 8) || inNet('172.16.0.0', 12) || inNet('192.168.0.0', 16) || inNet('127.0.0.0', 8) ||
      inNet('169.254.0.0', 16) || inNet('100.64.0.0', 10) || inNet('0.0.0.0', 8);
  }
  const v6 = String(ip).toLowerCase();
  return v6 === '::1' || /^f[cd]/.test(v6) || /^fe80/.test(v6);
}
/* prefissi IPv4 compattati: [rete, bit, region, servizio], ordinati dal piu' specifico */
function compactPrefixes(list, pick) {
  const out = [];
  list.forEach((p) => {
    const v = pick(p);
    if (!v) return;
    const [net, bits] = v.cidr.split('/');
    const n = ipv4ToInt(net);
    if (n !== null) out.push([n, +bits, v.region, v.service]);
  });
  return out.sort((a, b) => b[1] - a[1]);
}
function matchPrefix(prefixes, ip) {
  const n = ipv4ToInt(ip);
  if (n === null || !prefixes) return null;
  for (const [net, bits, region, service] of prefixes) {
    if (bits === 0 || (n >>> (32 - bits)) === (net >>> (32 - bits))) return { region, service };
  }
  return null;
}

/* ---------- cache in chrome.storage.local ---------- */
async function cacheGet(key, maxAge) {
  try {
    const v = (await chrome.storage.local.get(key))[key];
    if (v && Date.now() - v.at < maxAge) return v.data;
  } catch (e) { /* storage non disponibile */ }
  return null;
}
async function cacheSet(key, data) {
  try { await chrome.storage.local.set({ [key]: { at: Date.now(), data } }); } catch (e) { /* quota o storage non disponibile */ }
}

async function fetchJson(url, timeout = 15000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const r = await fetch(url, { credentials: 'omit', cache: 'no-store', signal: ctrl.signal });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  } finally { clearTimeout(timer); }
}

async function cloudPrefixes(which) {
  const key = 'ranges_' + which;
  const cached = await cacheGet(key, 7 * DAY);
  if (cached) return cached;
  let data;
  if (which === 'aws') {
    const j = await fetchJson(AWS_RANGES, 30000);
    // CLOUDFRONT ed EC2 sono i piu' utili; AMAZON e' il contenitore generico
    data = compactPrefixes(j.prefixes || [], (p) => ({ cidr: p.ip_prefix, region: p.region, service: p.service }));
    // a parita' di prefisso conta il servizio specifico, non 'AMAZON'
    data.sort((a, b) => b[1] - a[1] || (a[3] === 'AMAZON') - (b[3] === 'AMAZON'));
  } else {
    const j = await fetchJson(GCP_RANGES, 30000);
    data = compactPrefixes(j.prefixes || [], (p) => p.ipv4Prefix && ({ cidr: p.ipv4Prefix, region: p.scope, service: p.service }));
  }
  await cacheSet(key, data);
  return data;
}

/**
 * Geolocalizza l'IP del server e riconosce il provider.
 * @returns {Promise<object>} { ip, private, country, countryCode, flag, region, city, lat, lon, asn, org, isp,
 *                              provider, kind, cloudRegion, cloudRegionName, cloudService, error }
 */
async function locateServer(ip) {
  if (!ip) return { error: 'noip' };
  if (isPrivateIp(ip)) return { ip, private: true };
  const cacheKey = 'geo_' + ip;
  const cached = await cacheGet(cacheKey, DAY);
  if (cached) return cached;

  let g;
  try { g = await fetchJson(GEO_API + encodeURIComponent(ip)); } catch (e) { return { ip, error: 'net' }; }
  if (!g || g.success === false) return { ip, error: 'api' };
  const conn = g.connection || {};
  const res = {
    ip, country: g.country, countryCode: g.country_code, flag: g.flag && g.flag.emoji, region: g.region, city: g.city,
    lat: g.latitude, lon: g.longitude, timezone: g.timezone && g.timezone.id,
    asn: conn.asn || null, org: conn.org || '', isp: conn.isp || '', domain: conn.domain || ''
  };
  const byAsn = res.asn && ASN_PROVIDERS[res.asn];
  const byOrg = !byAsn && ORG_PROVIDERS.find(([re]) => re.test(res.org + ' ' + res.isp));
  if (byAsn) [res.provider, res.kind] = byAsn;
  else if (byOrg) [, res.provider, res.kind] = byOrg;

  // region cloud dagli elenchi ufficiali
  try {
    if (res.provider === 'Amazon Web Services' || /amazon/i.test(res.org)) {
      const m = matchPrefix(await cloudPrefixes('aws'), ip);
      if (m) {
        res.cloudRegion = m.region; res.cloudService = m.service;
        if (m.service === 'CLOUDFRONT' || m.region === 'GLOBAL') { res.kind = 'cdn'; res.provider = 'Amazon CloudFront'; }
      }
    } else if (res.provider === 'Google Cloud' || /google/i.test(res.org)) {
      const m = matchPrefix(await cloudPrefixes('gcp'), ip);
      if (m) { res.cloudRegion = m.region; res.cloudService = m.service; }
      else if (res.asn === 15169) { res.kind = 'google'; res.provider = 'Google'; } // servizi Google (Search, YouTube...), non Google Cloud
    }
  } catch (e) { res.rangesError = true; }
  if (res.cloudRegion) res.cloudRegionName = REGION_NAMES[res.cloudRegion] || null;

  await cacheSet(cacheKey, res);
  return res;
}

async function geoAutoEnabled() {
  try { return !!(await chrome.storage.local.get('geoAuto')).geoAuto; } catch (e) { return false; }
}
async function setGeoAuto(v) {
  try { await chrome.storage.local.set({ geoAuto: !!v }); } catch (e) { /* ignora */ }
}

if (typeof module !== 'undefined') module.exports = { ipv4ToInt, isPrivateIp, compactPrefixes, matchPrefix, ASN_PROVIDERS, REGION_NAMES };
