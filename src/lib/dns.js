import { parseDKIM } from './parsers.js';

// DoH resolvers (all speak the application/dns-json shape and send CORS
// headers). `group` drives the <optgroup> in the provider select; `crossCheck`
// is the resolver SOA is re-queried against (kept within the same region so
// CN users aren't forced through an international resolver they may not reach).
// `caaHex`: Cloudflare returns CAA rdata as raw hex; the others pre-parse it.
// DNSPod: the main doh.pub endpoint omits CORS headers and rejects type=CAA,
// so we use sm2.doh.pub, which supports both.
export const PROVIDERS = {
  google:     { url: 'https://dns.google/resolve',            label: 'dns.google',       group: 'International', crossCheck: 'cloudflare' },
  cloudflare: { url: 'https://cloudflare-dns.com/dns-query',  label: '1.1.1.1',          group: 'International', crossCheck: 'google', caaHex: true },
  dnspod:     { url: 'https://sm2.doh.pub/dns-query',         label: 'doh.pub (DNSPod)', group: 'CN Regional',   crossCheck: 'alidns' },
  alidns:     { url: 'https://dns.alidns.com/resolve',        label: 'AliDNS',           group: 'CN Regional',   crossCheck: 'dnspod' }
};

/** Providers grouped for the UI select, in definition order. */
export const PROVIDER_GROUPS = Object.entries(PROVIDERS).reduce((groups, [key, p]) => {
  (groups[p.group] ??= []).push({ key, label: p.label });
  return groups;
}, {});

export const RECORD_TYPES = {
  usual: ['SOA', 'A', 'AAAA', 'TXT', 'MX', 'NS', 'CAA'],
  emailSecurity: [
    { type: 'TXT', name: '_dmarc', label: '_dmarc (TXT)' },
    // MTA-STS and TLS-RPT (_smtp._tls) are defined only at the organizational
    // domain — they're never valid on an arbitrary subdomain, so these are
    // skipped when a subdomain is looked up (see performLookup). DMARC, by
    // contrast, can carry a per-subdomain policy, so it's always queried.
    { type: 'A', name: 'mta-sts', label: 'mta-sts (A)', orgScoped: true },
    { type: 'AAAA', name: 'mta-sts', label: 'mta-sts (AAAA)', orgScoped: true },
    { type: 'TXT', name: '_mta-sts', label: '_mta-sts (TXT)', orgScoped: true },
    { type: 'TXT', name: '_smtp._tls', label: '_smtp._tls (TXT)', orgScoped: true }
  ]
};

/**
 * localStorage-backed cache with a TTL, for data that's stable across
 * sessions (e.g. Team Cymru's IP->ASN / ASN->org lookups). Falls back to
 * in-memory-only if localStorage is unavailable (private browsing, quota,
 * non-browser environment) — best-effort, never throws.
 */
function createPersistentCache(name, ttlMs) {
  const storageKey = `dns-spa:${name}`;
  const map = new Map(); // key -> { value, ts }

  try {
    const raw = localStorage.getItem(storageKey);
    if (raw) {
      const now = Date.now();
      for (const [key, entry] of Object.entries(JSON.parse(raw))) {
        if (entry && now - entry.ts < ttlMs) map.set(key, entry);
      }
    }
  } catch (err) {
    // localStorage unavailable — proceed in-memory only for this session.
  }

  function persist() {
    try {
      localStorage.setItem(storageKey, JSON.stringify(Object.fromEntries(map)));
    } catch (err) {
      // best-effort — ignore quota/availability errors
    }
  }

  return {
    has: key => map.has(key),
    get: key => map.get(key)?.value,
    set: (key, value) => {
      map.set(key, { value, ts: Date.now() });
      persist();
    }
  };
}

export function parseCAA(hexData) {
  const match = hexData.match(/\\#\s+\d+\s+([\da-fA-F\s]+)/);
  if (!match) return hexData;

  const hexBytes = match[1].replace(/\s+/g, '');
  try {
    const flags = parseInt(hexBytes.substr(0, 2), 16);
    const tagLength = parseInt(hexBytes.substr(2, 2), 16);
    const tagHex = hexBytes.substr(4, tagLength * 2);
    const tag = tagHex.match(/.{2}/g)
      .map(byte => String.fromCharCode(parseInt(byte, 16)))
      .join('');
    const valueHex = hexBytes.substr(4 + tagLength * 2);
    const value = valueHex.match(/.{2}/g)
      .map(byte => String.fromCharCode(parseInt(byte, 16)))
      .join('');
    return `${flags} ${tag} "${value}"`;
  } catch (err) {
    console.error('Error parsing CAA record:', err);
    return hexData;
  }
}

export function parseSOA(soaData) {
  const parts = soaData.trim().split(/\s+/);
  if (parts.length < 7) return null;
  return {
    mname:   parts[0],
    rname:   parts[1],
    serial:  parts[2],
    refresh: parts[3],
    retry:   parts[4],
    expire:  parts[5],
    minimum: parts[6]
  };
}

/** Build the Team Cymru DNS-based ASN whois query name for an IP (v4 or v6). */
export function cymruQueryName(ip) {
  if (ip.includes(':')) {
    // IPv6: reverse the full exploded nibble list, e.g. 2001:db8::1 -> ...origin6.asn.cymru.com
    const parts = ip.split('::');
    const head = parts[0] ? parts[0].split(':') : [];
    const tail = parts.length > 1 && parts[1] ? parts[1].split(':') : [];
    const missing = 8 - head.length - tail.length;
    const groups = [...head, ...Array(Math.max(missing, 0)).fill('0'), ...tail];
    const exploded = groups.map(g => g.padStart(4, '0')).join('');
    const nibbles = exploded.split('').reverse().join('.');
    return `${nibbles}.origin6.asn.cymru.com`;
  }
  const octets = ip.split('.').reverse().join('.');
  return `${octets}.origin.asn.cymru.com`;
}

/** Parse a Team Cymru origin TXT answer: "ASN | prefix | CC | registry | date" */
export function parseCymruTxt(txt) {
  if (!txt) return null;
  const cleaned = txt.replace(/^"|"$/g, '');
  const parts = cleaned.split('|').map(p => p.trim());
  if (parts.length < 2 || !/^\d+/.test(parts[0])) return null;
  return { asn: parts[0].split(' ')[0], prefix: parts[1] };
}

/**
 * Look up the registered org/AS-name for each ASN via Team Cymru's
 * second-stage DNS whois (AS{asn}.asn.cymru.com, format:
 * "ASN | CC | registry | date | AS Name"). Best-effort, per-ASN failures
 * are silently omitted.
 *
 * The AS Name field is conventionally "HANDLE - free-text description, CC"
 * (e.g. "TENCENT-NET-AP - Shenzhen Tencent Computer Systems..., CN") — we
 * split that into a short handle for compact display and the full string
 * for a hover tooltip.
 *
 * Registry data (IP->ASN, ASN->name) doesn't depend on which DoH provider
 * relayed it, so results are cached in-memory for the life of the page —
 * re-analyzing domains that share infrastructure (common for same-provider
 * NS setups) reuses prior lookups instead of re-querying Cymru.
 */
const ASN_NAME_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days — org names rarely change
const asnNameCache = createPersistentCache('asnName', ASN_NAME_TTL_MS); // asn -> { short, full }

export async function resolveAsnNames(asns, providerUrl) {
  const uniqueAsns = [...new Set(asns)];
  const names = {};
  await Promise.all(uniqueAsns.map(async asn => {
    if (asnNameCache.has(asn)) {
      names[asn] = asnNameCache.get(asn);
      return;
    }
    try {
      const result = await queryDNS(`AS${asn}.asn.cymru.com`, 'TXT', providerUrl);
      const answer = (result.Answer ?? [])[0];
      if (!answer) return;
      const parts = answer.data.replace(/^"|"$/g, '').split('|').map(p => p.trim());
      const full = parts.length >= 5 ? parts[4] : '';
      if (!full) return;
      const dashIdx = full.indexOf(' - ');
      const entry = { short: dashIdx === -1 ? full : full.slice(0, dashIdx), full };
      names[asn] = entry;
      asnNameCache.set(asn, entry);
    } catch (err) {
      console.error(`Error looking up name for AS${asn}:`, err);
    }
  }));
  return names;
}

/**
 * Resolve each NS hostname to its IP(s) and look up ASN + org name via Team
 * Cymru's DNS-based whois (plain TXT queries through the same DoH provider).
 * Best-effort: any failed lookup is silently omitted, never thrown.
 *
 * A single NS hostname can resolve to many IPs on *different* networks
 * (e.g. providers like DNSPod return 8-10+ IPs per NS, one per major ISP
 * backbone) — so we track the full set of distinct ASNs per host rather
 * than picking one representative IP, which would misrepresent both the
 * per-host display and the overall network-diversity count.
 *
 * Returns { [hostname]: {
 *   ips: string[],
 *   asns: string[],                                   // distinct ASNs across all of this host's IPs
 *   ipDetails: { ip, asn: string|null, prefix: string|null }[],
 *   asnGroups: { asn: string|null, name: string|null, nameShort: string|null, ips: string[] }[]  // IPs grouped by network, for display
 * } }
 */
const ASN_ORIGIN_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days — IP->ASN can shift with reallocations
const asnOriginCache = createPersistentCache('asnOrigin', ASN_ORIGIN_TTL_MS); // ip -> { asn, prefix }

export async function resolveNSNetwork(nsHosts, providerUrl) {
  const uniqueHosts = [...new Set(nsHosts)];

  const hostIPs = await Promise.all(uniqueHosts.map(async host => {
    const [aResult, aaaaResult] = await Promise.allSettled([
      queryDNS(host, 'A', providerUrl),
      queryDNS(host, 'AAAA', providerUrl)
    ]);
    const ips = [];
    if (aResult.status === 'fulfilled') {
      ips.push(...filterAnswers(aResult.value.Answer ?? [], 'A').map(r => r.data));
    }
    if (aaaaResult.status === 'fulfilled') {
      ips.push(...filterAnswers(aaaaResult.value.Answer ?? [], 'AAAA').map(r => r.data));
    }
    return { host, ips };
  }));

  const uniqueIPs = [...new Set(hostIPs.flatMap(h => h.ips))];
  const asnByIP = {};
  await Promise.all(uniqueIPs.map(async ip => {
    if (asnOriginCache.has(ip)) {
      asnByIP[ip] = asnOriginCache.get(ip);
      return;
    }
    try {
      const result = await queryDNS(cymruQueryName(ip), 'TXT', providerUrl);
      const answer = (result.Answer ?? [])[0];
      const parsed = answer ? parseCymruTxt(answer.data) : null;
      if (parsed) {
        asnByIP[ip] = parsed;
        asnOriginCache.set(ip, parsed);
      }
    } catch (err) {
      console.error(`Error looking up ASN for ${ip}:`, err);
    }
  }));

  const allAsns = [...new Set(Object.values(asnByIP).map(v => v.asn))];
  const asnNames = await resolveAsnNames(allAsns, providerUrl);

  const network = {};
  for (const { host, ips } of hostIPs) {
    const ipDetails = ips.map(ip => ({
      ip,
      asn: asnByIP[ip]?.asn ?? null,
      prefix: asnByIP[ip]?.prefix ?? null
    }));
    const asnKeys = [...new Set(ipDetails.map(d => d.asn))];
    network[host] = {
      ips,
      asns: asnKeys.filter(Boolean),
      ipDetails,
      asnGroups: asnKeys.map(asn => ({
        asn,
        name: asn ? (asnNames[asn]?.full ?? null) : null,
        nameShort: asn ? (asnNames[asn]?.short ?? null) : null,
        ips: ipDetails.filter(d => d.asn === asn).map(d => d.ip)
      }))
    };
  }
  return network;
}

/**
 * Classify a DKIM TXT record's public key: type (RSA/Ed25519), and for RSA
 * the exact modulus bit length (via Web Crypto SPKI import of the p= tag) —
 * flags keys below RFC 8301's 2048-bit recommendation. Best-effort: returns
 * null if the key can't be parsed (malformed, unsupported k= type, etc).
 */
export async function classifyDkimKey(txt) {
  const pairs = parseDKIM(txt);
  const kTag = pairs.find(p => p.k === 'k')?.v?.toLowerCase() || 'rsa';
  const pTag = pairs.find(p => p.k === 'p')?.v || '';

  if (!pTag) {
    return { keyType: kTag, keyBits: null, keyStatus: 'fail', keyLabel: 'Revoked (empty p=)' };
  }

  let bytes;
  try {
    bytes = Uint8Array.from(atob(pTag), c => c.charCodeAt(0));
  } catch (err) {
    console.error('Error decoding DKIM key:', err);
    return null;
  }

  if (kTag === 'ed25519') {
    return { keyType: 'ed25519', keyBits: 256, keyStatus: 'pass', keyLabel: 'Ed25519' };
  }

  try {
    const cryptoKey = await crypto.subtle.importKey(
      'spki', bytes.buffer, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['verify']
    );
    const bits = cryptoKey.algorithm.modulusLength;
    const status = bits < 1024 ? 'fail' : bits < 2048 ? 'warn' : 'pass';
    return { keyType: 'rsa', keyBits: bits, keyStatus: status, keyLabel: `RSA ${bits}-bit` };
  } catch (err) {
    console.error('Error classifying DKIM key:', err);
    return null;
  }
}

/**
 * Query SOA for domain against the DoH provider other than primaryProvider,
 * as a weak cross-resolver proxy for per-authoritative-NS serial agreement.
 * Returns the MNAME (primary master) too: a serial mismatch only means
 * propagation lag when both resolvers were answered by the *same* primary.
 * When the MNAMEs differ, the two answers come from independent primaries
 * (multi-provider / independent-secondary DNS), so their serials aren't
 * comparable — the caller uses this to distinguish real lag from that case.
 */
export async function checkSoaCrossResolver(domain, primaryProvider) {
  const otherProvider = PROVIDERS[primaryProvider].crossCheck;
  try {
    const result = await queryDNS(domain, 'SOA', PROVIDERS[otherProvider].url);
    const answers = filterAnswers(result.Answer ?? [], 'SOA');
    if (!answers.length) return null;
    const soa = parseSOA(answers[0].data);
    if (!soa) return null;
    return {
      provider: PROVIDERS[otherProvider].label,
      serial: soa.serial,
      mname: soa.mname
    };
  } catch (err) {
    console.error('Error cross-checking SOA:', err);
    return null;
  }
}

export async function queryDNS(recordDomain, recordType, providerUrl) {
  const url = new URL(providerUrl);
  url.searchParams.set('name', recordDomain);
  url.searchParams.set('type', recordType);

  const response = await fetch(url.toString(), {
    headers: { 'Accept': 'application/dns-json' }
  });

  if (!response.ok) {
    throw new Error(`HTTP error! status: ${response.status}`);
  }
  return await response.json();
}

// DNS type numbers — used to filter CNAME passthrough records from answers
const DNS_TYPE = { A: 1, NS: 2, SOA: 6, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

function filterAnswers(answers, type) {
  const typeNum = DNS_TYPE[type];
  return typeNum ? answers.filter(r => r.type === typeNum) : answers;
}

export async function performLookup(domain, provider, dkimSelectors) {
  const cleanDomain = domain.trim().toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/$/, '');

  const providerUrl = PROVIDERS[provider].url;
  const usualResults = {};
  const emailSecurityResults = {};

  // Query one "usual" record and store its answers under usualResults[type].
  const fetchUsual = async type => {
    try {
      const result = await queryDNS(cleanDomain, type, providerUrl);
      const answers = filterAnswers(result.Answer ?? [], type);
      if (answers.length > 0) {
        usualResults[type] = (type === 'CAA' && PROVIDERS[provider].caaHex)
          ? answers.map(record => ({ ...record, data: parseCAA(record.data) }))
          : answers;
      }
    } catch (err) {
      console.error(`Error querying ${type}:`, err);
    }
  };

  // Subdomain detection is DNS-native and PSL-free: an SOA query returns the
  // record in the *Answer* section only at a zone apex; for a name inside a
  // zone (a normal subdomain) the Answer is empty and the enclosing zone's SOA
  // comes back in *Authority* instead. Both DoH providers behave this way.
  // SOA is queried FIRST and alone because its verdict decides which of the
  // later requests to skip — that's the one unavoidable serialization point.
  // On any SOA *error* we leave isSubdomain false (treat as apex) so a failed
  // lookup never hides data.
  let isSubdomain = false;
  let parentZone  = null;
  try {
    const soaResult = await queryDNS(cleanDomain, 'SOA', providerUrl);
    const soaAnswers = filterAnswers(soaResult.Answer ?? [], 'SOA');
    if (soaAnswers.length > 0) {
      usualResults.SOA = soaAnswers;
    } else {
      isSubdomain = true;
      const authSoa = (soaResult.Authority ?? []).find(r => r.type === DNS_TYPE.SOA);
      if (authSoa?.name) parentZone = authSoa.name.replace(/\.$/, '');
    }
  } catch (err) {
    console.error('Error querying SOA:', err);
  }

  // Everything below is independent of everything else (each is a distinct DNS
  // name/type), so once the SOA verdict is in we fan the whole batch out at
  // once instead of awaiting each in series.
  const remainingUsual = RECORD_TYPES.usual.filter(type =>
    // SOA already fetched above; a subdomain has no NS of its own.
    type !== 'SOA' && !(type === 'NS' && isSubdomain)
  );

  // For a subdomain, skip the organizational-domain-only records (MTA-STS,
  // TLS-RPT) — they can't exist there, so querying them is wasted.
  const emailRecords = isSubdomain
    ? RECORD_TYPES.emailSecurity.filter(record => !record.orgScoped)
    : RECORD_TYPES.emailSecurity;

  const selectors = dkimSelectors?.trim()
    ? dkimSelectors.split(',').map(s => s.trim()).filter(s => s)
    : [];

  // Tasks return { label, records } (or null) so emailSecurityResults can be
  // assembled in a stable display order regardless of which resolves first.
  const emailTask = async ({ type, name, label }) => {
    try {
      const result = await queryDNS(`${name}.${cleanDomain}`, type, providerUrl);
      const answers = filterAnswers(result.Answer ?? [], type);
      return answers.length > 0 ? { label, records: answers } : null;
    } catch (err) {
      console.error(`Error querying ${label}:`, err);
      return null;
    }
  };

  const dkimTask = async selector => {
    const label = `${selector}._domainkey (TXT)`;
    try {
      const result = await queryDNS(`${selector}._domainkey.${cleanDomain}`, 'TXT', providerUrl);
      const answers = filterAnswers(result.Answer ?? [], 'TXT');
      if (answers.length === 0) return null;
      const records = await Promise.all(
        answers.map(async record => ({ ...record, ...(await classifyDkimKey(record.data)) }))
      );
      return { label, records };
    } catch (err) {
      console.error(`Error querying ${label}:`, err);
      return null;
    }
  };

  const [, emailResolved, dkimResolved] = await Promise.all([
    Promise.all(remainingUsual.map(fetchUsual)),
    Promise.all(emailRecords.map(emailTask)),
    Promise.all(selectors.map(dkimTask))
  ]);

  // SPF is derived from the TXT records already fetched above (no extra query)
  // and listed first to head the Email Security section, then the queried
  // records in their defined order, then DKIM in selector order.
  if (usualResults.TXT) {
    const spfRecords = usualResults.TXT.filter(record =>
      record.data && record.data.toLowerCase().includes('v=spf1')
    );
    if (spfRecords.length > 0) {
      emailSecurityResults['SPF (TXT)'] = spfRecords;
    }
  }
  for (const entry of [...emailResolved, ...dkimResolved]) {
    if (entry) emailSecurityResults[entry.label] = entry.records;
  }

  const [nsNetwork, soaCrossCheck] = await Promise.all([
    usualResults.NS ? resolveNSNetwork(usualResults.NS.map(r => r.data), providerUrl) : Promise.resolve(null),
    usualResults.SOA ? checkSoaCrossResolver(cleanDomain, provider) : Promise.resolve(null)
  ]);

  if (nsNetwork && usualResults.NS) {
    usualResults.NS = usualResults.NS.map(record => ({ ...record, ...nsNetwork[record.data] }));
  }

  return {
    domain: cleanDomain,
    provider: PROVIDERS[provider].label,
    usual: usualResults,
    emailSecurity: emailSecurityResults,
    soaCrossCheck,
    isSubdomain,
    parentZone
  };
}
