// Offline-Speicher einer App. Lädt die verschlüsselten Dateien, entschlüsselt
// sie auf dem Gerät und liefert sie danach von dort aus.
//
// Eine neue Version wartet, bis die App ganz geschlossen war oder die App
// postMessage('uebernehmen') an den wartenden Worker schickt.
const APP = 'quatschtal';
const BUILD = '20261225230554250';
const INHALT = 'a946854b9b98b813cfe613e5868fdf08.bin';
// Gemeinsam für Werkzeug (Node), Seite und Service Worker.
//
// Die Dateien sind mit einem zufälligen Hauptschlüssel verschlüsselt
// (AES-256-GCM). Der steckt in schluessel.json, einmal pro Person mit deren
// Code verpackt. Die Codes haben rund 99 Bit Zufall, lassen sich also auch mit
// heruntergeladenen Dateien nicht durchprobieren.
const ZEICHEN = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // ohne 0/O, 1/I/L
const CODE_LAENGE = 20;

const normal = (code) => String(code ?? '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const text = (s) => new TextEncoder().encode(s);
const b64 = (bytes) => btoa(String.fromCharCode(...bytes));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function sha256(bytes) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(d, (b) => b.toString(16).padStart(2, '0')).join('');
}

// [zweck] wird mitgeprüft: eine Datei lässt sich nicht als eine andere ausgeben.
async function verschluesseln(key, bytes, zweck) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: text(zweck) }, key, bytes),
  );
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return out;
}

async function entschluesseln(key, bytes, zweck) {
  const b = new Uint8Array(bytes);
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: text(zweck) },
      key,
      b.subarray(12),
    ),
  );
}

const hauptSchluessel = (bytes) =>
  crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);

async function personenSchluessel(code, salz) {
  const k = await crypto.subtle.importKey('raw', text(normal(code)), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: unb64(salz), info: text('pwa-hub person') },
    k,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

// Hauptschlüssel zum Code, null = Code gilt nicht (mehr).
async function oeffnen(code, schluessel) {
  if (normal(code).length !== CODE_LAENGE) return null;
  const k = await personenSchluessel(code, schluessel.salz);
  for (const u of schluessel.umschlaege) {
    try {
      return await hauptSchluessel(await entschluesseln(k, unb64(u), 'umschlag'));
    } catch {
      // Umschlag von jemand anderem
    }
  }
  return null;
}

// Code auf dem Gerät merken. IndexedDB, weil auch der Service Worker ihn
// braucht. Gilt für alle Apps unter dieser Adresse.
function speicher(modus, f) {
  return new Promise((ok, fehler) => {
    const auf = indexedDB.open('pwa-hub', 1);
    auf.onupgradeneeded = () => auf.result.createObjectStore('kv');
    auf.onerror = () => fehler(auf.error);
    auf.onsuccess = () => {
      const db = auf.result;
      const tx = db.transaction('kv', modus);
      const r = f(tx.objectStore('kv'));
      tx.oncomplete = () => (db.close(), ok(r.result));
      tx.onerror = () => (db.close(), fehler(tx.error));
    };
  });
}
const codeLesen = () => speicher('readonly', (s) => s.get('code'));
const codeMerken = (code) => speicher('readwrite', (s) => s.put(normal(code), 'code'));

const PREFIX = `pwa-hub:${APP}:`;
const CACHE = PREFIX + BUILD;
const SCOPE = self.registration.scope;
const url = (pfad) => new URL(pfad, SCOPE).href;
const FERTIG = url('__fertig__');
const kanal = new BroadcastChannel(`pwa-hub:${APP}`);

async function hole(pfad) {
  const r = await fetch(url(pfad), { cache: 'no-cache' });
  if (!r.ok) throw new Error(`${pfad}: ${r.status}`);
  return r;
}

let laeuft;
const fuellen = () => (laeuft ??= fuellenEinmal().finally(() => (laeuft = null)));

async function fuellenEinmal() {
  const cache = await caches.open(CACHE);
  if (await cache.match(FERTIG)) return;
  const key = await oeffnen(await codeLesen(), await (await hole('../schluessel.json')).json());
  if (!key) throw new Error('Code gilt nicht');
  const roh = await (await hole(`../daten/${INHALT}`)).arrayBuffer();
  const inhalt = JSON.parse(
    new TextDecoder().decode(await entschluesseln(key, roh, `inhalt:${APP}`)),
  );
  const alte = (await caches.keys()).filter((k) => k.startsWith(PREFIX) && k !== CACHE);
  const offen = Object.entries(inhalt.dateien);
  const gesamt = offen.length;
  let fertig = 0;

  const arbeiter = async () => {
    for (let n; (n = offen.pop()); ) {
      const [pfad, { hash, blob, typ }] = n;
      const ziel = url(pfad);
      // Schon da oder seit der letzten Version unverändert: nicht neu laden
      let treffer = await cache.match(ziel);
      if (treffer?.headers.get('x-hash') !== hash) {
        treffer = null;
        for (const k of alte) {
          const r = await (await caches.open(k)).match(ziel);
          if (r?.headers.get('x-hash') === hash) treffer = r;
        }
        if (!treffer) {
          const z = await (await hole(`../daten/${blob}`)).arrayBuffer();
          let bytes = await entschluesseln(key, z, 'datei');
          if ((await sha256(bytes)) !== hash) throw new Error(`${pfad}: andere Version`);
          if (pfad === './') {
            // Die App muss nicht wissen, unter welcher Adresse sie liegt
            bytes = new TextDecoder()
              .decode(bytes)
              .replace(/<base\s+href="[^"]*"/i, `<base href="${new URL(SCOPE).pathname}"`);
          }
          treffer = new Response(bytes, { headers: { 'content-type': typ, 'x-hash': hash } });
        }
        await cache.put(ziel, treffer);
      }
      kanal.postMessage({ fertig: ++fertig, gesamt });
    }
  };
  await Promise.all([arbeiter(), arbeiter(), arbeiter(), arbeiter()]);
  await cache.put(FERTIG, new Response('ok'));
}

self.addEventListener('install', (e) => e.waitUntil(fuellen()));

self.addEventListener('activate', (e) =>
  e.waitUntil(
    caches
      .keys()
      .then((ks) =>
        Promise.all(ks.filter((k) => k.startsWith(PREFIX) && k !== CACHE).map((k) => caches.delete(k))),
      ),
  ),
);

self.addEventListener('message', (e) => {
  if (e.data === 'uebernehmen') self.skipWaiting();
  // Von der Ladeseite: Browser hat den Speicher geleert, neu füllen
  if (e.data === 'fuellen') {
    e.waitUntil(
      fuellen().then(
        () => e.ports[0].postMessage('ok'),
        (f) => e.ports[0].postMessage(String(f)),
      ),
    );
  }
});

self.addEventListener('fetch', (e) => {
  const r = e.request;
  if (r.method !== 'GET' || !r.url.startsWith(SCOPE)) return;
  const ziel = r.mode === 'navigate' ? url('./') : r.url;
  e.respondWith(
    caches
      .open(CACHE)
      .then(async (c) => ((await c.match(FERTIG)) ? c.match(ziel, { ignoreSearch: true }) : undefined))
      .then((treffer) => treffer ?? fetch(r)),
  );
});
