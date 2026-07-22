/**
 * Check what agent data exists in Firestore for the VM agent.
 */
import admin from 'firebase-admin';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const envContent = readFileSync(join(__dirname, '.env.local'), 'utf8');
const env = {};
for (const line of envContent.split('\n')) {
  const eq = line.indexOf('=');
  if (eq > 0 && !line.startsWith('#')) {
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim().replace(/^"(.*)"$/, '$1');
    env[key] = val;
  }
}

if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert({
      projectId: env['FIREBASE_PROJECT_ID'],
      clientEmail: env['FIREBASE_CLIENT_EMAIL'],
      privateKey: env['FIREBASE_PRIVATE_KEY'].replace(/\\n/g, '\n'),
    }),
  });
}

const db = admin.firestore();
const UID = 'q4KfYkGLefhb8KmlZZdNYMyQMyy2';
const AGENT_ID = 'agent_vm_sec_target_01';

async function check() {
  console.log(`\n=== Firestore data for VM agent [${new Date().toISOString()}] ===\n`);

  const collections = [
    'agent_config',
    'agent_processes',
    'agent_logins',
    'agent_fim',
    'agent_usb',
    'network_scans',
    'device_inventory',
  ];

  for (const col of collections) {
    const snap = await db.collection(`users/${UID}/${col}`).get();
    if (snap.empty) {
      console.log(`${col}: (empty)`);
    } else {
      snap.docs.forEach(d => {
        const data = d.data();
        const summary = col === 'agent_config'
          ? `status=${data.status}, lastCheckin=${data.lastCheckin}`
          : col === 'agent_processes'
          ? `processes=${data.processCount}, suspicious=${data.suspiciousCount}`
          : col === 'agent_logins'
          ? `events=${data.eventCount}, failures=${data.failures}`
          : col === 'agent_fim'
          ? `changes=${data.changeCount}`
          : col === 'agent_usb'
          ? `drives=${data.driveCount}`
          : col === 'network_scans'
          ? `devices=${data.deviceCount}`
          : col === 'device_inventory'
          ? `ip=${data.ip}, lastSeen=${data.lastSeenAt}`
          : JSON.stringify(data).slice(0, 80);
        console.log(`${col}/${d.id}: ${summary}`);
      });
    }
  }

  // Also check heartbeat data
  const hbSnap = await db.doc(`users/${UID}/agent_config/${AGENT_ID}`).get();
  if (hbSnap.exists) {
    const d = hbSnap.data();
    console.log(`\nHeartbeat data:`);
    console.log(`  lastCheckin: ${d.lastCheckin}`);
    console.log(`  updatedAt: ${d.updatedAt}`);
    console.log(`  status: ${d.status}`);
    console.log(`  hostname: ${d.hostname}`);
    console.log(`  ip: ${d.ip || d.ipAddress}`);
  }
}

check().then(() => process.exit(0)).catch(e => { console.error(e); process.exit(1); });
