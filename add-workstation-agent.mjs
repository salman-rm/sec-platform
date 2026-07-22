/**
 * add-workstation-agent.mjs
 * Registers SEC-Workstation-01 agent in Firestore.
 * Run: node add-workstation-agent.mjs
 */
import admin from 'firebase-admin';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

const __filename = fileURLToPath(import.meta.url);
const __dirname  = dirname(__filename);

const envContent = readFileSync(join(__dirname, '.env.local'), 'utf8');
const env = {};
for (const line of envContent.split('\n')) {
  const eq = line.indexOf('=');
  if (eq > 0 && !line.startsWith('#')) {
    env[line.slice(0, eq).trim()] = line.slice(eq + 1).trim().replace(/^"(.*)"$/, '$1');
  }
}

if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert({
      projectId:   env['FIREBASE_PROJECT_ID'],
      clientEmail: env['FIREBASE_CLIENT_EMAIL'],
      privateKey:  env['FIREBASE_PRIVATE_KEY'].replace(/\\n/g, '\n'),
    }),
  });
}

const db      = admin.firestore();
const UID     = 'q4KfYkGLefhb8KmlZZdNYMyQMyy2';
const AGENT_ID = 'agent_vm_workstation_01';
const TOKEN    = 'a3f7c2e1d0b894561f2e3a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7';

const config = {
  agentId:     AGENT_ID,
  uid:         UID,
  token:       TOKEN,
  deviceId:    'vm-workstation-01',
  subnet:      '192.168.56.0/24',
  status:      'pending',
  hostname:    'sec-workstation',
  os:          'Alpine Linux 3.19',
  ip:          '192.168.56.102',
  lastCheckin: null,
  totalScans:  0,
  createdAt:   Date.now(),
  updatedAt:   Date.now(),
};

await db.doc(`users/${UID}/agent_config/${AGENT_ID}`).set(config);
console.log('✅ Workstation agent registered:', AGENT_ID);
console.log('   Token:', TOKEN);
console.log('   IP:   192.168.56.102');
process.exit(0);
