/**
 * One-off script: Register the VM agent in Firestore without deleting existing agents.
 * Run: node add-vm-agent.mjs
 */
import admin from 'firebase-admin';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { createRequire } from 'module';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// Load .env.local manually
const envPath = join(__dirname, '.env.local');
const envContent = readFileSync(envPath, 'utf8');
const env = {};
for (const line of envContent.split('\n')) {
  const [key, ...vals] = line.split('=');
  if (key && !key.startsWith('#') && vals.length) {
    env[key.trim()] = vals.join('=').trim().replace(/^"(.*)"$/, '$1');
  }
}

const FIREBASE_PROJECT_ID = env['FIREBASE_PROJECT_ID'];
const FIREBASE_CLIENT_EMAIL = env['FIREBASE_CLIENT_EMAIL'];
const FIREBASE_PRIVATE_KEY = env['FIREBASE_PRIVATE_KEY'].replace(/\\n/g, '\n');

if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert({
      projectId: FIREBASE_PROJECT_ID,
      clientEmail: FIREBASE_CLIENT_EMAIL,
      privateKey: FIREBASE_PRIVATE_KEY,
    }),
  });
}

const db = admin.firestore();

const UID = 'q4KfYkGLefhb8KmlZZdNYMyQMyy2';
const AGENT_ID = 'agent_vm_sec_target_01';
const TOKEN = '95eb4f0dc6b2675495a15128b9f81a7f09b2eabbbea703c6e4be4add58f30ed6';

const agentConfig = {
  agentId: AGENT_ID,
  uid: UID,
  token: TOKEN,
  deviceId: 'vm-sec-target-01',
  subnet: '192.168.56.0/24',
  status: 'active',
  hostname: 'sec-target',
  os: 'Alpine Linux 3.19',
  lastCheckin: null,
  totalScans: 0,
  createdAt: Date.now(),
  updatedAt: Date.now(),
};

try {
  // Check what already exists
  const existing = await db.collection(`users/${UID}/agent_config`).get();
  console.log(`Existing agent configs: ${existing.size}`);
  existing.docs.forEach(d => console.log('  -', d.id, d.data().status || ''));

  // Write the VM agent config (merge=false to set cleanly)
  await db.doc(`users/${UID}/agent_config/${AGENT_ID}`).set(agentConfig);
  console.log(`\n✓ VM agent registered: ${AGENT_ID}`);
  console.log(`  Token: ${TOKEN}`);
  console.log(`  Path: users/${UID}/agent_config/${AGENT_ID}`);

  // Verify
  const snap = await db.doc(`users/${UID}/agent_config/${AGENT_ID}`).get();
  console.log('\nVerification:', snap.exists ? 'EXISTS' : 'NOT FOUND');
  if (snap.exists) {
    const d = snap.data();
    console.log('  agentId:', d.agentId);
    console.log('  token matches:', d.token === TOKEN);
    console.log('  status:', d.status);
  }

  process.exit(0);
} catch (err) {
  console.error('ERROR:', err.message);
  process.exit(1);
}
