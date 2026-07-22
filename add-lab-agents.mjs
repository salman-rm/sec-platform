/**
 * Register sec-server and sec-pc VM agents in Firestore.
 * Run from sec-platform directory: node add-lab-agents.mjs
 */
import admin from 'firebase-admin';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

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

const agents = [
  {
    agentId: 'agent_lab_sec_server',
    token: 'f6bec733aaab2009c68faf3d6d25ee9e389a30c16b926540802095f2f4347ba4',
    hostname: 'sec-server',
    os: 'Ubuntu 22.04',
    ip: '10.10.10.10',
    subnet: '10.10.10.0/24',
  },
  {
    agentId: 'agent_lab_sec_pc',
    token: '57d3a2b260e1f36938ba05d41b1c4b735d135323e406b3281e7e58da092d01d9',
    hostname: 'sec-pc',
    os: 'Ubuntu 22.04',
    ip: '10.10.10.20',
    subnet: '10.10.10.0/24',
  },
];

try {
  const existing = await db.collection(`users/${UID}/agent_config`).get();
  console.log(`Existing agents: ${existing.size}`);
  existing.docs.forEach(d => console.log('  -', d.id, d.data().status || ''));

  for (const agent of agents) {
    const doc = {
      agentId: agent.agentId,
      uid: UID,
      token: agent.token,
      deviceId: '',
      subnet: agent.subnet,
      status: 'pending',
      hostname: agent.hostname,
      os: agent.os,
      lastCheckin: null,
      totalScans: 0,
      createdAt: Date.now(),
      updatedAt: Date.now(),
    };
    await db.doc(`users/${UID}/agent_config/${agent.agentId}`).set(doc);
    console.log(`\n✓ Registered: ${agent.agentId}`);
    console.log(`  Token: ${agent.token}`);
  }

  console.log('\n=== All lab agents registered! ===');
  console.log('Now copy the configs to each VM and run the agent.');
  process.exit(0);
} catch (err) {
  console.error('ERROR:', err.message);
  process.exit(1);
}
