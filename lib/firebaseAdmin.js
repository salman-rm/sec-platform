/**
 * lib/firebaseAdmin.js — Firebase Admin SDK singleton
 *
 * Used exclusively in Next.js API routes (server-side only).
 * The Admin SDK bypasses Firestore security rules, so it is safe for
 * server-to-server writes that don't carry a user auth token.
 *
 * Required environment variables (.env.local):
 *   FIREBASE_PROJECT_ID    — Firebase project ID (same as NEXT_PUBLIC_FIREBASE_PROJECT_ID)
 *   FIREBASE_CLIENT_EMAIL  — Service account email
 *   FIREBASE_PRIVATE_KEY   — Service account private key (newlines as \n)
 *
 * Get these from Firebase Console → Project Settings → Service Accounts
 * → Generate new private key → download JSON, copy the three fields above.
 *
 * On Vercel: add all three to the Environment Variables panel.
 */

import admin from 'firebase-admin';

// Guard against re-initialisation in Next.js hot-reload / serverless warm starts
if (!admin.apps.length) {
  const privateKey = process.env.FIREBASE_PRIVATE_KEY;

  if (!process.env.FIREBASE_PROJECT_ID || !process.env.FIREBASE_CLIENT_EMAIL || !privateKey) {
    throw new Error(
      'Missing Firebase Admin env vars. ' +
      'Set FIREBASE_PROJECT_ID, FIREBASE_CLIENT_EMAIL, FIREBASE_PRIVATE_KEY in .env.local'
    );
  }

  admin.initializeApp({
    credential: admin.credential.cert({
      projectId:   process.env.FIREBASE_PROJECT_ID,
      clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
      // Vercel stores multi-line values with literal \n — convert back to real newlines
      privateKey:  privateKey.replace(/\\n/g, '\n'),
    }),
  });
}

/** Firestore Admin instance — use instead of the client-side `db` in API routes. */
export const adminDb = admin.firestore();
