/**
 * SEC Platform — Firebase Auth helpers
 * Supports: Email/Password sign-in & sign-up, Google OAuth
 */

import { auth } from './firebase';
import {
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  signOut as _signOut,
  GoogleAuthProvider,
  signInWithPopup,
  onAuthStateChanged,
  updateProfile,
} from 'firebase/auth';

const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

// ── Email/Password ────────────────────────────────────────────────────────────

/**
 * Create a new account with email + password, optionally set displayName.
 * @returns {import('firebase/auth').User}
 */
export async function signUpEmail(email, password, displayName) {
  const cred = await createUserWithEmailAndPassword(auth, email, password);
  if (displayName?.trim()) {
    await updateProfile(cred.user, { displayName: displayName.trim() });
  }
  return cred.user;
}

/**
 * Sign in with email + password.
 * @returns {import('firebase/auth').User}
 */
export async function signInEmail(email, password) {
  const cred = await signInWithEmailAndPassword(auth, email, password);
  return cred.user;
}

// ── Google OAuth ──────────────────────────────────────────────────────────────

/**
 * Sign in with Google (popup).
 * @returns {import('firebase/auth').User}
 */
export async function signInGoogle() {
  const cred = await signInWithPopup(auth, googleProvider);
  return cred.user;
}

// ── Sign out ──────────────────────────────────────────────────────────────────

export async function signOut() {
  await _signOut(auth);
}

// ── Auth state listener ───────────────────────────────────────────────────────

/**
 * Subscribe to auth state changes.
 * @param {(user: import('firebase/auth').User | null) => void} callback
 * @returns {() => void} unsubscribe function
 */
export function onAuthChange(callback) {
  return onAuthStateChanged(auth, callback);
}

// ── Error messages ────────────────────────────────────────────────────────────

export function getAuthErrorMessage(code, isAr = false) {
  const msgs = {
    en: {
      'auth/email-already-in-use':        'This email is already registered. Try signing in.',
      'auth/invalid-email':               'Invalid email address.',
      'auth/weak-password':               'Password must be at least 6 characters.',
      'auth/user-not-found':              'No account found with this email.',
      'auth/wrong-password':              'Incorrect password.',
      'auth/invalid-credential':          'Invalid email or password.',
      'auth/too-many-requests':           'Too many failed attempts. Try again later.',
      'auth/popup-closed-by-user':        'Google sign-in was cancelled.',
      'auth/network-request-failed':      'Network error. Check your connection.',
      'auth/operation-not-allowed':       'This sign-in method is not enabled. Enable Email/Password in Firebase Console → Authentication → Sign-in method.',
      'auth/unauthorized-domain':         'This domain is not authorized. Add it in Firebase Console → Authentication → Settings → Authorized domains.',
      'auth/configuration-not-found':     'Firebase project not configured. Check your .env.local keys.',
      'auth/internal-error':              'Firebase internal error. Check your project settings.',
      'auth/api-key-not-valid.-please-pass-a-valid-api-key.': 'Invalid Firebase API key. Check NEXT_PUBLIC_FIREBASE_API_KEY in .env.local.',
      'auth/app-not-authorized':          'App not authorized. Check Firebase project settings.',
      'auth/missing-email':               'Please enter an email address.',
      'auth/requires-recent-login':       'Please sign out and sign in again to continue.',
      'auth/popup-blocked':               'Popup was blocked by the browser. Allow popups for this site.',
      'auth/cancelled-popup-request':     'Sign-in cancelled.',
      'auth/account-exists-with-different-credential': 'An account already exists with this email using a different sign-in method.',
    },
    ar: {
      'auth/email-already-in-use':        'هذا الإيميل مسجّل مسبقاً. حاول تسجيل الدخول.',
      'auth/invalid-email':               'بريد إلكتروني غير صالح.',
      'auth/weak-password':               'كلمة المرور يجب أن تكون 6 أحرف على الأقل.',
      'auth/user-not-found':              'لا يوجد حساب بهذا الإيميل.',
      'auth/wrong-password':              'كلمة مرور خاطئة.',
      'auth/invalid-credential':          'إيميل أو كلمة مرور غير صحيحة.',
      'auth/too-many-requests':           'محاولات كثيرة. حاول لاحقاً.',
      'auth/popup-closed-by-user':        'تم إغلاق نافذة Google.',
      'auth/network-request-failed':      'خطأ في الشبكة. تحقق من اتصالك.',
      'auth/operation-not-allowed':       'طريقة تسجيل الدخول غير مفعّلة. فعّل Email/Password في Firebase Console → Authentication → Sign-in method.',
      'auth/unauthorized-domain':         'هذا الدومين غير مصرّح به. أضفه في Firebase Console → Authentication → Settings → Authorized domains.',
      'auth/configuration-not-found':     'إعدادات Firebase غير صحيحة. تحقق من مفاتيح .env.local.',
      'auth/internal-error':              'خطأ داخلي في Firebase. تحقق من إعدادات المشروع.',
      'auth/api-key-not-valid.-please-pass-a-valid-api-key.': 'مفتاح Firebase API غير صالح. تحقق من NEXT_PUBLIC_FIREBASE_API_KEY في .env.local.',
      'auth/app-not-authorized':          'التطبيق غير مصرّح. تحقق من إعدادات مشروع Firebase.',
      'auth/missing-email':               'يرجى إدخال البريد الإلكتروني.',
      'auth/requires-recent-login':       'يرجى تسجيل الخروج وإعادة تسجيل الدخول.',
      'auth/popup-blocked':               'البراوزر منع النافذة المنبثقة. اسمح بالـ popups لهذا الموقع.',
      'auth/cancelled-popup-request':     'تم إلغاء تسجيل الدخول.',
      'auth/account-exists-with-different-credential': 'يوجد حساب بهذا الإيميل بطريقة تسجيل دخول مختلفة.',
    },
  };
  const map = msgs[isAr ? 'ar' : 'en'];
  // Return known message, or fall back showing the raw code for debugging
  return map[code] ?? `${isAr ? 'خطأ' : 'Error'} [${code ?? 'unknown'}]`;
}
