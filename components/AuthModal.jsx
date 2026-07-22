/**
 * SEC Platform — Authentication Modal
 * Supports: Email sign-in / sign-up + Google OAuth
 * Matches the dark design system.
 */

import { useState } from 'react';
import { signInEmail, signUpEmail, signInGoogle, getAuthErrorMessage } from '../lib/firebaseAuth';

export default function AuthModal({ isAr, onClose }) {
  const [mode,    setMode]    = useState('signin'); // 'signin' | 'signup'
  const [name,    setName]    = useState('');
  const [email,   setEmail]   = useState('');
  const [pass,    setPass]    = useState('');
  const [loading, setLoading] = useState(false);
  const [gLoading,setGLoading]= useState(false);
  const [error,   setError]   = useState('');
  const [errCode, setErrCode] = useState(''); // raw Firebase error code for debugging

  const T = {
    en: {
      brand:      'SEC Platform',
      tagline:    'Professional Cybersecurity Intelligence',
      signin:     'Sign In',
      signup:     'Create Account',
      name:       'Full name',
      email:      'Email address',
      password:   'Password',
      signinBtn:  'Sign In',
      signupBtn:  'Create Account',
      google:     'Continue with Google',
      orDivider:  'or',
      switchTo:   { signin: "Don't have an account? ", signup: 'Already have an account? ' },
      switchLink: { signin: 'Create one', signup: 'Sign in' },
      forgot:     'Forgot password?',
      terms:      'By signing up you agree to our Terms of Service.',
    },
    ar: {
      brand:      'منصة SEC',
      tagline:    'استخبارات أمن سيبراني احترافية',
      signin:     'تسجيل الدخول',
      signup:     'إنشاء حساب',
      name:       'الاسم الكامل',
      email:      'البريد الإلكتروني',
      password:   'كلمة المرور',
      signinBtn:  'دخول',
      signupBtn:  'إنشاء الحساب',
      google:     'الدخول بـ Google',
      orDivider:  'أو',
      switchTo:   { signin: 'ليس لديك حساب؟ ', signup: 'لديك حساب بالفعل؟ ' },
      switchLink: { signin: 'أنشئ حساباً', signup: 'سجّل دخولك' },
      forgot:     'نسيت كلمة المرور؟',
      terms:      'بالتسجيل أنت توافق على شروط الخدمة.',
    },
  }[isAr ? 'ar' : 'en'];

  const reset = () => { setError(''); setErrCode(''); setName(''); setEmail(''); setPass(''); };

  const handleEmailSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      if (mode === 'signup') {
        await signUpEmail(email, pass, name);
      } else {
        await signInEmail(email, pass);
      }
      // Auth state change in index.jsx will handle closing this modal
    } catch (err) {
      console.error('[Auth] Email error:', err.code, err.message);
      setErrCode(err.code || '');
      setError(getAuthErrorMessage(err.code, isAr));
    } finally {
      setLoading(false);
    }
  };

  const handleGoogle = async () => {
    setError('');
    setErrCode('');
    setGLoading(true);
    try {
      await signInGoogle();
    } catch (err) {
      console.error('[Auth] Google error:', err.code, err.message);
      if (err.code !== 'auth/popup-closed-by-user') {
        setErrCode(err.code || '');
        setError(getAuthErrorMessage(err.code, isAr));
      }
    } finally {
      setGLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center p-4"
      style={{ background: 'rgba(7,13,26,0.95)', backdropFilter: 'blur(24px)' }}
      onClick={e => { if (e.target === e.currentTarget && onClose) onClose(); }}>

      {/* Background decoration */}
      <div className="absolute top-1/4 left-1/3 w-72 h-72 rounded-full bg-cyan-500/[0.04] blur-3xl pointer-events-none" />
      <div className="absolute bottom-1/4 right-1/3 w-48 h-48 rounded-full bg-blue-500/[0.03] blur-3xl pointer-events-none" />

      <div className="relative w-full max-w-sm animate-fade-in-up">
        {/* Card */}
        <div className="glass-card p-8" style={{ border: '1px solid rgba(255,255,255,0.08)' }}>

          {/* Close button — only when onClose is provided */}
          {onClose && (
            <button onClick={onClose}
              className="absolute top-4 right-4 w-7 h-7 flex items-center justify-center rounded-lg text-slate-500 hover:text-slate-200 hover:bg-white/[0.06] transition-all"
              aria-label="Close">
              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
              </svg>
            </button>
          )}

          {/* Logo */}
          <div className="flex flex-col items-center mb-7">
            <div className="w-12 h-12 rounded-2xl bg-gradient-to-br from-cyan-400 to-cyan-600 flex items-center justify-center font-black text-black text-xl shadow-lg shadow-cyan-500/25 mb-3">
              S
            </div>
            <div className="font-black text-lg gradient-text-cyan">{T.brand}</div>
            <div className="text-[11px] text-slate-500 mt-0.5">{T.tagline}</div>
          </div>

          {/* Tab toggle */}
          <div className="flex rounded-xl bg-white/[0.04] border border-white/8 p-1 mb-6">
            {['signin', 'signup'].map(m => (
              <button key={m} onClick={() => { setMode(m); reset(); }}
                className={`flex-1 py-1.5 rounded-lg text-xs font-semibold transition-all ${
                  mode === m
                    ? 'bg-cyan-500 text-black shadow-lg shadow-cyan-500/20'
                    : 'text-slate-400 hover:text-white'
                }`}>
                {T[m]}
              </button>
            ))}
          </div>

          {/* Google button */}
          <button onClick={handleGoogle} disabled={gLoading || loading}
            className="w-full flex items-center justify-center gap-2.5 py-2.5 rounded-xl border border-white/10 bg-white/[0.03] text-sm font-medium text-slate-200 hover:bg-white/[0.06] hover:border-white/20 transition-all disabled:opacity-50 mb-4">
            {gLoading
              ? <span className="w-4 h-4 border-2 border-slate-400/30 border-t-slate-400 rounded-full animate-spin" />
              : <svg className="w-4 h-4" viewBox="0 0 24 24">
                  <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/>
                  <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
                  <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"/>
                  <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/>
                </svg>
            }
            {T.google}
          </button>

          {/* Divider */}
          <div className="flex items-center gap-3 mb-4">
            <div className="flex-1 h-px bg-white/8" />
            <span className="text-[10px] text-slate-600 uppercase tracking-widest">{T.orDivider}</span>
            <div className="flex-1 h-px bg-white/8" />
          </div>

          {/* Form */}
          <form onSubmit={handleEmailSubmit} className="space-y-3">
            {mode === 'signup' && (
              <input value={name} onChange={e => setName(e.target.value)}
                placeholder={T.name} required
                className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-4 py-2.5 text-sm text-white placeholder-slate-600 focus:outline-none focus:border-cyan-500/40 focus:bg-white/[0.06] transition-all" />
            )}
            <input value={email} onChange={e => setEmail(e.target.value)}
              type="email" placeholder={T.email} required dir="ltr"
              className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-4 py-2.5 text-sm text-white placeholder-slate-600 focus:outline-none focus:border-cyan-500/40 focus:bg-white/[0.06] transition-all" />
            <input value={pass} onChange={e => setPass(e.target.value)}
              type="password" placeholder={T.password} required dir="ltr" minLength={6}
              className="w-full bg-white/[0.04] border border-white/10 rounded-xl px-4 py-2.5 text-sm text-white placeholder-slate-600 focus:outline-none focus:border-cyan-500/40 focus:bg-white/[0.06] transition-all" />

            {/* Error */}
            {error && (
              <div className="flex items-start gap-2 p-2.5 rounded-xl bg-red-500/[0.08] border border-red-500/20 animate-fade-in">
                <span className="text-red-400 text-sm shrink-0">⚠</span>
                <div>
                  <p className="text-red-400/90 text-xs leading-relaxed">{error}</p>
                  {errCode && (
                    <p className="text-red-600/70 text-[10px] mt-1 font-mono">{errCode}</p>
                  )}
                </div>
              </div>
            )}

            <button type="submit" disabled={loading || gLoading}
              className="btn-primary w-full py-2.5 text-sm disabled:opacity-50 disabled:transform-none disabled:shadow-none">
              {loading
                ? <span className="flex items-center justify-center gap-2">
                    <span className="w-3.5 h-3.5 border-2 border-black/30 border-t-black rounded-full animate-spin" />
                    {isAr ? 'جاري...' : 'Loading…'}
                  </span>
                : mode === 'signin' ? T.signinBtn : T.signupBtn
              }
            </button>
          </form>

          {/* Switch mode */}
          <p className="text-center text-[11px] text-slate-600 mt-4">
            {T.switchTo[mode]}
            <button onClick={() => { setMode(mode === 'signin' ? 'signup' : 'signin'); reset(); }}
              className="text-cyan-400 hover:text-cyan-300 transition-colors font-medium">
              {T.switchLink[mode]}
            </button>
          </p>

          {mode === 'signup' && (
            <p className="text-center text-[10px] text-slate-700 mt-3">{T.terms}</p>
          )}
        </div>
      </div>
    </div>
  );
}
