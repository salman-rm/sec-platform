/**
 * components/ContactModal.jsx — "Express Interest" overlay form
 */
import { useState } from 'react';

export default function ContactModal({ onClose, isAr, lang }) {
  const M = {
    en: {
      title: 'Express Interest',
      sub: "Fill in your details and we'll get back to you shortly.",
      name: 'Full Name', namePh: 'e.g. Mohammed Al-Ahmad',
      phone: 'Phone Number', phonePh: 'e.g. +965 9999 9999',
      message: 'Message (optional)', messagePh: 'Tell us about your business or ask a question…',
      send: 'Send Request', sending: 'Sending…', cancel: 'Cancel',
      successTitle: '✅ Request Sent!',
      successSub: "We'll contact you as soon as possible.",
      close: 'Close',
      errorPrefix: 'Error: ',
      required: '* Name and phone are required',
    },
    ar: {
      title: 'أُبدي رغبة',
      sub: 'أدخل بياناتك وسنتواصل معك في أقرب وقت.',
      name: 'الاسم الكامل', namePh: 'مثال: محمد الأحمد',
      phone: 'رقم الجوال', phonePh: 'مثال: +965 9999 9999',
      message: 'رسالة (اختياري)', messagePh: 'أخبرنا عن شركتك أو اطرح سؤالاً…',
      send: 'إرسال الطلب', sending: 'جاري الإرسال…', cancel: 'إلغاء',
      successTitle: '✅ تم إرسال طلبك!',
      successSub: 'سنتواصل معك في أقرب وقت.',
      close: 'إغلاق',
      errorPrefix: 'خطأ: ',
      required: '* الاسم والجوال مطلوبان',
    },
  };
  const m = isAr ? M.ar : M.en;
  const [formData, setFormData] = useState({ name: '', phone: '', message: '' });
  const [sending,  setSending]  = useState(false);
  const [success,  setSuccess]  = useState(false);
  const [formErr,  setFormErr]  = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!formData.name || !formData.phone) { setFormErr(m.required); return; }
    setSending(true); setFormErr('');
    try {
      await fetch('/api/contact', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...formData, lang }),
      });
      setSuccess(true);
    } catch (err) {
      setFormErr(m.errorPrefix + (err.message || 'Unknown error'));
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[200] flex items-center justify-center p-4"
      onClick={onClose}>
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" />
      <div
        className="relative w-full max-w-md rounded-2xl bg-[#0a1628] border border-white/10 p-6 shadow-2xl"
        dir={isAr ? 'rtl' : 'ltr'}
        onClick={e => e.stopPropagation()}>

        {success ? (
          <div className="py-8 text-center">
            <div className="text-4xl mb-3">✅</div>
            <h3 className="text-lg font-bold text-slate-100 mb-1">{m.successTitle}</h3>
            <p className="text-sm text-slate-400 mb-6">{m.successSub}</p>
            <button onClick={onClose}
              className="px-6 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-black font-semibold text-sm transition-all">
              {m.close}
            </button>
          </div>
        ) : (
          <>
            <div className="flex items-start justify-between mb-4">
              <div>
                <h3 className="text-base font-bold text-slate-100">{m.title}</h3>
                <p className="text-xs text-slate-400 mt-0.5">{m.sub}</p>
              </div>
              <button onClick={onClose}
                className="text-slate-500 hover:text-slate-300 text-lg leading-none ml-4">✕</button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label className="block text-xs text-slate-400 mb-1">{m.name}</label>
                <input type="text" placeholder={m.namePh} value={formData.name}
                  onChange={e => setFormData(d => ({ ...d, name: e.target.value }))}
                  className="w-full bg-white/[0.05] border border-white/10 rounded-xl px-3 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50" />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">{m.phone}</label>
                <input type="text" placeholder={m.phonePh} value={formData.phone}
                  onChange={e => setFormData(d => ({ ...d, phone: e.target.value }))}
                  className="w-full bg-white/[0.05] border border-white/10 rounded-xl px-3 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50" />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">{m.message}</label>
                <textarea placeholder={m.messagePh} value={formData.message} rows={3}
                  onChange={e => setFormData(d => ({ ...d, message: e.target.value }))}
                  className="w-full bg-white/[0.05] border border-white/10 rounded-xl px-3 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50 resize-none" />
              </div>

              {formErr && <p className="text-xs text-red-400">{formErr}</p>}

              <div className="flex gap-3 pt-1">
                <button type="submit" disabled={sending}
                  className="flex-1 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-black font-semibold text-sm transition-all disabled:opacity-50">
                  {sending ? m.sending : m.send}
                </button>
                <button type="button" onClick={onClose}
                  className="px-4 py-2.5 rounded-xl border border-white/10 text-slate-400 hover:text-slate-200 text-sm transition-all">
                  {m.cancel}
                </button>
              </div>
            </form>
          </>
        )}
      </div>
    </div>
  );
}
