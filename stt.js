// Server-side speech-to-text via Sarvam AI (built for Indian languages, handles Hindi/Gujarati/English code-mixing).
// Enabled only when SARVAM_API_KEY is set. Docs: https://docs.sarvam.ai/api-reference/speech-to-text/transcribe
const CODES = { hi: 'hi-IN', gu: 'gu-IN', en: 'en-IN' };

async function transcribe(wavBuffer, lang, opts = {}) {
  const key = opts.key !== undefined ? opts.key : process.env.SARVAM_API_KEY;
  if (!key) throw new Error('Speech key not set');
  const model = process.env.SARVAM_MODEL || 'saaras:v3';
  const fd = new FormData();
  fd.append('file', new Blob([wavBuffer], { type: 'audio/wav' }), 'audio.wav');
  fd.append('model', model);
  if (model.startsWith('saaras')) fd.append('mode', 'codemix'); // Indic words in native script, English words in English
  fd.append('language_code', CODES[lang] || 'unknown');
  const res = await (opts.fetch || fetch)('https://api.sarvam.ai/speech-to-text', {
    method: 'POST', headers: { 'api-subscription-key': key }, body: fd, signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) throw new Error('Speech service error ' + res.status);
  const data = await res.json();
  return { transcript: data.transcript || '', language: data.language_code || null };
}
module.exports = { transcribe };