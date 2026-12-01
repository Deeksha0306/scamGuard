const test = require('node:test');
const assert = require('node:assert');
const engine = require('../public/engine.js');
const { secondOpinion } = require('../llm.js');
const cases = require('../eval/cases.json');
const lc = (c) => (c.lang === 'gu' || c.lang === 'gujlish' ? 'gu' : c.lang === 'en' ? 'en' : 'hi');

test('core scam calls are flagged in every language', () => {
  for (const c of cases.filter((x) => !x.set && x.expect === 'scam')) {
    assert.strictEqual(engine.analyze(c.text, lc(c)).level, 'scam', c.text);
  }
});

test('core genuine calls are never flagged as scam', () => {
  for (const c of cases.filter((x) => x.expect === 'none')) {
    assert.notStrictEqual(engine.analyze(c.text, lc(c)).level, 'scam', c.text);
  }
});

test('"never share your OTP" warnings are not treated as OTP requests (3 languages)', () => {
  for (const t of ['Bank reminder: never share your OTP with anyone.', 'कृपया अपना ओटीपी कभी किसी के साथ साझा न करें।', 'તમારો ઓટીપી ક્યારેય કોઈની સાથે શેર ન કરો.']) {
    assert.ok(!engine.analyze(t, 'en').signals.some((s) => s.id === 'otp'), t);
  }
});

test('speech-to-text spellings of OTP are normalised', () => {
  assert.ok(engine.analyze('Please tell me your o t p now sir', 'en').signals.some((s) => s.id === 'otp'));
  assert.ok(engine.analyze('कृपया अपना ओ.टी.पी बताइए अभी', 'hi').signals.some((s) => s.id === 'otp'));
});

test('very short or empty audio is "unclear", never a guess', () => {
  assert.strictEqual(engine.analyze('hello ok', 'en').level, 'unclear');
  assert.strictEqual(engine.analyze('', 'en').level, 'unclear');
});

test('the app never says a call is safe', () => {
  for (const lang of ['en', 'hi', 'gu']) {
    const r = engine.analyze('Hi, confirming your appointment tomorrow at five o clock.', lang);
    assert.ok(!/\bsafe\b/i.test(r.headline), r.headline);
    assert.strictEqual(r.level, 'none');
  }
});

test('warnings come back in the requested language', () => {
  const t = 'Share your OTP right now or you will be arrested';
  assert.match(engine.analyze(t, 'hi').headline, /[\u0900-\u097F]/);
  assert.match(engine.analyze(t, 'gu').headline, /[\u0A80-\u0AFF]/);
});

test('language detection handles scripts and romanized speech', () => {
  assert.ok(engine.detectLanguages('आपका खाता बंद हो जाएगा, अभी बताइए').includes('hi'));
  assert.ok(engine.detectLanguages('તમારું ખાતું બંધ થઈ જશે, હમણાં જણાવો').includes('gu'));
  assert.ok(engine.detectLanguages('Please share the code from your phone').includes('en'));
  assert.ok(engine.detectLanguages('Aapka account block ho jayega, abhi batao').includes('hi'));
});

test('AI layer is off without a key and the app still works', async () => {
  const r = await secondOpinion('some long enough transcript here', { key: '' });
  assert.deepStrictEqual(r, { status: 'off', extra: [] });
});

const mockFetch = (body, ok = true) => async () => ({ ok, json: async () => ({ content: [{ type: 'text', text: JSON.stringify(body) }] }) });

test('AI layer adds a tactic only when the quote really appears in the transcript', async () => {
  const text = 'We detected unusual activity and need you to read out the six digit number sent to your phone.';
  const good = await secondOpinion(text, { key: 'k', fetch: mockFetch({ tactics: [{ id: 'otp', quote: 'read out the six digit number' }] }) });
  assert.strictEqual(good.extra.length, 1);
  const invented = await secondOpinion(text, { key: 'k', fetch: mockFetch({ tactics: [{ id: 'otp', quote: 'give me your password now' }, { id: 'made_up', quote: 'unusual activity' }] }) });
  assert.strictEqual(invented.extra.length, 0);
});

test('AI errors never escalate a call', async () => {
  const r = await secondOpinion('a reasonably long transcript to check here', { key: 'k', fetch: async () => { throw new Error('boom'); } });
  assert.strictEqual(r.status, 'error'); assert.deepStrictEqual(r.extra, []);
  const bad = await secondOpinion('a reasonably long transcript to check here', { key: 'k', fetch: mockFetch({}, false) });
  assert.strictEqual(bad.status, 'error');
});

test('AI-added evidence flows into the final verdict with fixed, translated labels', () => {
  const text = 'We detected unusual activity and need you to read out the six digit number sent to your phone.';
  const r = engine.analyze(text, 'hi', [{ id: 'otp', quote: 'read out the six digit number' }]);
  assert.ok(r.signals.some((s) => s.id === 'otp' && s.source === 'ai'));
  assert.match(r.signals.find((s) => s.id === 'otp').label, /[\u0900-\u097F]/);
});

test('bare sensitive keywords with no request never trigger (the "OTP, OTP, OTP" bug)', () => {
  for (const x of ['OTP, OTP, OTP, OTP, OTP, OTP.', 'Bank PIN. OTP. Bank information. Card number.', 'ओटीपी ओटीपी ओटीपी ओटीपी पिन', 'ઓટીપી ઓટીપી ઓટીપી પિન પિન']) {
    assert.ok(['none', 'unclear'].includes(engine.analyze(x, 'en').level), x);
  }
});

test('warnings against sharing never trigger, in every language', () => {
  for (const x of ['Do not share OTP or bank PIN with anyone.', "Please don't share your bank PIN, the bank never asks for it.", 'ओटीपी किसी को न बताएं, बैंक कभी ओटीपी नहीं मांगता।', 'તમારો ઓટીપી કે પિન કોઈને આપશો નહીં.', 'Kisi ko OTP ya PIN mat batana, bank kabhi nahi maangta.']) {
    assert.ok(['none', 'unclear'].includes(engine.analyze(x, 'en').level), x);
  }
});

test('a real request still triggers, even right after a warning sentence', () => {
  assert.strictEqual(engine.analyze("Don't worry sir, just tell me the OTP right now.", 'en').level, 'scam');
  assert.strictEqual(engine.analyze('Never share your OTP with anyone, but I need your OTP right now to stop the arrest.', 'en').level, 'scam');
  assert.ok(engine.analyze('Please share the OTP so I can confirm your delivery.', 'en').signals.some((s) => s.id === 'otp'));
});

test('the user describing their own past or planned actions is not a scam signal', () => {
  assert.strictEqual(engine.analyze('I already shared my OTP with them, what should I do now?', 'en').level, 'none');
  assert.strictEqual(engine.analyze('I will transfer the rent to your account tomorrow, is that fine?', 'en').level, 'none');
});