# ScamGuard — multilingual voice scam-call assistant

A voice-first assistant that listens for scam tactics (OTP theft, fake police/bank, "digital arrest", lottery and
refund lures, remote-access apps) in **Hindi, Gujarati and English**, including romanized and mixed speech such as
"Sir, aapka account block ho jayega, abhi OTP bataiye". Built for elderly and first-time digital-payment users.

## Run
```
docker compose up --build        # then open http://localhost:3000
```
No keys needed. Without Docker: `node server.js` (Node 18+). Tests: `npm test`. Evaluation: `npm run eval`.
Use **Chrome** (live listening uses its Web Speech API). Phone browsers only allow the microphone on HTTPS or localhost.

## Two modes
- **Live (speakerphone):** the user ticks consent, presses Start, and puts the call on speakerphone. The browser mic
  transcribes in short segments and the transcript is re-checked after every segment, so a warning appears as soon as a tactic is heard.
- **After the call:** paste the conversation text. (Audio-file upload shows "key not set": transcription is not wired in this prototype.)
- **Try without a call:** the sample-call buttons replay fake Hinglish, Gujarati and normal calls line by line.

## What it does NOT do
It cannot tap normal cellular call audio, and never claims to. Live protection works only when the call is on
speakerphone and the phone microphone hears it. It does not run in the background: the page must be open.

## How detection works
1. **Rule engine (`public/engine.js`)** — runs first, offline, no key. Seven tactic types with patterns in Devanagari, Gujarati script,
   romanized Hindi/Gujarati and English. Handles STT spellings ("o t p", "ओ.टी.पी"), and treats "never share your OTP" as a warning, not a request.
   - *Strong* tactics: OTP/PIN request, money pressure, threats, secrecy ("don't hang up"), remote-access/link.
   - *Weak* tactics: impersonation, urgency, lure (prize/refund/job).
   - Verdict: **scam** = 2+ strong, or 1 strong + 1 weak. **suspicious** = 1 strong, or 2 weak. Otherwise **none**. Under 4 words = **unclear**.
   - Never says "safe": the best result is "No scam signs detected yet".
2. **Optional AI second opinion (`llm.js`)** — only if `ANTHROPIC_API_KEY` is set, and only when rules did not already confirm a scam.
   The model returns tactic ids plus a quote copied from the transcript. Rules for it: unknown ids and quotes not found in the
   transcript are dropped (evidence required); errors and timeouts never escalate a call; the model never writes the warning text
   (fixed Hindi/Gujarati/English templates do); transcript text is treated as untrusted data. Without a key the app runs on rules alone.
3. **Output** — large visual warning, vibration, optional spoken warning (off by default: on speakerphone the caller could hear it; use earphones),
   the exact suspicious sentence quoted, a plain-language action, and confirmed-vs-uncertain separation.

## Consent and privacy
Nothing is analysed until the user ticks consent. Nothing is stored by the app. Trusted-contact alerts open the user's SMS app
with a pre-filled message only after an explicit confirmation, every time. Note: Chrome's speech recognition may send audio to Google's servers.

## Evaluation (`npm run eval`, cases in `eval/cases.json`)
| Set | Cases | Scam calls flagged scam | Genuine flagged scam |
|---|---|---|---|
| Core (written while building the engine, so optimistic) | 33 | 18/18 | 0/11 |
| Hard (added afterwards, paraphrases and tricky genuine calls) | 10 | 3/7 | 0/3 (1 soft "suspicious") |

The rules are strong on common scripts and weak on paraphrased scams (family-emergency, "read out the six digit number",
investment pitches). That gap is the reason for the AI second opinion. The AI path is unit-tested with a mocked API only;
it has not been measured against the live API. Test sentences are few and written by the team, not real call data.

## Layout
```
server.js           zero-dependency HTTP server + /api/analyze
llm.js              optional AI second opinion (key-gated)
public/engine.js    rule engine (browser + Node)
public/index.html   UI (English / Hindi / Gujarati), live listening, spoken answers, voice questions
eval/               labelled cases + runner
tests/              node:test suite (12 tests)
docker-compose.yml  one-command start on port 3000
```

## Known limits
- Browser-based, page must stay open; not an installed or background app.
- Web Speech accuracy varies with accent, noise and speakerphone quality; Gujarati voice output depends on the device's installed voices.
- Rules miss paraphrased scams without the AI layer; the eval set is small.
- Audio-file transcription and speaker separation (caller vs user) are not implemented.
- Future: Indic speech-to-text with diarization, a call-screening Android app for number warnings, telephony partnership for real call audio.
