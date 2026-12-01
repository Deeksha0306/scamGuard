// Reports how the rule engine does on eval/cases.json. Run: node eval/run.js
const engine = require('../public/engine.js');
const cases = require('./cases.json');
const lc = (c) => (c.lang === 'gu' || c.lang === 'gujlish' ? 'gu' : c.lang === 'en' ? 'en' : 'hi');
const all = cases.map((c) => ({ ...c, got: engine.analyze(c.text, lc(c)).level }));
for (const setName of ['core', 'hard']) report(setName, all.filter((r) => (r.set || 'core') === setName));
function report(setName, rows) {
console.log('\n=== ' + setName.toUpperCase() + ' set (' + rows.length + ' cases)' + (setName === 'core' ? ' — written while building, so optimistic' : ' — added afterwards, not tuned for') + ' ===');
const by = (e) => rows.filter((r) => r.expect === e);
const pct = (a, b) => (b ? Math.round((100 * a) / b) : 0) + '%';
const scam = by('scam'), sus = by('suspicious'), none = by('none');
console.log('Scam calls flagged as scam:        ', scam.filter((r) => r.got === 'scam').length + '/' + scam.length, pct(scam.filter((r) => r.got === 'scam').length, scam.length));
console.log('Scam calls flagged scam/suspicious:', scam.filter((r) => r.got !== 'none' && r.got !== 'unclear').length + '/' + scam.length);
console.log('Genuine calls wrongly flagged scam:', none.filter((r) => r.got === 'scam').length + '/' + none.length);
console.log('Genuine calls soft-flagged:        ', none.filter((r) => r.got === 'suspicious').length + '/' + none.length);
console.log('Suspicious cases rated suspicious: ', sus.filter((r) => r.got === 'suspicious').length + '/' + sus.length);
const langs = [...new Set(rows.map((c) => c.lang))];
for (const l of langs) { const s = scam.filter((r) => r.lang === l); if (s.length) console.log('  scam recall [' + l + ']:', s.filter((r) => r.got === 'scam').length + '/' + s.length); }
const miss = rows.filter((r) => r.got !== r.expect);
console.log('\nMismatches (' + miss.length + '):'); miss.forEach((r) => console.log(' - [' + r.lang + '] expected ' + r.expect + ', got ' + r.got + ': ' + r.text.slice(0, 80)));
}
