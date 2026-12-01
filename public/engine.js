// ScamGuard rule engine: Hindi (Devanagari + romanized), Gujarati (script + romanized), English, and mixed speech.
// Runs in the browser and in Node. Needs no API key. Never claims a call is "safe".
(function (root) {
  const L = (en, hi, gu) => ({ en, hi, gu });
  // latin entries are regex fragments; indic entries are plain substrings (inflection-friendly)
  const compile = (latin, indic) => new RegExp('\\b(?:' + latin.join('|') + ')\\b|' + indic.join('|'), 'i');

  const RULES = [
    { id: 'otp', strong: true, ctx: true, label: L('Asks for an OTP, PIN or card details', 'OTP, पिन या कार्ड की जानकारी माँग रहा है', 'OTP, પિન કે કાર્ડની વિગતો માંગે છે'),
      re: compile(['otp', 'cvv', 'm?pin', 'atm pin', 'password', 'card number', 'card details', 'card ka number', 'verification code', 'security code', 'code (bata|batao|share|bataiye|aapo|jaan)\\w*'],
        ['ओटीपी', 'ओ टी पी', 'पिन', 'पासवर्ड', 'कार्ड नंबर', 'कार्ड की जानकारी', 'सीवीवी', 'कोड बता', 'ઓટીપી', 'ઓ ટી પી', 'પિન', 'પાસવર્ડ', 'કાર્ડ નંબર', 'કાર્ડની વિગત', 'સીવીવી', 'કોડ આપ', 'કોડ જણાવ']),
      // "never share your OTP" is a warning, not a request
      guard: /never share|do not share|don'?t share|should not share|share na (kare|karo)|कभी (भी )?(किसी|शेयर)|साझा न|शेयर न|किसी के साथ.*न|ક્યારેય|શેર ન કરો|શેર ન કરશો|કોઈની સાથે.*ન/i },
    { id: 'money', strong: true, ctx: true, label: L('Pressures you to send money', 'पैसे भेजने का दबाव डाल रहा है', 'પૈસા મોકલવા દબાણ કરે છે'),
      re: compile(['transfer', 'send (the )?money', 'pay now', 'make the payment', 'processing fee', 'registration fee', 'pay (the )?(fee|fine|charges|amount)', 'safe account', 'rbi account', 'settlement', 'paise? (bhej|do|daal|de)\\w*', 'paisa (bhej|do|daal|moklo|nakho)\\w*', 'paise moklo', 'account (me|mein|ma) (daal|nakho|transfer|jama)\\w*', 'amount bhej\\w*', 'scan (the )?qr', 'qr code', 'gift card', 'bitcoin', 'rupiya moklo'],
        ['ट्रांसफर', 'पैसे भेज', 'पैसा भेज', 'पैसे डाल', 'पैसा डाल', 'रकम भेज', 'सेफ अकाउंट', 'खाते में', 'जमा कर', 'पेमेंट करें', 'प्रोसेसिंग फीस', 'गिफ्ट कार्ड', 'ટ્રાન્સફર', 'પૈસા મોકલ', 'પૈસા નાખ', 'રકમ મોકલ', 'સેફ એકાઉન્ટ', 'ખાતામાં', 'જમા કર', 'પેમેન્ટ કર', 'પ્રોસેસિંગ ફી', 'ગિફ્ટ કાર્ડ']) },
    { id: 'threat', strong: true, label: L('Threatens arrest, blocking or legal action', 'गिरफ्तारी, ब्लॉक या कानूनी कार्रवाई की धमकी', 'ધરપકડ, બ્લોક કે કાયદાકીય કાર્યવાહીની ધમકી'),
      re: compile(['arrest(ed)?', 'giraftar\\w*', 'dhar?pakad', 'warrant', 'jail|jel', 'suspend(ed)?', 'block ho\\w*', 'will be blocked', 'blocked', 'band ho\\w*', 'bandh thai\\w*', 'legal action', 'police case', 'case dar\\w*', 'case (file|chhe|nondh\\w*)', 'fraud case', 'money laundering', 'court (case|order|notice)', 'sim (card )?(will be )?(block|deactivat)\\w*', 'will be disconnected', 'connection kat\\w*', 'drugs?'],
        ['गिरफ्तार', 'वारंट', 'जेल', 'ब्लॉक', 'बंद हो जाएगा', 'बंद कर दिया', 'कानूनी कार्रवाई', 'मुकदमा', 'केस दर्ज', 'मनी लॉन्ड्रिंग', 'जुर्माना', 'सिम बंद', 'कनेक्शन कट', 'ड्रग्स', 'ધરપકડ', 'વોરંટ', 'જેલ', 'બ્લોક', 'બંધ થઈ જશે', 'કાયદાકીય કાર્યવાહી', 'કેસ નોંધ', 'મની લોન્ડરિંગ', 'દંડ', 'સિમ બંધ', 'કનેક્શન કપાઈ', 'ડ્રગ્સ']) },
    { id: 'secrecy', strong: true, label: L('Tells you to stay on the line or keep it secret', 'फोन न काटने या किसी को न बताने को कह रहा है', 'ફોન ન કાપવા કે કોઈને ન કહેવા જણાવે છે'),
      re: compile(["don'?t (tell|disconnect|hang|cut)", 'do not (tell|disconnect|hang|cut)', 'stay on the line', 'keep (this|it) (a )?(secret|confidential)', 'digital arrest', 'phone mat kat\\w*', 'call mat kat\\w*', 'mat kaat\\w*', 'kisi ko (mat|na|nahi) bata\\w*', 'line (par|pe) bane\\w*', 'koi ?ne kehta\\w*', 'phone kapta\\w*', 'call kapta\\w*', 'gopniya'],
        ['फोन मत काट', 'कॉल मत काट', 'किसी को मत बत', 'किसी को न बत', 'किसी को नहीं बत', 'लाइन पर बने', 'डिजिटल अरेस्ट', 'गोपनीय', 'ફોન કાપતા નહીં', 'ફોન ન કાપ', 'કૉલ ન કાપ', 'કોઈને કહેતા નહીં', 'કોઈને ન કહો', 'કોઈને કહેવું નહીં', 'લાઇન પર રહો', 'ડિજિટલ એરેસ્ટ', 'ગુપ્ત']) },
    { id: 'remote', strong: true, label: L('Asks you to install an app, open a link or share your screen', 'ऐप इंस्टॉल, लिंक खोलने या स्क्रीन शेयर करने को कह रहा है', 'એપ ઇન્સ્ટોલ, લિંક ખોલવા કે સ્ક્રીન શેર કરવા કહે છે'),
      re: compile(['any ?desk', 'team ?viewer', 'quick ?support', 'rustdesk', 'screen share', 'share (your )?screen', '(install|download) (this |the )?app', 'apk', 'click (on )?(the |this )?link', 'link (par|pe) click\\w*', 'link (kholo|kholiye|khol)', 'app (download|install)\\w*'],
        ['स्क्रीन शेयर', 'ऐप इंस्टॉल', 'ऐप डाउनलोड', 'एप डाउनलोड', 'लिंक पर क्लिक', 'लिंक खोल', 'एनीडेस्क', 'टीमव्यूअर', 'એપ ઇન્સ્ટોલ', 'એપ ડાઉનલોડ', 'સ્ક્રીન શેર', 'લિંક પર ક્લિક', 'લિંક ખોલ', 'એનીડેસ્ક', 'ટીમવ્યૂઅર']) },
    { id: 'impersonation', strong: false, label: L('Claims to be a bank, police, courier or government', 'बैंक, पुलिस, कूरियर या सरकारी अधिकारी बनकर बात कर रहा है', 'બેંક, પોલીસ, કુરિયર કે સરકારી અધિકારી હોવાનો દાવો કરે છે'),
      re: compile(['bank', 'rbi', 'sbi', 'hdfc', 'icici', 'police', 'cbi', 'ncb', 'customs', 'courier', 'fedex', 'dhl', 'trai', 'officer', 'inspector', 'cyber (cell|crime)', 'income tax', 'kyc', 'customer care', 'electricity (board|office)', 'bijli vibhag', 'aadhaar', 'aadhar', 'telecom department'],
        ['बैंक', 'आरबीआई', 'पुलिस', 'सीबीआई', 'कस्टम', 'कूरियर', 'ट्राई', 'अधिकारी', 'इंस्पेक्टर', 'साइबर सेल', 'साइबर क्राइम', 'इनकम टैक्स', 'केवाईसी', 'कस्टमर केयर', 'बिजली विभाग', 'आधार', 'दूरसंचार विभाग', 'બેંક', 'આરબીઆઈ', 'પોલીસ', 'સીબીઆઈ', 'કસ્ટમ', 'કુરિયર', 'અધિકારી', 'ઇન્સ્પેક્ટર', 'સાયબર સેલ', 'સાયબર ક્રાઇમ', 'ઇન્કમ ટેક્સ', 'કેવાયસી', 'કસ્ટમર કેર', 'વીજ વિભાગ', 'આધાર']) },
    { id: 'urgency', strong: false, label: L('Rushes you to act right now', 'अभी के अभी करने के लिए जल्दी मचा रहा है', 'તરત જ કરવા માટે ઉતાવળ કરાવે છે'),
      re: compile(['immediately', 'right now', 'urgent(ly)?', 'within \\d+ (minutes?|hours?|mins?)', 'last warning', 'final notice', 'abhi( ke abhi)?', 'turant', 'jaldi', 'fauran', 'aaj (hi|raat tak)', 'nahi to', 'hamna ?j', 'atyare ?j', 'tarat'],
        ['अभी', 'तुरंत', 'फौरन', 'जल्दी', 'आज ही', 'वरना', 'नहीं तो', 'आखिरी चेतावनी', 'હમણાં', 'તરત', 'ઝડપથી', 'અત્યારે જ', 'આજે જ', 'નહીંતર', 'છેલ્લી ચેતવણી']) },
    { id: 'lure', strong: false, label: L('Promises a prize, refund or job to lure you', 'इनाम, रिफंड या नौकरी का लालच दे रहा है', 'ઇનામ, રિફંડ કે નોકરીની લાલચ આપે છે'),
      re: compile(['lottery', 'lucky draw', 'you (have )?won', 'prize', 'inaam', 'cashback', 'refund', 'kbc', 'free gift', 'bijli bill', 'electricity bill', 'sim upgrade', 'job offer', 'work from home', 'part time job', 'guaranteed returns?', 'double your money', 'jeet\\w*'],
        ['लॉटरी', 'लकी ड्रॉ', 'इनाम', 'रिफंड', 'केबीसी', 'बिजली बिल', 'सिम अपग्रेड', 'पार्ट टाइम जॉब', 'गारंटीड रिटर्न', 'पैसे दोगुने', 'जीती', 'जीता', 'ઇનામ', 'લોટરી', 'લકી ડ્રો', 'રિફંડ', 'કેબીસી', 'લાઇટ બિલ', 'વીજળી બિલ', 'સિમ અપગ્રેડ', 'પાર્ટ ટાઇમ જોબ', 'ગેરંટીડ રિટર્ન', 'પૈસા બમણા', 'જીત્યા']) },
  ];

  const ADVICE = {
    scam: { en: ['Warning: this looks like a scam', 'Hang up now. Do not share any OTP or send money. Call your bank on the number printed on your card.'],
            hi: ['चेतावनी: यह धोखाधड़ी लग रही है', 'फोन काट दीजिए। OTP न बताएं, पैसे न भेजें। अपने कार्ड पर छपे नंबर से बैंक को फोन करें।'],
            gu: ['ચેતવણી: આ છેતરપિંડી લાગે છે', 'ફોન કાપી નાખો. OTP ન આપો, પૈસા ન મોકલો. કાર્ડ પર છપાયેલા નંબર પર બેંકને ફોન કરો.'] },
    suspicious: { en: ['Careful: something sounds off', 'This is not confirmed. Do not share OTPs or money. Hang up and call the organisation on its official number.'],
            hi: ['सावधान: कुछ गड़बड़ लग रही है', 'यह पक्का नहीं है। OTP या पैसे न दें। फोन काटकर आधिकारिक नंबर पर खुद फोन करें।'],
            gu: ['સાવધાન: કંઈક ગડબડ લાગે છે', 'આ નક્કી નથી. OTP કે પૈસા ન આપો. ફોન કાપીને સત્તાવાર નંબર પર જાતે ફોન કરો.'] },
    unclear: { en: ['Could not hear clearly', 'Please say that again, or upload a clearer recording. The app will not guess.'],
            hi: ['साफ सुनाई नहीं दिया', 'कृपया दोबारा बोलें या साफ रिकॉर्डिंग अपलोड करें। ऐप अंदाज़ा नहीं लगाएगा।'],
            gu: ['સ્પષ્ટ સંભળાયું નહીં', 'કૃપા કરીને ફરી બોલો અથવા સ્પષ્ટ રેકોર્ડિંગ અપલોડ કરો. એપ અંદાજ નહીં લગાવે.'] },
    none: { en: ['No scam signs detected yet', 'This does not mean the call is safe. Never share OTPs, PINs or send money to unknown callers.'],
            hi: ['अभी तक धोखाधड़ी के संकेत नहीं मिले', 'इसका मतलब यह नहीं कि कॉल सुरक्षित है। अनजान को OTP, पिन या पैसे कभी न दें।'],
            gu: ['હજુ સુધી છેતરપિંડીના સંકેત મળ્યા નથી', 'આનો અર્થ એ નથી કે કૉલ સુરક્ષિત છે. અજાણ્યાને OTP, પિન કે પૈસા ક્યારેય ન આપો.'] },
  };

  // ---- Context: a keyword alone is NOT a scam. Sensitive-data and money rules fire only when the words around
  // the keyword ask the listener for it, and never when they warn against it ("do not share your OTP").
  const J = (latin, indic) => new RegExp('\\b(?:' + latin.join('|') + ')\\b' + (indic.length ? '|' + indic.join('|') : ''), 'i');
  const NEG = J(["(?:do not|don'?t|dont|never|should not|must not|will not|won'?t)\\s+(?:ever\\s+|at all\\s+)?(?:share|tell|give|disclose|reveal|provide|send|enter|reply|transfer|pay|ask|asks|request)", 'never ask\\w*',
      '(?:mat|na|nahi|nahin)\\s+(?:kisi ko\\s+)?(?:bata|batao|batana|dena|dijiye|share|batayein|do|bhej)\\w*', '(?:bata|batana|dena|share|batayein)\\w*\\s+(?:mat|na|nahi)', 'kabhi\\s+(?:bhi\\s+)?(?:nahi|nahin|na|mat)',
      '(?:kyare|kyarey)\\s+(?:pan\\s+)?(?:na|nahi)', '(?:aapo|apsho|kaho|kehta|moklo)\\s+(?:nahi|nahin)', 'koine\\s+(?:na|nahi)\\s*\\w*', '(?:na|nahi)\\s+(?:aapo|apsho|kaho|moklo)'],
    ['साझा न', 'शेयर न', 'कभी (?:भी )?(?:किसी|नहीं|न|शेयर)', '(?:न|नहीं|मत) ?(?:बता|दें|दो|देना|शेयर|साझा|मांग|भेज)', 'नहीं मांगता', 'नहीं मांगते', 'ક્યારેય', 'શેર ન', '(?:ન|નહીં|નહિ) ?(?:આપ|કહ|શેર|જણાવ|માંગ|મોકલ)', 'આપશો નહીં', 'આપવો નહીં', 'માંગતી નથી', 'માંગતા નથી']);
  const REQ = J(['tell', 'share', 'give', 'send', 'read out', 'provide', 'enter', 'confirm', 'verify', 'need', 'needed', 'required', 'require', 'want', 'forward', 'dictate', 'pay', 'transfer', 'deposit',
      'bata\\w*', 'batao', 'bataiye', 'de ?do', 'dijiy?e', 'bol\\w*', 'bhej\\w*', 'chahiye', 'zaroorat', 'daal\\w*', 'kar(o|iye|do)', 'aapo', 'apo', 'jaanavo', 'janavo', 'kaho', 'batavo', 'moklo', 'joiy?e', 'joish', 'lakhavo', 'nakho', 'bharo'],
    ['बता', 'दे दो', 'दीजिए', 'दीजिये', 'देना', 'बोल', 'भेज', 'चाहिए', 'जरूरत', 'ज़रूरत', 'शेयर कर', 'साझा कर', 'पूछ', 'डाल', 'करें', 'करो', 'कीजिए', 'આપો', 'જણાવો', 'જણાવ', 'કહો', 'બતાવો', 'લખાવો', 'મોકલો', 'મોકલ', 'જોઈએ', 'જોઈશે', 'નાખો', 'ભરો', 'કરો']);
  // the user talking about their own past or planned actions is not a request ("I already shared my OTP", "I will transfer the rent")
  const SELF = J(['i (?:already |just |have |had )*(?:shared|gave|given|sent|told|entered)', "(?:i|we)(?:'ll| will| shall| am going to)\\s+\\w+", 'maine\\w*', 'mene', '(?:meri|mera) (?:otp|pin)'],
    ['मैंने', 'मैने', 'मेरा ओटीपी', 'मेरी', 'મેં ', 'મારો ઓટીપી', 'આપી દીધો', 'આપી દીધું', 'કહી દીધું']);
  const COND = J(['if you', 'unless', 'otherwise', 'agar aap', 'nahi to', 'nahi diya to'], ['अगर आप', 'यदि आप', 'नहीं तो', 'જો તમે', 'નહીં તો']);
  const BOUND = /[.,;:!?।\n]|\b(?:and|but|so|then|aur|lekin|magar|toh|ane|pan)\b|और|लेकिन|मगर|तो|અને|પણ|પરંતુ/i;
  const clause = (str, fromEnd) => { const parts = str.split(BOUND); return fromEnd ? parts[parts.length - 1] : parts[0]; };

  const OTP_RE = RULES.find((r) => r.id === 'otp').re;
  function matches(rule, sentence) {
    // "Don't tell anyone your OTP" is safety advice, so it must not count as a secrecy tactic
    if (rule.id === 'secrecy' && OTP_RE.test(sentence) && NEG.test(sentence)) return false;
    if (!rule.ctx) return rule.re.test(sentence);
    const g = new RegExp(rule.re.source, 'gi');
    let m;
    while ((m = g.exec(sentence))) {
      if (!m[0]) { g.lastIndex++; continue; }
      const end = m.index + m[0].length;
      const left = clause(sentence.slice(Math.max(0, m.index - 55), m.index), true);
      const right = clause(sentence.slice(end, end + 40), false);
      const win = left + ' ' + m[0] + ' ' + right;
      if (SELF.test(win)) continue;
      if (NEG.test(win) && !COND.test(left)) continue; // a warning, not a request
      if (REQ.test(win)) return true;                   // asked for
    }
    return false;                                       // bare keyword: ignore
  }

  function normalize(t) {
    return String(t || '').replace(/[\u2018\u2019]/g, "'").replace(/\bo[\s.]?t[\s.]?p\b/gi, 'otp')
      .replace(/([\u0900-\u097F\u0A80-\u0AFF])\.(?=[\u0900-\u097F\u0A80-\u0AFF])/g, '$1').trim();
  }

  // Which languages are in the transcript: script first, then romanized marker words.
  function detectLanguages(text) {
    const t = normalize(text), out = [];
    const count = (re) => (t.match(re) || []).length;
    if (count(/[\u0900-\u097F]/g) > 3 || count(/\b(hai|hain|aap|aapka|aapki|mujhe|batao|bataiye|kijiye|nahi|nahin|abhi|karo|mein|bhej\w*)\b/gi) >= 2) out.push('hi');
    if (count(/[\u0A80-\u0AFF]/g) > 3 || count(/\b(che|chhe|tame|tamaro|tamara|tamne|aapo|nathi|thai|jase|moklo|hamna|kem)\b/gi) >= 2) out.push('gu');
    if (count(/\b(the|your|is|will|you|this|please|share|have|from|and|to)\b/gi) >= 2) out.push('en');
    return out;
  }

  function classify(signals, words) {
    const strong = signals.filter((s) => s.strong).length, weak = signals.length - strong;
    if (words < 4) return 'unclear';
    if (strong >= 2 || (strong >= 1 && weak >= 1)) return 'scam';
    if (strong === 1 || weak >= 2) return 'suspicious';
    return 'none';
  }

  // extra: optional [{id, quote}] from the AI second opinion. They reuse our fixed labels; the AI never writes user-facing text.
  function analyze(text, lang, extra) {
    lang = lang || 'en';
    const clean = normalize(text);
    const words = clean ? clean.split(/\s+/).length : 0;
    const sentences = clean.split(/[.!?।\n]+/).map((s) => s.trim()).filter(Boolean);
    const signals = [];
    for (const rule of RULES) {
      const hit = sentences.find((s) => matches(rule, s));
      if (hit) signals.push({ id: rule.id, strong: rule.strong, label: rule.label[lang] || rule.label.en, quote: hit, source: 'rules' });
    }
    for (const x of extra || []) {
      const rule = RULES.find((r) => r.id === x.id);
      if (rule && !signals.some((s) => s.id === x.id)) signals.push({ id: rule.id, strong: rule.strong, label: rule.label[lang] || rule.label.en, quote: x.quote, source: 'ai' });
    }
    const level = classify(signals, words);
    const [headline, action] = ADVICE[level][lang] || ADVICE[level].en;
    return { level, words, signals, headline, action, languages: detectLanguages(text),
             confirmed: level === 'scam' ? signals : [], uncertain: level === 'suspicious' ? signals : [] };
  }

  const api = { analyze, detectLanguages, normalize, RULES, SEVERITY: { unclear: 0, none: 1, suspicious: 2, scam: 3 } };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.ScamEngine = api;
})(typeof self !== 'undefined' ? self : this);