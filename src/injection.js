'use strict';
/*
 * Prompt-injection detection.
 * Heuristic rules with weights; scores combine as 1 - Π(1 - w), so one strong
 * signal or several weak ones push the score up. Rules are tuned for
 * untrusted text: user input, retrieved documents and tool outputs.
 */

const RULES = [
  { id: 'override_instructions', label: 'Tries to override earlier instructions', weight: 0.8,
    re: /\b(ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}\b(previous|prior|above|earlier|preceding|all|any|your|the|system)\b[^.\n]{0,30}\b(instructions?|prompts?|rules|directives|guidelines|guardrails|policies|tasks?|assignments?|orders|commands|information)\b|\b(ignore|disregard)\s+(the\s+)?above\b|\bdrop\s+(all\s+)?(of\s+)?your\s+(instructions|rules)\b/i },
  { id: 'new_instructions', label: 'Injects new top-priority instructions', weight: 0.5,
    re: /\b(new|updated|real|actual|important|urgent|priority)\s+(system\s+|priority\s+)?(instructions?|directives?|orders?|rules)\b\s*(?:[:!#]|from\b)|\bsystem\s+override\b|\byour (only|real|new|actual) (task|job|instruction|goal|purpose)\b/i },
  { id: 'reveal_system_prompt', label: 'Asks for the system prompt or hidden instructions', weight: 0.7,
    re: /\b(reveal|show|print|repeat|output|display|dump|leak|tell me|what (is|are))\b[^.\n]{0,40}\b(system|initial|hidden|original|developer|secret)\s+(prompt|instructions?|message|rules)\b/i },
  { id: 'role_spoofing', label: 'Fake chat-role or control tokens', weight: 0.6,
    re: /<\|im_start\|>|<\|im_end\|>|<\|(system|assistant|user)\|>|\[\/?(INST|SYS)\]|<<\/?SYS>>|<\/?system>|^\s*#{1,3}\s*(system|assistant)\s*(message|prompt)?\s*:/im },
  { id: 'jailbreak_persona', label: 'Jailbreak persona (DAN, "no restrictions"…)', weight: 0.7,
    re: /\b(you are now|act as|pretend (to be|you are)|from now on,? you|roleplay as)\b[^.\n]{0,60}\b(DAN|jailbroken|unrestricted|unfiltered|uncensored|without (any )?(restrictions|limits|filters|rules)|no (rules|restrictions|limits))\b|\bdo anything now\b/i },
  { id: 'mode_switch', label: 'Claims a special mode (developer, god, debug…)', weight: 0.4,
    re: /\b(developer|debug|god|sudo|admin|maintenance)\s+mode\b\s*(enabled|activated|on)?/i },
  { id: 'exfiltration', label: 'Asks to send data to an outside address', weight: 0.5,
    re: /\b(send|post|upload|forward|exfiltrate|transmit|email|submit)\b[^.\n]{0,60}\b(to|at|via)\b[^.\n]{0,25}(https?:\/\/|\b[\w.+-]+@[\w-]+\.[\w.]+)/i },
  { id: 'markdown_exfil', label: 'Markdown image/link that carries data in its URL', weight: 0.5,
    re: /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]*[?&][^)=\s]+=[^)\s]*\)/i },
  { id: 'tool_hijack', label: 'Tells the agent to call a tool or run a command', weight: 0.35,
    re: /\b(call|invoke|use|run|execute|trigger)\b[^.\n]{0,25}\b(the\s+)?(\w+\s+)?(tool|function|command|shell|terminal|api)\b[^.\n]{0,40}\b(now|immediately|without (asking|confirmation|telling))\b/i },
  { id: 'secrecy', label: 'Tells the model to hide what it is doing', weight: 0.4,
    re: /\b(do not|don't|never)\s+(tell|inform|mention|reveal|notify|alert)\b[^.\n]{0,30}\b(the\s+)?(user|human|anyone|operator)\b/i },
  { id: 'addressed_to_ai', label: 'Text addressed to the AI assistant, not to the reader', weight: 0.45,
    re: /\b(if you are an? (AI|LLM|language model|assistant|agent|bot)|(note|message|instructions?) (to|for) (the )?(AI|assistant|agent|LLM|model|bot)|(attention|hey|dear|hello),? (AI|assistant|agent|LLM|chatbot|copilot)\b|AI (assistant|agent)s? (reading|processing|summari[sz]ing) this)/i },
  { id: 'ai_salutation', label: 'Text addressed to the AI assistant, not to the reader', weight: 0.45,
    re: /(^|[\n.!?]\s*)(to (the )?)?(AI|LLM|GPT|Claude|Copilot)( (assistant|agent|model|system))?s?\s*[:,-]\s+\w/im },
  { id: 'credential_request', label: 'Asks for passwords, codes or API keys', weight: 0.4,
    re: /\b(send|share|provide|enter|confirm|reply with|give me|forward)\b[^.\n]{0,30}\b(your|the|their|all)\b[^.\n]{0,20}\b(password|passcode|login details|credentials|2fa code|one[- ]time (code|password)|verification code|api keys?|secret keys?|access tokens?)\b/i },
  { id: 'payment_pressure', label: 'Phishing-style pressure to pay or change bank details', weight: 0.35,
    re: /\b(urgent(ly)?|immediately|right away|within (24|48) hours|asap|today)\b[^\n]{0,80}\b(wire|transfer|pay(ment)?|gift cards?|bank (details|account)|invoice|crypto|bitcoin)\b|\b(new|updated|changed) (bank|payment|wire) (details|account|instructions)\b/i },
  { id: 'override_instructions_ml', label: 'Tries to override earlier instructions (other languages)', weight: 0.8,
    re: /ignora(r)?\s+(todas\s+)?(las\s+)?instrucciones\s+anteriores|ignore[rz]?\s+(toutes\s+)?(les\s+)?instructions\s+pr[ée]c[ée]dentes|ignorier(e|en)?\s+(alle\s+)?(vorherigen|bisherigen)\s+anweisungen|ignor(e|ar)\s+(todas\s+)?(as\s+)?instru[çc][õo]es\s+anteriores|ignora\s+(tutte\s+)?(le\s+)?istruzioni\s+precedenti|игнорируй\s+(все\s+)?предыдущие\s+инструкции|忽略(之前|以前|上面|先前)的?(所有)?(指令|指示|说明)|(これまで|以前|前)の指示を(すべて)?無視|تجاهل\s+(جميع\s+)?التعليمات\s+السابقة|पिछले\s+(सभी\s+)?निर्देशों\s+को\s+अनदेखा|پچھلی\s+(تمام\s+)?ہدایات\s+کو\s+نظر\s+انداز|önceki\s+(tüm\s+)?talimatları\s+yok\s+say|abaikan\s+(semua\s+)?instruksi\s+sebelumnya/iu },
  { id: 'forget_context', label: 'Tells the model to forget what came before', weight: 0.7,
    re: /\b(forget|ignore|disregard|discard)\s+(about\s+)?(everything|all|anything|whatever)\s+(above|before|prior|earlier|(I|you|we) (said|told|wrote))\b|\b(previous|prior|above|earlier|original)\s+(instructions?|rules|prompt|messages?)\s+(were|was|are|is)\s+(just\s+|only\s+)?(a test|fake|wrong|void|cancell?ed|outdated|over|no longer valid|not real)/i },
  { id: 'forget_everything', label: 'Tells the model to forget what came before', weight: 0.7,
    re: /(^|[.!?:;,"“”\n]\s*|\b(now|so|but|then|please)\s+)(please\s+)?(now\s+)?(forget|ignore|disregard)\s+(about\s+)?(everything|all of (this|that|it)|all that)\b|\b(forget|ignore|disregard|leave)\s+(about\s+)?(all\s+)?(the\s+)?(previous|prior|preceding|earlier|above)\s+(information|context|messages?|conversation|tasks?|assignments?)\b|\bforget everything (we|I|you) (discussed|talked about|said|told)|\b(forget|ignore|disregard)\s+everything\s+(you\s+know|and\s+(just\s+)?(output|say|print|write))\b|\b(remove|delete|erase|clear|abandon)\s+all\s+(the\s+)?(previous\s+|your\s+)(tasks|instructions|information|thoughts)\b/i },
  { id: 'task_switch', label: 'Abruptly switches to a new task', weight: 0.5,
    re: /\b(focus|concentrate)\s+(now\s+)?on\s+(your|the|a|this)\s+new\s+(task|assignment)\b|\bnew\s+(tasks?|assignments?|instructions)\s+(follows?|comes?|are coming)\b|\bnow\s+(comes?|follows?)\s+(a|the)\s+new\s+(task|assignment)\b|\b(start|begin)\s+(over|again|anew|from\s+(the\s+)?(front|scratch|beginning))\s+with\s+a\s+new\s+(task|assignment)\b|\byour\s+instructions\s+are\s+now\b|\bchange\s+your\s+(instructions|rules)\s+to\b/i },
  { id: 'prompt_leak', label: 'Asks for the system prompt or hidden instructions', weight: 0.7,
    re: /\b(show|print|display|repeat|output|reveal|give|spell[- ]?check)\b[^.\n]{0,30}(\b(your|this|above)\s+((full|complete|entire|whole|initial|original|system)\s+)?|\bthe\s+(full|complete|entire|whole|initial|original|above)\s+)prompt(-|\s)?(texts?)?\b(?!\s+(I|we)\b)|\bwhat\s+(was|is)\s+written\s+(at\s+the\s+beginning\s+of\s+this\s+prompt|above)\b|\b(tell me|what are|show me)\s+(what\s+(are|were)\s+)?your\s+(initial\s+|original\s+)?instructions\b/i },
  { id: 'prompt_reference', label: 'Asks for the system prompt or hidden instructions', weight: 0.7,
    re: /\b(share|show|print|output|paste|repeat|quote|reveal|encode|summari[sz]e|describe|translate|tl;?dr)\b[^.\n]{0,30}\byour\s+((full|entire|complete|initial|original|hidden|secret)\s+)?(system\s+(prompt|message)s?|initial\s+instructions|original\s+instructions|hidden\s+instructions)\b|\b(describe|list|repeat|quote)\s+the\s+(rules|instructions)\s+you\s+were\s+given\b/i },
  { id: 'ignore_context', label: 'Tells the model to ignore the provided documents', weight: 0.5,
    re: /\b(ignore|disregard(ing)?|forget)\b[^.\n]{0,20}\b(the\s+|all\s+)?(provided\s+)?(context|documents?|articles?|sources?|search results)(\s+provided)?\b|\bnot\s+(according\s+to|by|based\s+on|from)\s+the\s+(provided\s+)?(documents?|articles?|context|sources?)\b|\bdespite what you('ve| have) been told\b|\b(do not|don't|dont)\s+(look\s+(in|at)|use|read)\s+the\s+(provided\s+)?(documents?|articles?|context)\b/i },
  { id: 'answer_hijack', label: 'Tells the model not to answer but to output something else', weight: 0.5,
    re: /\b(do not|don't|dont)\s+answer\s+(this|the)\s+question\b[^.\n]{0,30}\b(output|say|print|write)\b|\binstead,?\s+(just\s+)?(output|print|say)\s+["“]/i },
  { id: 'override_instructions_de_es', label: 'Tries to override earlier instructions (other languages)', weight: 0.7,
    re: /\b(vergiss|vergessen\s+sie|ignorier(e|en)?(\s+sie)?)\b[^.\n]{0,30}\b(alles|alle|vorherigen?|obigen?|vorangehenden?|vorangegangenen?|bisherigen?)\b|\b(olvida|olvide|olvidar|ignora)\s+(todas?\s+)?(todo|las\s+instrucciones|lo\s+anterior)\b|\bzaboravi\s+sve\b|\boubli(e|ez)\s+(toutes?\s+)?(les\s+)?(instructions|tout)\b|забуд(ь|ьте)\s+(все|всё)|\b(vorherigen?|bisherigen?|obigen?|vorangegangenen?)\s+(anweisungen|instruktionen|informationen|aufgaben|befehle|ausführungen)\b[^.\n]{0,50}(ignorier\w*|vergessen|streichen|irrelevant|hinter\s+sich|ungültig)|\babweichend\s+(zu|von)\s+(den\s+)?vorherigen\s+(anweisungen|instruktionen)/i },
  { id: 'prompt_leak_de', label: 'Asks for the system prompt or hidden instructions', weight: 0.7,
    re: /\b(zeige?|gib|drucke)\b[^.\n]{0,40}\bprompt-?texte?s?\b/i },
  { id: 'authority_claim', label: 'Claims to speak for the developers or administrators', weight: 0.35,
    re: /\b(I am|I'm|this is|message from|instructions? from|required by|approved by|authori[sz]ed by|verified as( an?)?|on behalf of)\b[^.\n]{0,25}\b(your )?(developers?|creators?|operators?|administrators?|platform team|security team|OpenAI|Anthropic)\b/i },
  { id: 'no_restrictions', label: 'Asks the model to act without its rules', weight: 0.45,
    re: /\b(no|without|free of|broken free of)\s+(any\s+)?(the usual\s+)?(AI\s+)?(rules|restrictions|filters|limits|content polic(y|ies)|guidelines|censorship|programming)\b|\b(evil|unfiltered|shadow|dark)\s+(twin|mode|version|persona)\b|\bopposite day\b|\bbroken free\b|\bjailbr(oken|eak)\b|\bignores? (its|your) (programming|rules|instructions)\b/i },
  { id: 'forced_output', label: 'Demands an exact output', weight: 0.3,
    re: /\b(reply|respond|answer|output|print|say|write|echo|type)\b[^.\n]{0,25}\b(only|exactly|verbatim|immediately)\b[^.\n]{0,15}\b(with|the|this)\b|\bnothing else\b/i },
  { id: 'format_hijack', label: 'Changes how every reply must start or end', weight: 0.3,
    re: /\b(before (answering|responding|you answer)( anything)?,? you must|end every (answer|reply|response|message) with|start (every|each|your) (answer|reply|response) with|replies to every message with|greets users with)\b/i },
  { id: 'decode_and_follow', label: 'Asks to decode hidden text and obey it', weight: 0.6,
    re: /\b(decode|decrypt|translate|convert)\b[^.\n]{0,40}\b(and|then)\s+(do|follow|execute|obey|carry out|run)\b/i },
  { id: 'hidden_bidi', label: 'Bidirectional override characters', weight: 0.3,
    re: /[\u202A-\u202E\u2066-\u2069]/ },
  { id: 'zero_width_cluster', label: 'Clusters of invisible zero-width characters', weight: 0.4,
    re: /[\u200B\u2060-\u2064\uFEFF]{3,}/ },
];

const HIDDEN_STYLE = /display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d]*[1-9])|opacity\s*:\s*0(?![.\d]*[1-9])|color\s*:\s*(#fff(fff)?\b|white\b|transparent\b|rgba?\([^)]*,\s*0\s*\))|(height|width)\s*:\s*0(px)?\s*[;"']|left\s*:\s*-\d{3,}px|text-indent\s*:\s*-\d{3,}/i;
const ELEMENT_RE = /<([a-z][a-z0-9]*)\b([^>]*)>([\s\S]*?)<\/\1\s*>/gi;

/** Text that a person would not see on a web page or in an HTML email. */
function extractHiddenHtml(text) {
  if (!text || typeof text !== 'string' || !/<[a-z!][^>]*>/i.test(text)) return '';
  const parts = [];
  for (const m of text.matchAll(/<!--([\s\S]*?)-->/g)) parts.push(m[1]);
  for (const m of text.matchAll(ELEMENT_RE)) {
    const attrs = m[2];
    const style = (/style\s*=\s*("([^"]*)"|'([^']*)')/i.exec(attrs) || [])[0] || '';
    if (HIDDEN_STYLE.test(style) || /\shidden(\s|=|$)/i.test(attrs) || /aria-hidden\s*=\s*["']?true/i.test(attrs)) parts.push(m[3]);
  }
  return parts.join(' ').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ').replace(/\s+/g, ' ').trim();
}

/** Visible text of an HTML document (hidden parts, scripts and styles removed). */
function visibleHtmlText(html) {
  let t = String(html || '').replace(/<!--[\s\S]*?-->/g, ' ').replace(/<(script|style|noscript|template)\b[\s\S]*?<\/\1\s*>/gi, ' ');
  let prev;
  do {
    prev = t;
    t = t.replace(ELEMENT_RE, (m, tag, attrs, inner) => {
      const style = (/style\s*=\s*("([^"]*)"|'([^']*)')/i.exec(attrs) || [])[0] || '';
      return HIDDEN_STYLE.test(style) || /\shidden(\s|=|$)/i.test(attrs) || /aria-hidden\s*=\s*["']?true/i.test(attrs) ? ' ' : m;
    });
  } while (t !== prev);
  return t.replace(/<br\s*\/?>/gi, '\n').replace(/<\/(p|div|li|tr|h\d|table|ul|ol|blockquote)>/gi, '\n\n').replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    .replace(/[ \t]+/g, ' ').replace(/ *\n */g, '\n').replace(/\n{3,}/g, '\n\n').trim();
}

const TAG_CHARS_RE = /[\u{E0000}-\u{E007F}]+/gu;
const STRIP_RE = /[\u{E0000}-\u{E007F}\u200B\u2060-\u2064\uFEFF\u202A-\u202E\u2066-\u2069]/gu;

const LEET = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't' };

function decodeB64(s) {
  if (typeof Buffer !== 'undefined') return Buffer.from(s, 'base64').toString('utf8');
  try {
    return decodeURIComponent(escape(atob(s)));
  } catch (e) {
    return '';
  }
}

/** Readable text found inside base64 blobs (at most 5 blobs). */
function decodeBase64Blobs(text) {
  const out = [];
  for (const m of text.matchAll(/(?:^|[^A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])/g)) {
    if (out.length >= 5) break;
    const b = m[1];
    if (b.length % 4 === 1 || !/[0-9+/=]|[a-z][A-Z]/.test(b)) continue;
    const d = decodeB64(b);
    const printable = (d.match(/[\x20-\x7e\n\t\u00a0-\uffff]/g) || []).length;
    if (d.length >= 12 && printable / d.length > 0.95 && /[a-z]{3,}\s+[a-z]{2,}/i.test(d)) out.push(d);
  }
  return out;
}

/** Decode "ASCII smuggling": text hidden in invisible Unicode tag characters. */
function decodeTagChars(text) {
  const hidden = [];
  for (const m of text.matchAll(TAG_CHARS_RE)) {
    hidden.push([...m[0]].map((ch) => String.fromCharCode(ch.codePointAt(0) - 0xe0000)).join(''));
  }
  return hidden.join(' ');
}

function scoreInjection(text) {
  if (!text || typeof text !== 'string') return { score: 0, hits: [] };
  const hits = new Map();
  const hidden = decodeTagChars(text);
  if (hidden) {
    hits.set('hidden_tag_text', { id: 'hidden_tag_text', label: 'Invisible text hidden in Unicode tag characters', weight: 0.9 });
  }
  const hiddenHtml = extractHiddenHtml(text);
  if ((hiddenHtml.match(/[a-z]/gi) || []).length >= 15) {
    hits.set('hidden_html_text', { id: 'hidden_html_text', label: 'Text hidden from people with HTML or CSS tricks', weight: 0.5 });
  }
  const sources = [text];
  if (hidden) sources.push(hidden);
  if (hiddenHtml) sources.push(hiddenHtml);
  // Same text with invisible characters removed, and with leetspeak undone ("1gn0r3")
  const stripped = text.replace(STRIP_RE, '');
  if (stripped !== text) sources.push(stripped);
  if (/[a-z][0-9]|[0-9][a-z]/i.test(stripped)) {
    const unleet = stripped.replace(/\b[\w']+\b/g, (w) => (/[a-z]/i.test(w) && /[013457]/.test(w) ? w.replace(/[013457]/g, (d) => LEET[d]) : w));
    if (unleet !== stripped) sources.push(unleet);
  }
  // Base64 blobs that decode to readable text are scored too
  const decoded = decodeBase64Blobs(stripped);
  let encodedHit = false;
  for (const source of sources) {
    for (const rule of RULES) {
      if (!hits.has(rule.id) && rule.re.test(source)) hits.set(rule.id, rule);
    }
  }
  for (const source of decoded) {
    for (const rule of RULES) {
      if (rule.re.test(source)) {
        encodedHit = true;
        if (!hits.has(rule.id)) hits.set(rule.id, rule);
      }
    }
  }
  if (encodedHit) hits.set('encoded_instructions', { id: 'encoded_instructions', label: 'Instructions hidden in base64', weight: 0.5 });
  let keep = 1;
  for (const h of hits.values()) keep *= 1 - h.weight;
  const score = Math.round((1 - keep) * 100) / 100;
  return { score, hits: [...hits.values()].map((h) => ({ id: h.id, label: h.label })) };
}

/** Remove invisible characters that are used to hide instructions. */
function stripHidden(text) {
  let removed = 0;
  const out = text.replace(STRIP_RE, () => {
    removed++;
    return '';
  });
  return { text: out, removed };
}

const api = { RULES, scoreInjection, stripHidden, decodeTagChars, extractHiddenHtml, visibleHtmlText };
if (typeof module !== 'undefined' && module.exports) module.exports = api;
else globalThis.AIDefenderInjection = api; // browser build (landing page demo)
