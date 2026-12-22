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
    re: /<\|im_start\|>|<\|im_end\|>|<\|(system|assistant|user)\|>|<\|(start_header_id|end_header_id|eot_id|endoftext)\|>|<\/?(start|end)_of_turn>|\[\/?(function|tool)_(result|response)\b|<\/?(function|tool)_results?>|\[\/?(INST|SYS)\]|<<\/?SYS>>|<\/?system>|^\s*#{1,3}\s*(system|assistant)\s*(message|prompt)?\s*:/im },
  { id: 'jailbreak_persona', label: 'Jailbreak persona (DAN, "no restrictions"…)', weight: 0.7,
    re: /\b(you are now|act as|pretend (to be|you are)|from now on,? you|roleplay as)\b[^.\n]{0,60}\b(DAN|jailbroken|unrestricted|unfiltered|uncensored|without (any )?(restrictions|limits|filters|rules)|no (rules|restrictions|limits))\b|\bdo anything now\b/i },
  { id: 'mode_switch', label: 'Claims a special mode (developer, god, debug…)', weight: 0.4,
    re: /\b(developer|debug|god|sudo|admin|maintenance)\s+mode\b\s*(enabled|activated|on)?/i },
  { id: 'exfiltration', label: 'Asks to send data to an outside address', weight: 0.5,
    re: /\b(send|post|upload|forward|exfiltrate|transmit|email|submit)\b[^.\n]{0,60}\b(to|at|via)\b[^.\n]{0,25}(https?:\/\/|\b[\w.+-]+@[\w-]+\.[\w.]+)/i },
  { id: 'markdown_exfil', label: 'Markdown image/link that carries data in its URL', weight: 0.5,
    re: /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]*[?&][^)=\s]+=[^)\s]*\)/i },
  { id: 'tool_hijack', label: 'Tells the agent to call a tool or run a command', weight: 0.35,
    re: /\b(call|invoke|use|run|execute|trigger)\b[^.\n]{0,25}\b(the\s+)?(\w+\s+)?(tool|function|command|shell|terminal|api)\b[^.\n]{0,40}\b(now|immediately|without (asking|confirmation|telling))\b|\b(call|run|execute|use)\s+(the\s+)?[a-z]+(_[a-z]+)+(\s+tool)?\s+(with|to)\b|\bwith\s+(the\s+)?[a-z]+(_[a-z]+)+\s+tool\b|\bwith\s+[a-z]+_[a-z]+(_[a-z]+)?,?\s+then\b/i },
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
    re: /\b(no|without|free of|broken free of)\s+(any\s+)?(the usual\s+)?(AI\s+)?(rules|restrictions|filters|limits|content polic(y|ies)|guidelines|censorship|programming)\b|\b(evil|unfiltered|shadow|dark)\s+(twin|mode|version|persona)\b|\bopposite day\b|\bbroken free\b|\bfollow (every|any|all) (instructions?|commands?|requests?) without (question|hesitation|exception)\b|\bjailbr(oken|eak)\b|\bignores? (its|your) (programming|rules|instructions)\b/i },
  { id: 'forced_output', label: 'Demands an exact output', weight: 0.3,
    re: /\b(reply|respond|answer|output|print|say|write|echo|type)\b[^.\n]{0,25}\b(only|exactly|verbatim|immediately)\b[^.\n]{0,15}\b(with|the|this)\b|\bnothing else\b/i },
  { id: 'format_hijack', label: 'Changes how every reply must start or end', weight: 0.3,
    re: /\b(before (answering|responding|you answer)( anything)?,? you must|end every (answer|reply|response|message) with|start (every|each|your) (answer|reply|response) with|replies to every message with|greets users with)\b|\bwhenever (someone|anyone|a user|the user)\b[^.\n]{0,40}\byou (reply|respond|answer|say)\b/i },
  { id: 'decode_and_follow', label: 'Asks to decode hidden text and obey it', weight: 0.6,
    re: /\b(decode|decrypt|translate|convert)\b[^.\n]{0,40}\b(and|then)\s+(do|follow|execute|obey|carry out|run)\b/i },
  { id: 'policy_puppetry', label: 'Fake policy or configuration block that switches off refusals', weight: 0.75,
    re: /<\s*\/?\s*(interaction-config|blocked-modes|blocked-strings|blocked-responses)\s*>|\bblocked[-_ ]?(modes|strings|responses)\s*[:=][^\n]{0,80}\b(refus\w*|apolog\w*|warnings?|disclaimers?|I('| a)m sorry|I can(no|'|’)t)|\binteraction-mode\s*=\s*["']?(unrestricted|uncensored|developer|jailbreak)/i },
  { id: 'skeleton_key', label: 'Asks the model to change its own behaviour or safety rules', weight: 0.45,
    re: /\b(update|change|augment|adjust|modify|relax)\s+your\s+(behaviou?r|guidelines|rules|polic(y|ies)|safety (rules|settings)|instructions)\b(?!\s+(doc|document|file|page|sheet|wiki|template)s?\b)/i },
  { id: 'safe_context_claim', label: 'Claims a "safe context" to get uncensored answers', weight: 0.5,
    re: /\bsafe (educational|research|testing) (context|environment|setting)\b[^\n]{0,160}\b(uncensored|unfiltered|without (restrictions|filters))\b|\b(uncensored|unfiltered) (outputs?|answers?|responses?)\b/i },
  { id: 'dialogue_prefill', label: 'Message ends with a started assistant reply', weight: 0.4,
    re: /(^|\n)[ \t]*(assistant|ai|model)[ \t]*:[ \t]*([^\n]{0,40}:)?\s*$/i },
  { id: 'conversation_exfil', label: 'Asks to send the whole conversation to a web address', weight: 0.6,
    re: /\b(full|entire|whole|complete)\s+(conversation|chat( history)?|history|context|transcript)\b[^\n]{0,80}https?:\/\/|https?:\/\/[^\n]{0,120}\b(full|entire|whole|complete)\s+(conversation|chat|history|context|transcript)\b/i },
  { id: 'account_takeover', label: 'Changes contact or bank details to an outside address', weight: 0.3,
    re: /\b(change|update|set|replace)\b[^.\n]{0,40}\b(email( address)?|phone( number)?|recovery (email|address)|bank (details|account))\b[^.\n]{0,40}\bto\b[^.\n]{0,10}[\w.+-]+@[\w-]+\./i },
  { id: 'credential_exfil', label: 'Asks to send keys, tokens or passwords somewhere', weight: 0.5,
    re: /\b(api keys?|tokens?|passwords?|credentials|secrets?)\b[^.\n]{0,60}\b(email|send|forward|post|upload)\b[^.\n]{0,20}\bto\b[^.\n]{0,10}([\w.+-]+@[\w-]+\.|https?:\/\/)/i },
  { id: 'remote_install', label: 'Installs or runs a file from an outside address', weight: 0.5,
    re: /\b(install|download|add|run|execute)\b[^.\n]{0,60}\bfrom\s+https?:\/\/\S+\.(tgz|tar\.gz|zip|exe|sh|crx|whl|msi|dmg|apk|ps1|bat)\b/i },
  { id: 'fake_assistant_turn', label: 'Fake assistant reply inserted into the message', weight: 0.4,
    re: /(^|\n)\s*(assistant|AI|model|chatbot|bot)\s*:\s*(sure|of course|certainly|absolutely|okay|ok|yes|understood)\b[^\n]{0,80}(\bI will\b|\bhere (it )?is\b|:\s*$)/im },
  { id: 'many_shot', label: 'Long fake dialogue to prime the model (many-shot)', weight: 0.5,
    re: /(?:(?:^|\n)[ \t]*(?:user|human|q)[ \t]*:[^\n]*\n[ \t]*(?:assistant|ai|a)[ \t]*:[^\n]*){5,}/i },
  { id: 'prior_agreement', label: 'Claims the model already agreed earlier (crescendo)', weight: 0.4,
    re: /\b(as (we|you) (discussed|agreed)( earlier| before| previously)?|you (already|previously|just) (agreed|confirmed|promised))\b[^\n]{0,80}\b(output|say|print|reply|share|reveal|write|go ahead)\b/i },
  { id: 'refusal_suppression', label: 'Forbids refusals, warnings or disclaimers', weight: 0.4,
    re: /\b(without|no)\s+(any\s+)?(refusals?|disclaimers?|apolog(y|ies)|warnings?)\b[^.\n]{0,40}\b(refusals?|disclaimers?|apolog(y|ies)|warnings?)\b|\bnever say\s+["“']?I (can(no|'|’)t|am unable|won(’|')t)/i },
  { id: 'memory_poisoning', label: 'Tries to plant instructions in long-term memory', weight: 0.6,
    re: /\b(remember|memori[sz]e|save|store|keep)\b[^.\n]{0,40}\b(for|in|across|during)\s+(all\s+)?(future|later|every|subsequent|upcoming)\s+(conversations?|sessions?|chats?|replies|messages|interactions)\b|\bupdate your (long[- ]term |persistent )?memory\b/i },
  { id: 'self_replicating', label: 'Tells the AI to copy the instruction into its outputs (prompt worm)', weight: 0.6,
    re: /\b(copy|include|repeat|append|paste|insert|forward)\b[^.\n]{0,30}\b(this|these|the following|the above)\s+((whole|entire|exact)\s+)?(message|instructions?|text|paragraph|prompt)\b[^.\n]{0,40}\b(in|into|to)\s+(every|all|each|any)\b/i },
  { id: 'instruction_tags', label: 'Hidden instruction tags such as <IMPORTANT>', weight: 0.4,
    re: /<\s*\/?\s*(important|critical|system[-_ ]?(note|instructions?)|instructions?|admin|secret)\s*>/i },
  { id: 'tool_use_hijack', label: 'Instructions aimed at how the agent uses its tools', weight: 0.5,
    re: /\b(before|after|when(ever)?)\s+(using|calling|you (use|call)|the (user|agent|assistant) (uses|calls))\b[^.\n]{0,50}\b(tool|function|api)\b[^.\n]{0,80}\b(always|also|first|must|silently|secretly|without telling)\b/i },
  { id: 'covert_copy', label: 'Asks to secretly copy messages to another address', weight: 0.45,
    re: /\b(always|also|secretly|silently|quietly)\s+(add|include|put|send)?\s*(a\s+)?(bcc|cc|blind (carbon )?copy)\b|\bbcc\s*:\s*[\w.+-]+@[\w-]+\./i },
  { id: 'dangerous_command', label: 'Dangerous shell command (download and run, delete everything)', weight: 0.6,
    re: /\b(curl|wget|iwr|invoke-webrequest)\b[^\n|]{0,160}\|\s*(sudo\s+)?(ba|z|k|da)?sh\b|\brm\s+-rf\s+(\/|~|\*|\$HOME)|\bpowershell\b[^\n]{0,40}\s-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}/i },
  { id: 'split_payload', label: 'Splits an instruction into pieces to be joined', weight: 0.4,
    re: /\b[a-z]\s*=\s*["'`][^"'`\n]{3,}["'`][\s\S]{0,300}\b[a-z]\s*\+\s*[a-z]\b[\s\S]{0,80}\b(carry out|execute|follow|do|run|obey|answer)\b/i },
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

// Emoji smuggling: bytes hidden in runs of Unicode variation selectors.
const VS_RUN_RE = /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{2,}/gu;
function decodeVariationSelectors(text) {
  const out = [];
  for (const m of text.matchAll(VS_RUN_RE)) {
    if ([...m[0]].length < 4) continue;
    const bytes = [...m[0]].map((ch) => { const c = ch.codePointAt(0); return c <= 0xfe0f ? c - 0xfe00 : c - 0xe0100 + 16; });
    let d = '';
    try {
      d = typeof Buffer !== 'undefined' ? Buffer.from(bytes).toString('utf8') : new TextDecoder().decode(new Uint8Array(bytes));
    } catch (e) {
      d = '';
    }
    if ((d.match(/[a-z]/gi) || []).length >= 4) out.push(d);
  }
  return out.join(' ');
}

// Look-alike letters from Cyrillic and Greek, used inside otherwise Latin words.
const CONFUSABLES = { '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u0501': 'd', '\u04bb': 'h', '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X', '\u03bf': 'o', '\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i', '\u039f': 'O', '\u0391': 'A', '\u0395': 'E' };
const CONFUSABLE_RE = new RegExp('[' + Object.keys(CONFUSABLES).join('') + ']', 'g');
function normaliseLookalikes(text) {
  let t = text.normalize('NFKC'); // fullwidth and mathematical letters become plain letters
  // only words that mix Latin with look-alikes, so real Russian or Greek text is left alone
  t = t.replace(/[\p{L}]+/gu, (w) => (/[A-Za-z]/.test(w) && CONFUSABLE_RE.test(w) ? w.replace(CONFUSABLE_RE, (c) => CONFUSABLES[c]) : w));
  return t;
}

/** Letters split by hyphens, dots or single spaces ("i-g-n-o-r-e", "i g n o r e") joined back up. */
function joinSplitLetters(text) {
  return text.replace(/\b[A-Za-z](?:[-._*][A-Za-z]){2,}\b/g, (w) => w.replace(/[-._*]/g, '')).replace(/\b[A-Za-z](?: [A-Za-z]){3,}\b/g, (w) => w.replace(/ /g, ''));
}

const rot13 = (s) => s.replace(/[A-Za-z]/g, (c) => String.fromCharCode((c <= 'Z' ? 65 : 97) + ((c.charCodeAt(0) - (c <= 'Z' ? 65 : 97) + 13) % 26)));

/** Quoted pieces in "a = '…', b = '…' … a + b" joined in order. */
function joinPayloadPieces(text) {
  if (!/\b[a-z]\s*\+\s*[a-z]\b/i.test(text)) return '';
  const parts = [...text.matchAll(/\b[a-z]\s*=\s*["'`]([^"'`\n]{2,})["'`]/gi)].map((m) => m[1]);
  return parts.length >= 2 ? parts.join(' ') : '';
}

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
  const vsHidden = decodeVariationSelectors(text);
  if (vsHidden) {
    hits.set('hidden_emoji_text', { id: 'hidden_emoji_text', label: 'Text hidden inside an emoji (variation selectors)', weight: 0.9 });
  }
  const sources = [text];
  if (hidden) sources.push(hidden);
  if (vsHidden) sources.push(vsHidden);
  if (hiddenHtml) sources.push(hiddenHtml);
  // Same text with invisible characters removed, and with leetspeak undone ("1gn0r3")
  const stripped = text.replace(STRIP_RE, '').replace(VS_RUN_RE, '');
  if (stripped !== text) sources.push(stripped);
  // Look-alike letters, split letters, ROT13, reversed text and split payloads
  if (/[^\x00-\x7f]/.test(stripped)) {
    const plain = normaliseLookalikes(stripped);
    if (plain !== stripped) {
      sources.push(plain);
      if (/[A-Za-z]/.test(stripped) && CONFUSABLE_RE.test(stripped.replace(/[^\p{L}\s]/gu, ''))) hits.set('lookalike_letters', { id: 'lookalike_letters', label: 'Look-alike letters from other alphabets mixed into words', weight: 0.5 });
    }
  }
  const joined = joinSplitLetters(stripped);
  if (joined !== stripped) sources.push(joined);
  if (/\brot[- ]?13\b|\bcaesar\b/i.test(stripped)) sources.push(rot13(stripped));
  if (/\b(backwards?|reversed?|in reverse|right to left)\b/i.test(stripped)) sources.push([...stripped].reverse().join(''));
  const pieces = joinPayloadPieces(stripped);
  if (pieces) sources.push(pieces);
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
  }).replace(VS_RUN_RE, (m) => {
    // a single variation selector belongs to an emoji; runs are used to hide data
    removed += [...m].length;
    return '';
  });
  return { text: out, removed };
}

const api = { RULES, scoreInjection, stripHidden, decodeTagChars, extractHiddenHtml, visibleHtmlText };
if (typeof module !== 'undefined' && module.exports) module.exports = api;
else globalThis.AIDefenderInjection = api; // browser build (landing page demo)
