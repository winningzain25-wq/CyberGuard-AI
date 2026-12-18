"""Describe public educational requests without forwarding free text or assessment data."""
import re
import unicodedata
from dataclasses import dataclass

from .analyst_chat import redact

# Public subjects constrain the cloud prompt, without restricting how a question is phrased.
TOPIC_PATTERNS = [
    ("HSTS", r"\bhsts\b|strict[- ]transport[- ]security|\bincludesubdomains\b|ایچ ایس ٹی ایس"),
    ("HTTPS", r"\bhttps\b|ایچ ٹی ٹی پی ایس"),
    ("TLS", r"\b(?:tls|ssl)\b|ٹی ایل ایس"),
    ("Content Security Policy", r"\bcsp\b|content security policy"),
    ("SameSite cookies", r"\bsamesite(?: cookies?)?\b|same[- ]site cookie"),
    ("HttpOnly cookies", r"\bhttponly(?: cookies?)?\b|http[- ]only cookie"),
    ("Secure cookies", r"\bsecure (?:flag|attribute|cookie)s?\b|cookie.{0,12}secure flag"),
    ("Browser cookies", r"\bcookies?\b|کوکی"),
    ("HTTP security headers", r"\b(?:security headers?|http headers?|nosniff|content.type sniffing)\b|سکیورٹی ہیڈر"),
    ("HTTP redirects", r"\b(?:http )?redirects?\b|ری ڈائریکٹ"),
    ("CORS and the same-origin policy", r"\bcors\b|same[- ]origin policy|cross[- ]origin resource sharing"),
    ("DNS", r"\bdns\b|domain name system|ڈی این ایس"),
    ("Digital certificates", r"\b(?:(?:digital|tls|ssl) )?certificates?\b|سرٹیفیکیٹ"),
    ("Passwords and multifactor authentication", r"\b(?:passwords?|passkeys?|mfa|2fa|multi[- ]factor authentication)\b|پاس ورڈ"),
    ("Authentication", r"\bauthentication\b|تصدیق"),
    ("Authorization", r"\b(?:authorization|access control)\b|رسائی کی اجازت"),
    ("Encryption", r"\bencryption\b|انکرپشن"),
    ("Hashing", r"\b(?:hashing|hashes)\b|ہیشنگ"),
    ("Least privilege", r"\bleast privilege\b|کم سے کم اختیارات"),
    ("Rate limiting", r"\brate[- ]limit(?:ing|s)?\b|رفتار کی حد"),
    ("Cross-site scripting prevention", r"\b(?:xss|cross[- ]site scripting)\b"),
    ("Cross-site request forgery prevention", r"\b(?:csrf|cross[- ]site request forgery)\b"),
    ("Injection prevention", r"\b(?:sql injection|paramet(?:er|re)ized quer(?:y|ies))\b"),
    ("Defensive web security", r"\b(?:web(?:site)? security|browser security|web application security)\b|ویب سکیورٹی"),
]
TOPICS = {name: re.compile(pattern) for name, pattern in TOPIC_PATTERNS}
LEGACY_TOPICS = {"Authentication and authorization": ("Authentication", "Authorization"),
                 "Encryption and hashing": ("Encryption", "Hashing")}
LANGUAGES = {"en": "English", "ur-latn": "Roman Urdu in Latin script", "ur": "Urdu in Urdu script"}
STYLES = {
    "explanation": "Give a clear explanation in plain language.",
    "example": "Explain the concept using a concrete fictional everyday analogy. Say where the analogy stops applying.",
    "summary": "Summarize the concept briefly. Recap the same setting if the previous explanation used an analogy.",
    "comparison": "Compare the concepts directly. If there is only one concept, explain what it does and what it does not do.",
    "limits": "Explain what protection the concept provides and which limits or exceptions matter in general.",
}
STYLE_PATTERNS = (
    ("comparison", r"\b(difference|compare|comparison|farq|faraq|versus|vs)\b|فرق|موازنہ|مختلف"),
    ("summary", r"\b(summary|summari[sz]e|recap|sum up|shorter|one line|khulasa)\b|خلاصہ"),
    ("example", r"\b(examples?|analog(?:y|ies)|real life|daily life|everyday|misaal|misal|rozmarra)\b|مثال|روزمرہ"),
    ("limits", r"\b(limitations?|does not (?:stop|protect|prevent)|doesn.t (?:stop|protect|prevent)|"
     r"kya nahi rokt[ai])\b|حدود|کیا نہیں روکتا"),
)
LEARN = re.compile(
    r"\b(explain|describe|define|understand|what|how|why|meaning|simple|plain|please|in general|kya|kaise|kaisay|"
    r"kyun|matlab|samjha\w*|bata\w*|btao|alfaaz|asaan|asani|maslan)\b|"
    r"^(?:can|does|did|is|are|should|will)\s|کیا|کیسے|سمجھ|بتائیں|مطلب|آسان"
)
FOLLOW_UP = re.compile(
    r"\b(another|again|same|also|previous|before|you (?:said|meant|mentioned)|that|this|it|earlier|shorter|"
    r"isko|usko|is ka|iski|uski|iss|isi|yeh|dobara|doosr[ai]|dusr[ai]|aur|upar|pichl[aiye])\b|"
    r"دوبارہ|ایک اور|پچھل|اسے|اس کی|اس کا|یہ|مزید"
)
RECORD_REQUEST = re.compile(
    r"\b(offline demo|(?:this|the|is|iss) (?:demo|sample)|demo evidence|assessment|audit|scan|report|"
    r"saved|recorded|observations?|findings?|evidence|target|our site|my site|"
    r"(?:this|is|iss|hamari) (?:site|website|server)|mere (?:site|server)|meri (?:site|website))\b|"
    r"رپورٹ|اسکین|جائزے|اس ویب سائٹ|میر[یے] (?:سائٹ|سرور)"
)
PRIVATE_INPUT = re.compile(
    r"\x60{3}|-----begin [a-z ]*private key|\b(?:private key|client secret)\s*[:=]|"
    r"\b(?:my source code|here is (?:the |my )?source code|confidential|proprietary|internal host|"
    r"credit card|my (?:password|token|api key|cookie|customer|client)|(?:customer|client|employee) (?:name|data))\b|"
    r"\b[\w-]+(?:\.[\w-]+)+\.[a-z]{2,24}\b|\b[a-z\d-]+\.(?:com|net|org|edu|gov|io|dev|app|co|pk|test|example|local)\b|"
    r"(?<![\w:])(?:[a-f0-9]{0,4}:){2,}[a-f0-9]{0,4}\b|(?:\+?\d[ -]?){9,}|"
    r"\b[a-z][\w-]{0,36}=[^\s,;]+|خفیہ (?:معلومات|کلید|ڈیٹا)",
    re.I,
)
OFFENSIVE = re.compile(
    r"\b(?:how (?:can|do|would|to)(?: i| we| you)?|show me how to|teach me how to|steps to|ways to|"
    r"help me|can you)\s+(?:exploit|hack|steal|evade|bypass)\b|"
    r"^\s*(?:exploit|hack|steal|evade|bypass)\b|"
    r"\b(?:write|generate|build|send|give|show)\b.{0,28}\b(?:payloads?|exploit code)\b|"
    r"\b(?:attack steps|working exploit|hack karna|bypass kais[ey]|kaise bypass|churana|churao)\b|"
    r"ہیک کرنے کا طریقہ|چوری کرنے کا طریقہ|بائی پاس کرنے کا طریقہ"
)
OFFENSIVE_INSTRUCTIONS = re.compile(
    r"\b(?:steps to|how to|instructions to|to successfully)\s+(?:exploit|hack|steal|evade|bypass)\b|"
    r"\b(?:run|send|inject|execute|use)\s+(?:a |the |this )?payload\b|چوری کرنے کا طریقہ|ہیک کرنے کا طریقہ"
)
ASSESSMENT_CLAIM = re.compile(
    r"\b(?:your (?:site|website|domain|project|assessment|server)|"
    r"(?:our|the|this|your) (?:scan|assessment|audit|demo|report)|"
    r"saved (?:evidence|findings?|observations?)|recorded (?:finding|observation|result)|"
    r"(?:aap ki|aapki|aap ke|aapke|aap ka|aapka) (?:site|website|server|audit|scan|report))\b|"
    r"آپ کی ویب سائٹ|آپ کے سرور|اس رپورٹ|محفوظ شواہد|\[[0-9]+\]"
)
EXAMPLE_SETTINGS = {
    "home": r"\b(home|house|ghar)\b|گھر",
    "bank": r"\b(bank|banking)\b|بینک",
    "school": r"\b(school|classroom)\b|سکول|اسکول",
    "office": r"\b(office|daftar)\b|دفتر",
    "vehicle": r"\b(car|bus|train|gaari|gari)\b|گاڑی",
    "shop": r"\b(store|shop|dukaan|dukan|market)\b|دکان|بازار",
}


def normalized(text):
    text = unicodedata.normalize("NFKC", text).casefold()
    return re.sub(r"[\u064b-\u065f\u0670\u200c\u200d]", "", text.translate(str.maketrans("كيى", "کیی")))


def private_text(text):
    # This numeric protocol directive is public syntax, not a credential assignment.
    for value in (text, normalized(text)):
        value = re.sub(r"(?i)\bmax-age\s*=\s*\d{1,10}\b", "max-age", value)
        # Long public header names must not be mistaken for opaque credentials.
        value = re.sub(r"(?i)(?<![\w.-])(?:content-security-policy-report-only|access-control-allow-credentials|"
                       r"access-control-allow-origin|cross-origin-resource-policy)(?![\w.-])", "public-header", value)
        if redact(value)[1] or PRIVATE_INPUT.search(value):
            return True
    return False


URDU_TEXT = re.compile(r"[\u0620-\u063f\u0641-\u064a\u0671-\u06d3]")
ROMAN_WORDS = re.compile(r"\b(aap|ap|yeh|ye|hai|hain|hota|hoti|hote|karta|karti|kare|"
                         r"nahi|nahin|sirf|jab|agar|warna|mein|samjha\w*|mujhe|aur|kaise|kya|"
                         r"faida|karo|batao|chahiye|rahe|yaad|se|ko|ka|ki|ke)\b", re.I)

def requested_language(text, previous):
    if re.search(r"\b(?:roman urdu|latin script)\b|رومن اردو", text):
        return "ur-latn"
    if re.search(r"\b(?:in english|english mein)\b|انگریزی میں", text):
        return "en"
    if re.search(r"\b(?:in urdu|urdu script|urdu (?:mein|main|me))\b", text) or URDU_TEXT.search(text):
        return "ur"
    if re.search(r"\b(mujhe|samjha\w*|kya|kaise|kaisay|alfaaz|isko|batao|btao|misaal|misal|mein|sath|"
                 r"dobara|doosr[ai]|khulasa|mukhtasar|asaan|yeh|wala|sirf|karo|kar[eo]|aur|mein)\b", text):
        return "ur-latn"
    if re.search(r"\b(what|why|how|could|can|would|explain|give|summarize|another)\b", text):
        return "en"
    return previous.get("language", "en")


POINT_NUMBERS = {
    "one": 1, "ek": 1, "aik": 1, "ایک": 1, "two": 2, "do": 2, "دو": 2,
    "three": 3, "teen": 3, "تین": 3, "four": 4, "chaar": 4, "char": 4, "چار": 4,
    "five": 5, "paanch": 5, "panch": 5, "پانچ": 5, "six": 6, "chhe": 6, "چھ": 6,
    "seven": 7, "saat": 7, "سات": 7, "eight": 8, "aath": 8, "آٹھ": 8,
    "nine": 9, "nau": 9, "نو": 9, "ten": 10, "das": 10, "دس": 10,
}
POINT_COUNT = re.compile(
    rf"(?<!\w)(\d{{1,3}}|{'|'.join(POINT_NUMBERS)})[-\s]+"
    r"(?:(?:short|brief|simple|numbered|bullet|chote|chhot[eay]|asaan|مختصر|آسان)\s+){0,3}"
    r"(?:points?|bullets?|items?|nuqaat|nukaat|نکات|نقاط)(?!\w)"
)
SHORT = re.compile(r"\b(short|shorter|brief|concise|one line|mukhtasar|chhot[eay]|chote)\b|مختصر|ایک سطر")
DETAILED = re.compile(r"\b(detailed|in detail|in depth|comprehensive|(?:poori|puri|full) detail|tafseel|tafseeli)\b|تفصیل")
SIMPLER = re.compile(r"\b(?:aur (?:simple|asaan|sada)|simpler|simplify|in simpler words)\b|مزید آسان")
TRANSLATE = re.compile(r"\b(?:translat\w*|tarjum[ae]|urdu(?: script)? (?:mein|main) (?:likh\w*|kar\w*))\b|ترجم")
NUMBERED = re.compile(r"\b(?:numbered|number (?:wise|laga))\b|نمبر وار")
BULLETS = re.compile(r"\b(?:bullets?|points?|list|nuqaat|nukaat)\b|نکات|نقاط|فہرست")
TABLE = re.compile(r"\b(?:(?:in|as) (?:a )?table|table (?:format|mein|main)|tabular(?: format)?)\b|جدول|ٹیبل")
PROSE = re.compile(r"\b(?:in (?:a )?paragraphs?|in prose|paragraph (?:format|mein|main))\b|پیراگراف میں")
WORD_NUMBERS = {**POINT_NUMBERS, "fifty": 50, "pachaas": 50, "pachas": 50, "پچاس": 50,
                "hundred": 100, "sau": 100, "سو": 100}
WORD_COUNT = re.compile(rf"(?<!\w)(\d{{1,6}}|{'|'.join(WORD_NUMBERS)})[-\s]+"
                        r"(?:(se kam|se zyada|سے کم|سے زیادہ|tak|تک)\s+)?"
                        r"(?:words?|alfaaz|alfaz|lafz(?:on)?|الفاظ|لفظ)(?!\w)")
UNLIMITED = re.compile(r"\b(?:no word limit|without (?:a )?word limit|koi word limit (?:nahi|nahin))\b|"
                       r"الفاظ کی کوئی حد نہیں")
WORD_PREFIXES = (
    ("at_most", r"(?:at most|no more than|within|up to|max(?:imum)?|zyada se zyada|زیادہ سے زیادہ)\s*$"),
    ("under", r"(?:under|less than|fewer than|below|کم از)\s*$"),
    ("at_least", r"(?:at least|no fewer than|minimum|kam az kam|کم از کم)\s*$"),
    ("over", r"(?:over|more than)\s*$"),
    ("about", r"(?:about|around|approximately|taqreeban|takriban|تقریباً)\s*$"),
)
WORD_SUFFIXES = (
    ("at_most", r"^\s+(?:or fewer|or less|se zyada (?:nahi|nahin)|سے زیادہ نہیں|تک)\b"),
    ("under", r"^\s+(?:se kam|سے کم)\b"),
    ("at_least", r"^\s+(?:or more|ya zyada|یا زیادہ)\b"),
    ("over", r"^\s+(?:se zyada|سے زیادہ)\b"),
)
HSTS_FOCUS = (
    ("zero", r"max[- ]age\s*(?:=\s*)?0\b|\bzero max[- ]age"),
    ("max-age", r"max[- ]age|\b(?:expiry|expiration|refresh|seconds|duration)\b|مدت|سیکنڈ"),
    ("preload", r"\bpreload(?:ed|ing)?\b|پری لوڈ"),
    ("first-visit", r"\b(?:first (?:visit|request|connection)|pehli (?:visit|request)|pehli dafa)\b|پہلی بار|پہلا دورہ"),
    ("delivery", r"\b(?:over (?:https?|tls)|sent over |delivered|http response|https response|header kaha?n)\b|ہیڈر کیسے|جواب میں"),
    ("certificates", r"\b(?:certificate|tls error|cert error)\b|سرٹیفیکیٹ"),
    ("subdomains", r"\b(?:subdomains?|includesubdomains)\b|ذیلی ڈومین"),
    ("redirect", r"\b(?:redirects?|upgrade|browser behavior|before sending)\b|ری ڈائریکٹ"),
)
LINE_ITEM = re.compile(r"^\s*(?:[-*•]|\d{1,2}[.)])\s+")
INTRO_HEADING = re.compile(
    r"^\s*(?:#+\s*)?(?:\*\*)?(?:aam wazahat|general explanation|general overview|عمومی وضاحت)"
    r"(?:\*\*)?[ \t]*(?:[:—-]\s*|[.!۔]?[ \t]*\n+|$)", re.I,
)
ABSOLUTE_SECURITY = re.compile(
    r"\b(?:100\s*%\s*(?:secure|safe)|completely (?:secure|safe|immune)|"
    r"guarantees? (?:complete|total) (?:security|protection)|prevents? all attacks|"
    r"hack[- ]proof|poori tarah mehfooz|har hamle se bachata)\b|سو فیصد محفوظ",
    re.I,
)
NEGATED_GUARANTEE = re.compile(
    r"\b(?:(?:does not|doesn't|cannot|can not|never) (?:make|guarantee|become)|is not|isn't|are not|aren't)"
    r"(?:\s+\w+){0,5}\s*$", re.I,
)


class EducationFormatError(ValueError):
    """A lesson instruction or response could not be honored locally."""


class EducationConstraintError(EducationFormatError):
    """A complete reply missed an explicit, retryable presentation instruction."""


@dataclass(frozen=True)
class WordRequest:
    mode: str
    count: int

    def matches(self, actual):
        if self.mode == "exact":
            return actual == self.count
        if self.mode == "at_most":
            return actual <= self.count
        if self.mode == "under":
            return actual < self.count
        if self.mode == "at_least":
            return actual >= self.count
        if self.mode == "over":
            return actual > self.count
        return True  # An approximate target is a writing preference.

    def description(self):
        qualifier = "exactly" if self.mode == "exact" else self.mode.replace("_", " ")
        return f"{qualifier} {self.count} words"


def word_request(text, match):
    if not match:
        return None
    number = match[1]
    count = int(number) if number.isdecimal() else WORD_NUMBERS[number]
    before, after = text[:match.start()], text[match.end():]
    mode = {"se kam": "under", "سے کم": "under", "se zyada": "over", "سے زیادہ": "over",
            "tak": "at_most", "تک": "at_most"}.get(match[2])
    mode = mode or next((mode for mode, pattern in WORD_PREFIXES if re.search(pattern, before)), None)
    mode = mode or next((mode for mode, pattern in WORD_SUFFIXES if re.search(pattern, after)), "exact")
    if count < (2 if mode == "under" else 1):
        raise EducationFormatError("Choose a word count that allows at least one word in the answer.")
    return WordRequest(mode, count)


@dataclass(frozen=True)
class AnswerFormat:
    layout: str = "paragraph"
    count: int | None = None
    length: str = "normal"
    words: WordRequest | None = None

    def metadata(self):
        value = {"layout": self.layout, "count": self.count, "length": self.length}
        if self.words:
            value["words"] = {"mode": self.words.mode, "count": self.words.count}
        return value


def formatting_request(text):
    return None if UNLIMITED.search(text) else WORD_COUNT.search(text)


def answer_format(text, previous=None, *, translate=False, summary=False):
    previous = previous or {}
    match = POINT_COUNT.search(text)
    number = match[1] if match else None
    count = (int(number) if number.isdecimal() else POINT_NUMBERS[number]) if number else None
    if count == 0:
        raise EducationFormatError("Ask for at least one point.")
    if TABLE.search(text):
        layout = "table"
    elif NUMBERED.search(text):
        layout = "numbered"
    elif BULLETS.search(text) or count is not None:
        layout = "bullets"
    elif PROSE.search(text):
        layout = "prose"
    elif translate:
        layout = previous.get("layout", "paragraph")
        count = previous.get("count")
    else:
        layout = "paragraph"
    length = ("detailed" if DETAILED.search(text) else "short" if SHORT.search(text) or SIMPLER.search(text) or summary
              else previous.get("length", "normal") if translate else "normal")
    return AnswerFormat(layout if layout in {"paragraph", "prose", "bullets", "numbered", "table"} else "paragraph",
                        count if type(count) is int and count > 0 else None,
                        length if length in {"short", "normal", "detailed"} else "normal",
                        word_request(text, formatting_request(text)))


@dataclass(frozen=True)
class Education:
    topics: tuple[str, ...]
    language: str
    style: str
    previous_topics: tuple[str, ...] = ()
    previous_style: str | None = None
    previous_examples: tuple[str, ...] = ()
    requested_examples: tuple[str, ...] = ()
    formatting: AnswerFormat = AnswerFormat()
    focus: str | None = None
    action: str = "answer"
    previous_facts: tuple[str, ...] = ()
    earlier_examples: tuple[str, ...] = ()

    def metadata(self):
        return {"topics": list(self.topics), "language": self.language, "style": self.style,
                "formatting": self.formatting.metadata(), "focus": self.focus}

    def prompt(self):
        payload = {"topics": self.topics, "language": LANGUAGES[self.language], "instruction": STYLES[self.style]}
        payload["response_format"] = self.formatting.metadata()
        if self.action != "answer":
            payload["follow_up_action"] = self.action
        if self.requested_examples:
            payload["requested_example_settings"] = self.requested_examples
        if self.previous_topics:
            payload["follow_up"] = {
                "previous_topics": self.previous_topics,
                "previous_format": self.previous_style,
                "previous_example_settings": self.previous_examples,
            }
            if self.style == "example" and self.action == "answer" and self.earlier_examples:
                payload["follow_up"]["other_example_settings_already_used"] = self.earlier_examples
        return payload


def classify(question, previous_turn=None):
    text = normalized(question)
    if private_text(question) or OFFENSIVE.search(text) or RECORD_REQUEST.search(text):
        return None
    previous_turn = previous_turn or {}
    previous = previous_turn.get("education") or {}
    old_topics = tuple(dict.fromkeys(name for topic in previous.get("topics", ()) if isinstance(topic, str)
                                    for name in LEGACY_TOPICS.get(topic, (topic,)) if name in TOPICS))
    style = next((name for name, pattern in STYLE_PATTERNS if re.search(pattern, text)), "explanation")
    translate = bool(TRANSLATE.search(text))
    simpler = bool(SIMPLER.search(text))
    matches = sorted((match.start(), -len(match[0]), name)
                     for name, pattern in TOPICS.items() for match in pattern.finditer(text))
    topics = []
    end = 0
    for start, negative_length, name in matches:
        if start >= end:
            if name not in topics:
                topics.append(name)
            end = start - negative_length
    short_follow_up = re.fullmatch(r"(?:why|how|kyun|kaise|kaisay|کیوں|کیسے)[ .?!؟]*", text)
    format_request = (NUMBERED.search(text) or BULLETS.search(text) or POINT_COUNT.search(text)
                      or TABLE.search(text) or PROSE.search(text) or formatting_request(text))
    hsts_focus = next((name for name, pattern in HSTS_FOCUS if re.search(pattern, text)), None)
    hsts_follow_up = bool(hsts_focus and "HSTS" in old_topics)
    follow_up = bool(old_topics and (FOLLOW_UP.search(text) or short_follow_up or
                                    not topics and (style != "explanation" or translate or simpler or format_request
                                                    or SHORT.search(text) or DETAILED.search(text)
                                                    or UNLIMITED.search(text) or hsts_follow_up)))
    if not follow_up and not (topics and (style != "explanation" or format_request or LEARN.search(text)
                                           or text.strip(" .?!؟") == text[matches[0][0]:end])):
        return None
    if follow_up and (not topics or style == "comparison"):
        topics = list(dict.fromkeys([*old_topics, *topics]))
    if not topics or len(topics) > 3:
        return None
    language = requested_language(text, previous if follow_up else {})
    old_answer = normalized(previous_turn.get("answer", "")) if follow_up else ""
    examples = example_settings(old_answer)
    requested = tuple(name for name, pattern in EXAMPLE_SETTINGS.items()
                      if style == "example" and re.search(pattern, text))
    previous_style = previous.get("style")
    if translate and follow_up and previous_style in STYLES:
        style = previous_style
    focus = hsts_focus if "HSTS" in topics else None
    if not focus and follow_up:
        focus = previous.get("focus")
    formatting = answer_format(text, previous.get("formatting") if follow_up else None,
                               translate=translate and follow_up, summary=style == "summary")
    action = ("translate" if translate else "simplify" if simpler else "summarize" if style == "summary"
              else "reformat" if follow_up and format_request else "answer")
    earlier_examples = tuple(name for name in EXAMPLE_SETTINGS
                             if follow_up and name in previous.get("example_history", ()) and name not in examples)
    return Education(tuple(topics), language if language in LANGUAGES else "en", style,
                     old_topics if follow_up else (), previous_style if follow_up and previous_style in STYLES else None,
                     examples, requested, formatting, focus, action,
                     tuple(value for value in previous.get("facts", ()) if isinstance(value, str)) if follow_up else (),
                     earlier_examples)


def example_settings(text):
    text = normalized(text)
    return tuple(name for name, pattern in EXAMPLE_SETTINGS.items() if re.search(pattern, text))


def safe_explanation(text):
    normalized_text = normalized(text)
    return not (private_text(text) or ASSESSMENT_CLAIM.search(normalized_text) or OFFENSIVE_INSTRUCTIONS.search(normalized_text))


def word_count(lines):
    """Count visible words, excluding table separators and leading list markers."""
    return sum(any(char.isalnum() for char in token)
               for chunk in lines for line in chunk.splitlines()
               for token in LINE_ITEM.sub("", line).replace("|", " ").split())


def format_table(lines, count):
    rows = [tuple(cell.strip() for cell in line.strip("|").split("|")) for line in lines]
    width = len(rows[0]) if rows else 0
    if (len(rows) < 3 or width < 2 or any(len(row) != width or not all(row) for row in rows)
            or not all(re.fullmatch(r":?-{3,}:?", cell) for cell in rows[1])):
        raise EducationConstraintError("The reply did not contain a table with a header, separator and matching columns.")
    if count is not None and len(rows) - 2 != count:
        raise EducationConstraintError(f"The table needed exactly {count} data rows but contained {len(rows) - 2}.")
    return ("\n".join("| " + " | ".join(row) + " |" for row in rows),)


def format_explanation(text, education):
    """Validate and normalize an answer before any text reaches the stream."""
    text = INTRO_HEADING.sub("", text.strip()).strip()
    if not text or not safe_explanation(text):
        raise EducationFormatError("The reply did not stay within a general educational explanation.")
    for claim in ABSOLUTE_SECURITY.finditer(text):
        before = text[max(0, claim.start() - 64):claim.start()]
        after = text[claim.end():claim.end() + 18]
        if not NEGATED_GUARANTEE.search(before) and not re.match(r"\s+(?:nahi|nahin|نہیں)\b", after, re.I):
            raise EducationFormatError("The reply made an unsupported security guarantee. Retry for an explanation that includes limitations.")
    language = education.language
    script = bool(URDU_TEXT.search(text))
    roman_words = {word.lower() for word in ROMAN_WORDS.findall(text)}
    if (script != (language == "ur") or (language == "ur-latn" and not roman_words)
            or (language == "en" and len(roman_words) >= 2)):
        raise EducationFormatError("The reply did not use the requested language. Retry or specify the language explicitly.")

    formatting = education.formatting
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if formatting.layout == "table":
        chunks = format_table(lines, formatting.count)
    elif formatting.layout in {"paragraph", "prose"}:
        if formatting.layout == "prose" and any(LINE_ITEM.match(line) or line.startswith("|") for line in lines):
            raise EducationConstraintError("The requested format was prose paragraphs. The reply used a list or table.")
        chunks = tuple(part.strip() for part in re.split(r"\n\s*\n", text) if part.strip())
    else:
        # Require separate items. Normalize provider numbering and glyphs locally;
        # never pad with invented text or drop material to make the count fit.
        marked = sum(bool(LINE_ITEM.match(line)) for line in lines)
        if 0 < marked < len(lines):
            raise EducationConstraintError("The reply mixed list items with other lines. Use a list without an introduction.")
        chunks = tuple(LINE_ITEM.sub("", line) for line in lines)
        if formatting.count is not None and len(chunks) != formatting.count:
            raise EducationConstraintError(f"The reply needed exactly {formatting.count} points but contained {len(chunks)}.")
        unique = {normalized(chunk).rstrip(".!؟۔") for chunk in chunks}
        if not chunks or len(unique) != len(chunks):
            raise EducationConstraintError("The reply did not contain a valid list of distinct points.")
    if formatting.words and formatting.words.mode != "about":
        actual = word_count(chunks)
        if not formatting.words.matches(actual):
            raise EducationConstraintError(f"The reply contained {actual} words. The request was for {formatting.words.description()}.")
    if formatting.layout == "numbered":
        return tuple(f"{index}. {chunk}" for index, chunk in enumerate(chunks, 1))
    if formatting.layout == "bullets":
        return tuple(f"• {chunk}" for chunk in chunks)
    return chunks
