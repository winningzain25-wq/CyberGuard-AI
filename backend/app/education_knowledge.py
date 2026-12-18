"""Reviewed public HSTS explanations. These are never assessment findings."""
from dataclasses import dataclass

# Reviewed against RFC 6797 §§ 6.1, 8.1, 8.3, 8.4, 12.3 and the preload
# program at https://hstspreload.org/. Keep the qualifications in each language.
FACTS = {
    "upgrade": (
        "For a covered host, the browser changes HTTP to HTTPS before sending an HTTP request.",
        "HSTS laga ho to browser HTTP request bhejne se pehle HTTPS par chala jata hai.",
        "جس ہوسٹ پر HSTS لاگو ہو، براؤزر HTTP درخواست بھیجنے سے پہلے HTTPS استعمال کرتا ہے۔",
    ),
    "delivery": (
        "Browsers learn HSTS from a valid HTTPS response. They ignore the header over plain HTTP.",
        "Browser HSTS header valid HTTPS response se seekhta hai. HTTP par is header ko ignore karta hai.",
        "براؤزر HSTS ہیڈر درست HTTPS جواب سے سیکھتا ہے اور سادہ HTTP پر اسے نظر انداز کرتا ہے۔",
    ),
    "max-age": (
        "max-age tells the browser how many seconds to remember the policy after receiving the header.",
        "max-age batata hai ke header milne ke baad browser kitne seconds tak rule yaad rakhe.",
        "max-age بتاتا ہے کہ ہیڈر ملنے کے بعد براؤزر کتنے سیکنڈ تک پالیسی یاد رکھے۔",
    ),
    "refresh": (
        "A new valid HTTPS header resets the expiry. An absent header leaves the old timer running.",
        "Naya valid HTTPS header timer dobara shuru karta hai. Header na mile to purana timer chalta rehta hai.",
        "درست HTTPS پر نیا ہیڈر مدت دوبارہ شروع کرتا ہے۔ ہیڈر نہ ملے تو پرانی مدت برقرار رہتی ہے۔",
    ),
    "zero": (
        "max-age=0 over valid HTTPS removes the learned entry. Preload or a parent policy can still apply.",
        "Valid HTTPS par max-age=0 seekha hua rule hata deta hai. Preload ya parent domain ka rule phir bhi lag sakta hai.",
        "درست HTTPS پر max-age=0 سیکھی ہوئی پالیسی ہٹاتا ہے۔ Preload یا بالائی ڈومین کی پالیسی پھر بھی لاگو ہو سکتی ہے۔",
    ),
    "first-visit": (
        "An initial HTTP request can be insecure if the browser has no cached, inherited, or preloaded policy.",
        "Agar browser ko pehle se koi HSTS rule maloom na ho, pehli HTTP request insecure ho sakti hai.",
        "اگر براؤزر کے پاس پہلے سے کوئی HSTS پالیسی نہ ہو تو پہلی HTTP درخواست غیر محفوظ ہو سکتی ہے۔",
    ),
    "preload": (
        "A participating browser's preload list can enforce HTTPS before the first visit for domains it lists.",
        "Browser ki preload list mein domain ho to pehli visit se hi HTTPS lag sakta hai.",
        "اگر ڈومین براؤزر کی preload فہرست میں ہو تو پہلی بار کھولنے سے پہلے بھی HTTPS لاگو ہو سکتا ہے۔",
    ),
    "enrollment": (
        "The preload directive alone does not enroll a domain. List submission and browser updates are separate.",
        "Sirf preload likhne se domain list mein nahi aata. Submission aur browser updates alag steps hain.",
        "صرف preload درج کرنے سے ڈومین فہرست میں شامل نہیں ہوتا۔ درخواست دینا اور براؤزر کی تازہ کاری الگ مرحلے ہیں۔",
    ),
    "subdomains": (
        "includeSubDomains covers subdomains of that host. It does not include sibling domains or unrelated hosts.",
        "includeSubDomains se us host ke subdomains cover hote hain. Doosre domains par rule nahi lagta.",
        "includeSubDomains اسی ہوسٹ کے ذیلی ڈومین پر لاگو ہوتا ہے۔ غیر متعلقہ ڈومین اس میں شامل نہیں ہوتے۔",
    ),
    "certificates": (
        "For a covered host, a conforming browser stops at TLS certificate errors instead of offering a click-through.",
        "HSTS wale host par browser TLS certificate error aaye to ruk jata hai aur aage nahi jane deta.",
        "HSTS والے ہوسٹ پر درست نفاذ والا براؤزر TLS سرٹیفکیٹ کی خرابی پر آگے نہیں بڑھنے دیتا۔",
    ),
    "redirect": (
        "An HTTP redirect needs a request to reach the server. A known HSTS policy upgrades it locally first.",
        "HTTP redirect ke liye request server tak jati hai. HSTS mein browser pehle hi HTTPS chun leta hai.",
        "HTTP ری ڈائریکٹ کے لیے درخواست سرور تک جاتی ہے۔ معلوم HSTS پالیسی میں براؤزر پہلے ہی HTTPS چن لیتا ہے۔",
    ),
    "transport": (
        "HTTPS uses TLS to protect data in transit. HSTS tells the browser when it must choose HTTPS.",
        "HTTPS raaste mein data ko TLS se protect karta hai. HSTS browser ko HTTPS use karne ka rule deta hai.",
        "HTTPS ترسیل کے دوران ڈیٹا کو TLS سے محفوظ کرتا ہے۔ HSTS براؤزر کو HTTPS استعمال کرنے کا اصول دیتا ہے۔",
    ),
    "limits": (
        "HSTS reduces HTTP downgrade risk. It does not make a site safe from phishing or application flaws.",
        "HSTS HTTP downgrade ka khatra kam karta hai. Phishing ya website ki doosri kharabiyaan nahi rokta.",
        "HSTS غیر محفوظ HTTP پر واپس جانے کا خطرہ کم کرتا ہے، مگر فشنگ یا ویب ایپ کی خامیاں نہیں روکتا۔",
    ),
    "example:home": (
        "Think of a house with a locked front door. Once you learn the rule, you skip the open side entrance.",
        "Sochiye ghar mein tala laga darwaza use karna hai. Rule yaad ho to khule raste se nahi jate.",
        "سوچیں گھر کا اصول ہے کہ تالے والا دروازہ استعمال کرنا ہے۔ اصول یاد ہو تو کھلے راستے سے نہیں جاتے۔",
    ),
    "example:school": (
        "After learning a school uses one supervised gate, a student goes straight there instead of trying an open gate.",
        "School ka rule yaad ho to bachcha khule gate ki bajaye seedha nigrani wale gate par jata hai.",
        "اسکول کا اصول یاد ہو تو بچہ کھلا گیٹ آزمانے کے بجائے سیدھا نگرانی والے گیٹ پر جاتا ہے۔",
    ),
    "example:bank": (
        "If a bank asks you to use its staffed counter, next time you go there first instead of an unstaffed desk.",
        "Bank ka rule yaad ho to agli dafa khali desk par rukne ke bajaye seedha staff wale counter par jate hain.",
        "بینک کا اصول یاد ہو تو اگلی بار خالی میز پر رکنے کے بجائے سیدھا عملے والے کاؤنٹر پر جاتے ہیں۔",
    ),
    "example:office": (
        "After an office tells you to use its badge entrance, you go straight there on your next visit.",
        "Office ka rule yaad ho to agli martaba seedha card wale darwaze par jate hain.",
        "دفتر کا اصول یاد ہو تو اگلی بار سیدھا کارڈ والے دروازے پر جاتے ہیں۔",
    ),
    "example:vehicle": (
        "A passenger who knows the train's designated entrance skips the other doors and boards there directly.",
        "Train ka sahi darwaza yaad ho to doosre darwaze azmane ki zaroorat nahi padti.",
        "ٹرین کا مقررہ دروازہ معلوم ہو تو مسافر دوسرے دروازے آزمانے کے بجائے وہیں سے چڑھتا ہے۔",
    ),
    "example:shop": (
        "Once a shop explains which till accepts returns, you go straight to that till the next time.",
        "Dukaan ka rule yaad ho to agli dafa seedha us counter par jate hain jahan samaan wapas hota hai.",
        "دکان کا اصول یاد ہو تو اگلی بار سیدھا اس کاؤنٹر پر جاتے ہیں جہاں سامان واپس ہوتا ہے۔",
    ),
}
LANG_INDEX = {"en": 0, "ur-latn": 1, "ur": 2}
DEFAULT = ("upgrade", "delivery", "first-visit", "limits", "max-age", "refresh", "preload",
           "enrollment", "zero", "subdomains", "certificates", "redirect", "transport")
FOCUSED = {
    "max-age": ("max-age", "refresh", "zero"),
    "zero": ("zero", "delivery", "refresh"),
    "delivery": ("delivery", "upgrade", "redirect"),
    "preload": ("preload", "enrollment", "first-visit"),
    "first-visit": ("first-visit", "preload", "delivery"),
    "certificates": ("certificates", "transport", "limits"),
    "subdomains": ("subdomains", "delivery", "first-visit"),
    "redirect": ("redirect", "upgrade", "first-visit"),
}
REVIEWED_SOURCE = "Reviewed education"

# Reviewed against MDN's TLS, Set-Cookie, CSP, and CORS references.
PUBLIC_FACTS = {
    "HTTPS": "HTTPS runs HTTP over TLS. It protects the connection, not the trustworthiness of the site's content.",
    "TLS": "TLS protects data in transit and ordinarily authenticates the HTTPS server. It does not fix application flaws.",
    "Digital certificates": "For HTTPS, the browser checks the certificate's host name and trust chain. A valid certificate does not establish that a site is honest.",
    "HttpOnly cookies": "HttpOnly blocks script access to the cookie. The browser can still send it with eligible JavaScript-initiated requests.",
    "Secure cookies": "Secure restricts cookie transmission to HTTPS, with a localhost exception. It does not by itself prevent script access.",
    "SameSite cookies": "SameSite controls whether a cookie accompanies cross-site requests, with behavior depending on Strict, Lax or None.",
    "Content Security Policy": "CSP constrains resources and actions the browser allows. Report-Only records violations without enforcing the policy.",
    "CORS and the same-origin policy": "CORS controls when browsers expose cross-origin responses to scripts. It does not replace server-side authorization.",
    "Authentication": "Authentication verifies an identity, such as confirming who is signing in.",
    "Authorization": "Authorization determines which actions or resources an identity may access.",
    "Encryption": "Encryption protects confidentiality by producing ciphertext that authorized parties can decrypt with the appropriate key.",
    "Hashing": "Cryptographic hashing computes a digest. It is designed to be difficult to reverse and does not provide decryption.",
}


@dataclass(frozen=True)
class ReviewedLesson:
    fact_ids: tuple[str, ...]
    text: str


def lesson(education):
    if "HSTS" not in education.topics or not set(education.topics) <= {
        "HSTS", "HTTPS", "TLS", "HTTP redirects", "Digital certificates",
    }:
        return None
    previous = tuple(key for key in education.previous_facts if key in FACTS)
    framing = education.formatting
    if framing.words or framing.layout == "table":
        # Gemini can tailor these formats using the reviewed public grounding.
        return None
    language = LANG_INDEX[education.language]
    separator = "\n\n" if framing.layout == "paragraph" else "\n"
    if education.action == "translate" and previous and framing.count in {None, len(previous)}:
        return ReviewedLesson(previous, separator.join(FACTS[key][language] for key in previous))
    priority = FOCUSED.get(education.focus, ())
    another_example = False
    if not priority and education.action in {"translate", "summarize", "simplify", "reformat"} and previous:
        priority = previous
    elif education.style == "example" and education.action == "answer":
        settings = [name for name in education.requested_examples if f"example:{name}" in FACTS]
        if not settings:
            settings = [setting.split(":", 1)[1] for setting in FACTS if setting.startswith("example:")
                        and setting not in previous and setting.split(":", 1)[1] not in education.previous_examples
                        and setting.split(":", 1)[1] not in education.earlier_examples]
        another_example = any(key.startswith("example:") for key in previous)
        related = tuple(key for key in ("upgrade", "first-visit", "preload") if key not in previous)
        priority = (f"example:{settings[0] if settings else 'home'}", *related)
    elif not priority and (education.style == "comparison" or len(education.topics) > 1):
        priority = (("redirect", "upgrade", "first-visit") if "HTTP redirects" in education.topics
                    else ("transport", "upgrade", "limits"))
    elif not priority and education.style == "limits":
        priority = ("limits", "first-visit", "preload")
    elif not priority and previous:
        priority = tuple(key for key in DEFAULT if key not in previous)

    default_count = (len(priority) or len(DEFAULT)) if framing.length == "detailed" else 2 if framing.length == "short" else 3
    if another_example and framing.length != "detailed":
        default_count = 1
    count = framing.count or default_count
    candidates = tuple(dict.fromkeys((*priority, *DEFAULT)))
    if count > len(candidates):
        return None
    selected = candidates[:count]
    return ReviewedLesson(selected, separator.join(FACTS[key][language] for key in selected))


def grounding(education):
    facts = [PUBLIC_FACTS[topic] for topic in education.topics if topic in PUBLIC_FACTS]
    if "HSTS" in education.topics:
        keys = tuple(dict.fromkeys((*FOCUSED.get(education.focus, ()), "delivery", "max-age",
                                   "upgrade", "first-visit", "preload", "enrollment", "limits")))
        facts.extend(FACTS[key][0] for key in keys)
    return facts
