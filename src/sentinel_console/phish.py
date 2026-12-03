"""Social-engineering / phishing analyser for SMS, messages, e-mails and links.

Turkish scams first: fake cargo ("kargonuz teslim edilemedi"), e-Devlet/HGS
fines, bank "account suspended", "you won a prize", "anneciğim numaram
değişti", fake investment. Works offline; nothing is opened or visited.

    analyse_text("Kargonuz teslim edilemedi, adres: ptt-kargo-tr.xyz/a1")
    analyse_email(raw_bytes)          # .eml: headers + body + links + attachments

Score >= 8: very likely a scam, >= 4: suspicious. Every reason is explained in
English and Turkish, plus what to do.
"""

from __future__ import annotations

import email
import email.policy
import html
import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

# brand -> (official registrable domains, name keywords seen in text/hostnames)
BRANDS: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "e-Devlet": (("turkiye.gov.tr",), ("edevlet", "e-devlet", "turkiye-gov", "turkiyegov")),
    "PTT": (("ptt.gov.tr", "pttbank.gov.tr", "pttavm.com"), ("ptt",)),
    "HGS": (("hgs.gov.tr", "ptt.gov.tr", "kgm.gov.tr"), ("hgs",)),
    "GİB / Vergi": (("gib.gov.tr", "hazine.gov.tr"), ("gib", "vergi")),
    "SGK": (("sgk.gov.tr",), ("sgk",)),
    "Yurtiçi Kargo": (("yurticikargo.com",), ("yurtici",)),
    "Aras Kargo": (("araskargo.com.tr",), ("araskargo", "aras-kargo")),
    "MNG Kargo": (("mngkargo.com.tr", "dhlecommerce.com.tr"), ("mngkargo", "mng-kargo")),
    "Sürat Kargo": (("suratkargo.com.tr",), ("suratkargo",)),
    "Ziraat Bankası": (("ziraatbank.com.tr", "ziraat.com.tr"), ("ziraat",)),
    "İş Bankası": (("isbank.com.tr", "maximum.com.tr"), ("isbank", "isbankasi")),
    "Garanti BBVA": (("garantibbva.com.tr", "garanti.com.tr", "bonus.com.tr"), ("garanti",)),
    "Akbank": (("akbank.com", "akbank.com.tr"), ("akbank",)),
    "Yapı Kredi": (("yapikredi.com.tr", "worldcard.com.tr"), ("yapikredi",)),
    "Halkbank": (("halkbank.com.tr",), ("halkbank",)),
    "VakıfBank": (("vakifbank.com.tr",), ("vakifbank",)),
    "QNB": (("qnb.com.tr", "enpara.com"), ("qnb", "finansbank")),
    "Enpara": (("enpara.com",), ("enpara",)),
    "Papara": (("papara.com",), ("papara",)),
    "Trendyol": (("trendyol.com",), ("trendyol",)),
    "Hepsiburada": (("hepsiburada.com",), ("hepsiburada",)),
    "Turkcell": (("turkcell.com.tr",), ("turkcell",)),
    "Vodafone": (("vodafone.com.tr", "vodafone.com"), ("vodafone",)),
    "Türk Telekom": (("turktelekom.com.tr",), ("turktelekom",)),
    "Apple": (("apple.com", "icloud.com"), ("apple", "icloud", "appleid")),
    "Microsoft": (("microsoft.com", "live.com", "office.com", "outlook.com",
                   "microsoftonline.com"), ("microsoft", "office365", "outlook")),
    "Google": (("google.com", "google.com.tr", "gmail.com", "youtube.com"), ("google", "gmail")),
    "Instagram": (("instagram.com", "facebook.com", "meta.com"), ("instagram",)),
    "WhatsApp": (("whatsapp.com", "whatsapp.net", "wa.me"), ("whatsapp",)),
    "Netflix": (("netflix.com",), ("netflix",)),
    "PayPal": (("paypal.com",), ("paypal",)),
    "Amazon": (("amazon.com", "amazon.com.tr"), ("amazon",)),
    "Binance": (("binance.com", "binance.tr"), ("binance",)),
    "BtcTurk": (("btcturk.com",), ("btcturk",)),
}
OFFICIAL = {d for doms, _ in BRANDS.values() for d in doms}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.ly", "cutt.ly", "shorturl.at", "rebrand.ly", "is.gd",
              "goo.gl", "ow.ly", "t.co", "s.id", "rb.gy", "tiny.cc", "lnkd.in", "bl.ink",
              "v.gd", "qrco.de", "short.io", "kisa.link", "kisalink.com"}
BAD_TLDS = {"xyz", "top", "icu", "click", "shop", "live", "online", "site", "store", "club",
            "vip", "buzz", "cyou", "cfd", "sbs", "rest", "monster", "quest", "bond", "cam",
            "link", "tk", "ml", "ga", "cf", "gq", "pw", "su", "ws", "lat", "boats", "mom",
            "beauty", "hair", "skin", "autos", "homes", "yachts", "help", "support", "win",
            "loan", "work", "date", "racing", "download", "zip", "mov"}
TLDS = BAD_TLDS | {"com", "net", "org", "info", "biz", "tr", "gov", "edu", "io", "co", "me",
                   "app", "dev", "ly", "ru", "cn", "cc", "in", "us", "uk", "de", "eu", "fr",
                   "it", "nl", "ai", "gl", "gd", "at", "id", "page", "web", "art", "pro",
                   "network", "digital", "services", "center", "today"}
SECOND_LEVEL = {"com.tr", "gov.tr", "org.tr", "net.tr", "edu.tr", "av.tr", "bel.tr", "k12.tr",
                "biz.tr", "info.tr", "co.uk", "org.uk", "com.au", "co.jp", "com.br"}
RISKY_ATTACH = {".exe", ".scr", ".js", ".jse", ".vbs", ".wsf", ".hta", ".lnk", ".iso", ".img",
                ".zip", ".rar", ".7z", ".docm", ".xlsm", ".pptm", ".bat", ".cmd", ".ps1",
                ".msi", ".apk", ".jar", ".html", ".htm", ".svg"}

# (category, weight, keywords [ascii-folded], en, tr)
TEXT_RULES = [
    ("urgency", 2, ("son gun", "son saat", "acil", "hemen ", "24 saat", "48 saat", "bugun icinde",
                    "aksi takdirde", "suresi dol", "son firsat", "last chance", "urgent",
                    "immediately", "within 24 hours", "expires today"),
     "creates time pressure", "zaman baskısı kuruyor (acele ettiriyor)"),
    ("threat", 3, ("askiya", "kapatilacak", "bloke", "iptal edilecek", "yasal islem", "icra",
                   "haciz", "cezai", "gecikme faizi", "suspended", "will be locked",
                   "legal action", "account locked"),
     "threatens you (account closed, legal action, fines)",
     "tehdit ediyor (hesap kapatma, yasal işlem, ceza)"),
    ("delivery", 3, ("kargonuz", "teslim edilemedi", "teslimat", "gumruk", "dagitim",
                     "adres bilginiz", "adresiniz eksik", "paketiniz", "delivery failed",
                     "customs fee", "your package", "redelivery"),
     "cargo / delivery story (the most common SMS scam in Türkiye)",
     "kargo / teslimat hikâyesi (Türkiye'deki en yaygın SMS dolandırıcılığı)"),
    ("bait", 3, ("kazandiniz", "odul", "hediye", "cekilis", "bonus", "iade", "geri odeme",
                 "puaniniz", "ucretsiz", "bedava", "you won", "prize", "gift card", "refund",
                 "free iphone"),
     "promises money, a prize or a refund", "para, ödül ya da iade vaat ediyor"),
    ("authority", 2, ("e-devlet", "edevlet", "turkiye.gov", "sgk", "vergi borcu", "hgs", "ogs",
                      "trafik cezasi", "emniyet", "savcilik", "mahkeme", "jandarma", "police"),
     "claims to be a government office / authority",
     "devlet kurumu ya da yetkili makam gibi davranıyor"),
    ("credentials", 4, ("sifre", "parola", "kart numara", "kart bilgi", "cvv", "cvc",
                        "son kullanma tarihi", "tc kimlik", "t.c. kimlik", "dogrulama kodu",
                        "sms kodu", "onay kodu", "giris yapin", "giris yapiniz", "giris yapmak icin",
                        "bilgilerinizi girin", "bilgilerinizi guncelleyin", "password", "card number",
                        "verification code", "one-time code", "security code", "sign in to"),
     "asks for passwords, card details, ID number or verification codes",
     "şifre, kart bilgisi, TC kimlik no ya da doğrulama kodu istiyor"),
    ("share_code", 5, ("gelen kodu", "kodu bize", "kodu iletin", "kodu soyleyin", "kodu yazin",
                       "kodu gonderin", "kodu paylasin", "send us the code", "read me the code",
                       "tell us the code"),
     "asks you to pass on a code you received (that code lets them into your account)",
     "sana gelen kodu iletmeni istiyor (o kod hesabına girmelerini sağlar)"),
    ("family", 4, ("numaram degisti", "yeni numaram", "bu benim yeni", "acil para",
                   "para lazim", "hesabima at", "hesabima gonder", "telefonum bozuldu",
                   "new number", "this is my new number"),
     "'it's me, my number changed, I need money' family-impersonation pattern",
     "'benim, numaram değişti, para lazım' yakın taklidi kalıbı"),
    ("money_transfer", 2, ("iban", "havale", "eft", "fast ile", "wire transfer", "gift card code"),
     "asks you to send money", "para göndermeni istiyor"),
    ("investment", 5, ("garantili kazanc", "gunluk kazanc", "yuksek getiri", "yatirim firsati",
                       "borsa uzmani", "kazanc garantisi", "guaranteed profit",
                       "investment opportunity", "double your"),
     "too-good-to-be-true investment offer (guaranteed / daily profit)",
     "gerçek olamayacak kadar iyi yatırım teklifi (garantili / günlük kazanç)"),
    ("crypto", 1, ("kripto", "bitcoin", "usdt", "ethereum", "crypto"),
     "mentions crypto-currency", "kripto paradan bahsediyor"),
    ("click", 1, ("tikla", "tiklayin", "linke gir", "baglantiya", "asagidaki link",
                  "click here", "click the link", "tap the link"),
     "pushes you to click a link", "bir linke tıklamaya yönlendiriyor"),
]

ADVICE_EN = ["Don't click the link and don't reply.",
             "Never share passwords, card details, ID numbers or SMS codes; no real bank, "
             "cargo company or government office asks for them by message.",
             "Check by opening the official app or typing the official address yourself, or "
             "call the number on the back of your card.",
             "If someone close asks for money from a new number, call their old number first."]
ADVICE_TR = ["Linke tıklama, mesaja cevap verme.",
             "Şifre, kart bilgisi, TC kimlik no ve SMS kodunu asla paylaşma; gerçek bir banka, "
             "kargo firması ya da devlet kurumu bunları mesajla istemez.",
             "Kontrol etmek için resmi uygulamayı aç ya da resmi adresi kendin yaz; bankan için "
             "kartının arkasındaki numarayı ara.",
             "Bir yakının yeni bir numaradan para isterse önce eski numarasından ara."]


def fold(s: str) -> str:
    """Lowercase, Turkish-aware, without accents: 'İADE ŞİFRE' -> 'iade sifre'."""
    s = s.replace("İ", "i").replace("I", "ı").lower().replace("ı", "i")
    s = unicodedata.normalize("NFKD", s)
    return "".join(c for c in s if not unicodedata.combining(c))


HOMO = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a",
                      "$": "s"})


def skeleton(label: str) -> str:
    """Normalise look-alike characters: 'z1raatbnk' ~ 'ziraatbnk', 'paypa1' ~ 'paypal'."""
    s = fold(label).translate(HOMO).replace("rn", "m").replace("vv", "w").replace("-", "")
    return s.replace("l", "i")        # l / I / 1 / i confusion


def lev(a: str, b: str, limit: int = 3) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


@dataclass
class UrlInfo:
    url: str
    host: str
    registrable: str
    official_for: Optional[str] = None
    notes: List[Tuple[int, str, str]] = field(default_factory=list)


@dataclass
class PhishResult:
    score: int = 0
    reasons: List[Tuple[int, str, str]] = field(default_factory=list)
    urls: List[UrlInfo] = field(default_factory=list)
    brands: List[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return "scam" if self.score >= 8 else ("suspicious" if self.score >= 4 else "no_signs")

    def add(self, weight: int, en: str, tr: str) -> None:
        if any(r[1] == en for r in self.reasons):
            return
        self.score += weight
        self.reasons.append((weight, en, tr))

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "score": self.score, "brands": self.brands,
                "reasons": [{"weight": w, "en": en, "tr": tr} for w, en, tr in self.reasons],
                "urls": [{"url": u.url, "host": u.host, "domain": u.registrable,
                          "official_for": u.official_for,
                          "notes": [{"weight": w, "en": en, "tr": tr} for w, en, tr in u.notes]}
                         for u in self.urls]}


URL_RX = re.compile(
    r"(?:(?:https?|hxxps?)://[^\s<>\"'()]+)|"
    r"(?<![@\w.-])(?:www\.)?(?:[a-z0-9À-ɏ](?:[a-z0-9À-ɏ-]{0,61}[a-z0-9À-ɏ])?\.)+"
    r"[a-z]{2,24}(?:/[^\s<>\"'()]*)?", re.I)


def extract_urls(text: str) -> List[str]:
    out = []
    for m in URL_RX.finditer(text):
        u = m.group(0).rstrip(".,;:!?)]}'\"")
        low = u.lower()
        if "://" not in low:
            tld = low.split("/")[0].rsplit(".", 1)[-1]
            if tld not in TLDS:
                continue                          # "fatura.pdf", "örn. vb." etc.
        if u not in out:
            out.append(u)
    return out


def registrable(host: str) -> str:
    parts = host.strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def analyse_url(raw: str) -> UrlInfo:
    u = raw if "://" in raw else "http://" + raw
    u = re.sub(r"^hxxp", "http", u, flags=re.I)
    try:
        parts = urlsplit(u)
        netloc = parts.netloc
    except ValueError:
        netloc = ""
        parts = None
    userinfo = "@" in netloc
    host = netloc.rsplit("@", 1)[-1].split(":")[0].lower().strip("[]")
    info = UrlInfo(raw, host, "")
    if not host:
        return info
    try:
        ipaddress.ip_address(host)
        info.registrable = host
        info.notes.append((4, "the link is a bare IP address, not a company website",
                           "link bir şirket sitesi değil, çıplak IP adresi"))
        return info
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode()
    except UnicodeError:
        ascii_host = host
    reg = registrable(ascii_host)
    info.registrable = reg
    for brand, (doms, keys) in BRANDS.items():
        if reg in doms:
            info.official_for = brand
    if userinfo:
        info.notes.append((4, "the address hides the real site after an '@'",
                           "adres asıl siteyi bir '@' işaretinin arkasına gizliyor"))
    if "xn--" in ascii_host or ascii_host != host:
        info.notes.append((5, "uses look-alike international letters (punycode), e.g. a "
                              "Cyrillic 'а' instead of 'a'",
                           "benzer görünen yabancı harfler kullanıyor (punycode), ör. 'a' "
                           "yerine Kiril 'а'"))
    if reg in SHORTENERS:
        info.notes.append((3, f"link shortener ({reg}) hides the real destination",
                           f"link kısaltıcı ({reg}) gerçek adresi gizliyor"))
    tld = reg.rsplit(".", 1)[-1]
    if tld in BAD_TLDS:
        info.notes.append((2, f"cheap domain ending '.{tld}', popular with scammers",
                           f"dolandırıcıların sık kullandığı ucuz alan adı uzantısı '.{tld}'"))
    sub = ascii_host[: -len(reg)].strip(".") if ascii_host.endswith(reg) else ""
    if sub.count(".") >= 3:
        info.notes.append((2, "unusually many sub-domains (hides the real domain at the end)",
                           "alışılmadık sayıda alt alan adı (asıl alan adını sona saklıyor)"))
    if host.count("-") >= 3 or len(host) > 45:
        info.notes.append((1, "long, hyphen-heavy address", "uzun, tirelerle dolu adres"))
    if info.official_for is None:
        label = reg.split(".")[0]
        sk = skeleton(label)
        hit = None
        for brand, (doms, keys) in BRANDS.items():
            if any(k.replace("-", "") in fold(ascii_host).replace("-", "") for k in keys
                   if len(k) >= 4) or (len(sk) >= 4 and any(k == sk for k in keys)):
                hit = (brand, "name")
                break
            for d in doms:
                off = skeleton(d.split(".")[0])
                if len(off) >= 5 and sk != off and lev(sk, off) <= 2:
                    hit = (brand, "lookalike")
                    break
            if hit:
                break
        if hit:
            brand, how = hit
            off = BRANDS[brand][0][0]
            if how == "name":
                info.notes.append((6, f"uses the name '{brand}' but is NOT its official site "
                                      f"({off})",
                                   f"'{brand}' adını kullanıyor ama resmi sitesi DEĞİL ({off})"))
            else:
                info.notes.append((6, f"looks like {off} with letters changed (typosquatting)",
                                   f"{off} adresine harfleri değiştirilerek benzetilmiş "
                                   f"(typosquatting)"))
            info.official_for = None
            info.__dict__["impersonates"] = brand
    if parts is not None and parts.scheme == "http" and "://" in raw and info.official_for is None:
        info.notes.append((1, "not encrypted (http, not https)", "şifresiz bağlantı (https değil)"))
    return info


def analyse_text(text: str, result: Optional[PhishResult] = None) -> PhishResult:
    r = result or PhishResult()
    f = fold(text)
    cats = set()
    # a genuine one-time-code SMS: a code plus "don't share it with anyone"
    otp_notice = bool(re.search(r"(?<!\d)\d{4,8}(?!\d)", f)) and any(
        w in f for w in ("paylasmayin", "kimseyle", "kimse ile", "do not share", "don't share",
                         "never share"))
    for cat, w, keys, en, tr in TEXT_RULES:
        if otp_notice and cat in ("credentials", "authority"):
            continue
        if any(k in f for k in keys):
            cats.add(cat)
            r.add(w, en, tr)
    mentioned = []
    for brand, (doms, keys) in BRANDS.items():
        if any(re.search(rf"(?<![a-z]){re.escape(k)}(?![a-z])", f) for k in keys):
            mentioned.append(brand)
    r.brands = sorted(set(r.brands + mentioned))
    for raw in extract_urls(text):
        ui = analyse_url(raw)
        r.urls.append(ui)
        for w, en, tr in ui.notes:
            r.add(w, f"{ui.host}: {en}", f"{ui.host}: {tr}")
    off_links = [u for u in r.urls if u.official_for is None and u.host]
    claimed = [b for b in mentioned if b not in ("Google",)]
    if claimed and off_links:
        b = claimed[0]
        r.add(5, f"says it's from {b} but the link goes to {off_links[0].registrable}, "
                 f"not {BRANDS[b][0][0]}",
              f"{b} adına yazıyor ama link {BRANDS[b][0][0]} yerine "
              f"{off_links[0].registrable} adresine gidiyor")
    if off_links and cats & {"credentials", "delivery", "threat", "bait"}:
        r.add(2, "pairs a pretext with a link to an unknown site",
              "bir bahaneyi bilinmeyen bir siteye giden linkle birleştiriyor")
    if r.urls and all(u.official_for for u in r.urls) and r.score < 4:
        r.reasons.append((0, "links go to official sites (still be careful)",
                          "linkler resmi sitelere gidiyor (yine de dikkatli ol)"))
    return r


def _domain(addr: str) -> str:
    m = re.search(r"@([\w.-]+)", addr or "")
    return m.group(1).lower() if m else ""


class _Links(object):
    def __init__(self) -> None:
        self.pairs: List[Tuple[str, str]] = []


def _html_links(body: str) -> List[Tuple[str, str]]:
    out = []
    for m in re.finditer(r"<a\s[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", body, re.I | re.S):
        text = re.sub(r"<[^>]+>", "", m.group(2))
        out.append((html.unescape(m.group(1)).strip(), html.unescape(text).strip()))
    return out


def analyse_email(raw: bytes) -> PhishResult:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    r = PhishResult()
    frm = str(msg.get("From", ""))
    disp = frm.split("<")[0].strip().strip('"') if "<" in frm else ""
    from_dom = _domain(frm)
    reply_dom = _domain(str(msg.get("Reply-To", "")))
    if reply_dom and from_dom and registrable(reply_dom) != registrable(from_dom):
        r.add(3, f"replies go to a different domain ({reply_dom}) than the sender ({from_dom})",
              f"cevaplar göndericiden ({from_dom}) farklı bir alan adına ({reply_dom}) gidiyor")
    auth = fold(" ".join(str(v) for v in msg.get_all("Authentication-Results", []) or []))
    for mech, w in (("dmarc", 4), ("spf", 3), ("dkim", 3)):
        if re.search(rf"\b{mech}=(fail|softfail|permerror)", auth):
            r.add(w, f"sender verification failed ({mech.upper()})",
                  f"gönderici doğrulaması başarısız ({mech.upper()})")
    if disp and from_dom:
        fd = fold(disp)
        for brand, (doms, keys) in BRANDS.items():
            if any(k in fd for k in keys) and registrable(from_dom) not in doms:
                r.add(5, f"the sender name says '{brand}' but the address is @{from_dom}",
                      f"gönderen adı '{brand}' diyor ama adres @{from_dom}")
                break
    texts = [f"{msg.get('Subject', '')}\n"]
    for part in msg.walk():
        ctype = part.get_content_type()
        fname = part.get_filename()
        if fname:
            ext = "." + fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
            if ext in RISKY_ATTACH:
                r.add(4 if ext not in (".html", ".htm", ".svg", ".zip") else 3,
                      f"risky attachment '{fname}'", f"riskli ek dosya '{fname}'")
            continue
        if ctype in ("text/plain", "text/html"):
            try:
                body = part.get_content()
            except Exception:
                continue
            if ctype == "text/html":
                for href, text in _html_links(body):
                    hu = analyse_url(href)
                    shown = extract_urls(text)
                    if shown:
                        su = analyse_url(shown[0])
                        if su.registrable and hu.registrable and su.registrable != hu.registrable:
                            r.add(5, f"a link shows '{su.registrable}' but really goes to "
                                     f"'{hu.registrable}'",
                                  f"bir link '{su.registrable}' gösteriyor ama aslında "
                                  f"'{hu.registrable}' adresine gidiyor")
                    texts.append(href)
                body = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", body, flags=re.I | re.S)
                body = html.unescape(re.sub(r"<[^>]+>", " ", body))
            texts.append(body)
    analyse_text("\n".join(texts), r)
    return r


def render(r: PhishResult, lang: str = "en") -> str:
    tr = lang == "tr"
    head = {"scam": ("🚨 VERY LIKELY A SCAM", "🚨 BÜYÜK OLASILIKLA DOLANDIRICILIK"),
            "suspicious": ("⚠️  SUSPICIOUS", "⚠️  ŞÜPHELİ"),
            "no_signs": ("✅ No obvious warning signs (that doesn't prove it's safe)",
                         "✅ Belirgin bir tehlike işareti yok (bu güvenli olduğunu kanıtlamaz)")}
    lines = [head[r.verdict][1 if tr else 0] + f"   ({'puan' if tr else 'score'} {r.score})", ""]
    if r.reasons:
        lines.append("Neden:" if tr else "Why:")
        for w, en, t in sorted(r.reasons, key=lambda x: -x[0]):
            lines.append(f"  • {t if tr else en}")
    if r.urls:
        lines.append("")
        lines.append("Linkler:" if tr else "Links:")
        for u in r.urls:
            tag = (f"resmi: {u.official_for}" if tr else f"official: {u.official_for}") \
                if u.official_for else ("bilinmeyen site" if tr else "unknown site")
            lines.append(f"  - {u.url}  →  {u.registrable or '?'}  ({tag})")
    if r.verdict != "no_signs":
        lines.append("")
        lines.append("Ne yapmalı:" if tr else "What to do:")
        for a in (ADVICE_TR if tr else ADVICE_EN):
            lines.append(f"  → {a}")
    return "\n".join(lines)
