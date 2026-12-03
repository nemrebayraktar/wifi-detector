"""Phone mode: SMS bombing detection and scam-message checks.

The phone forwards each incoming SMS to the console (Android: MacroDroid /
Tasker "SMS received -> HTTP request"; iPhone: a Shortcuts automation), see
docs/TELEFON.md. The console then:

  * recognises an SMS bomb: many verification-code SMS from many different
    senders in a few minutes (someone typed your number into lots of sign-up
    forms). The codes themselves are harmless;
  * watches for the real danger hiding in the flood: a bank / e-Devlet
    transaction or login message arriving during the bombing, which can mean
    someone is trying to get into an account while you're distracted;
  * checks every message for scam signs (fake cargo, fines, prizes, links).

Alerts are written to calm people down, not scare them: what is happening,
what to do, what not to do. Codes are masked before anything is stored or
shown, and nothing is written to disk.
"""

from __future__ import annotations

import re
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Tuple

from .phish import BRANDS, analyse_text, fold

CODE_RX = re.compile(r"(?<![\d.,])\d{4,8}(?![\d.,]*\s*(tl|try|₺|usd|eur|\$))", re.I)
PHONE_RX = re.compile(r"(?:\+?\d{1,3}[\s-]?)?\(?0?\d{3}\)?[\s-]\d{3}[\s-]?\d{2}[\s-]?\d{2}")
OTP_WORDS = ("kod", "code", "sifre", "dogrulama", "onay", "verification", "otp", "pin",
             "giris", "tek kullanimlik", "aktivasyon", "activation", "passcode")
# messages that matter even (especially) during a flood
BANKS = {b for b in BRANDS if any(x in b for x in ("Bank", "Garanti", "Akbank", "Yapı", "QNB",
                                                   "Enpara", "Papara", "Ziraat", "Halk",
                                                   "Vakıf", "İş"))} | {"e-Devlet", "PTT"}
IMPORTANT_WORDS = ("islem", "harcama", "tutar", "eft", "havale", "fast", "para transferi",
                   "giris yapildi", "yeni cihaz", "sifre degisti", "sifreniz degis",
                   "kartiniz", "odeme", "cekim", "transaction", "login", "new device",
                   "password changed", "e-devlet", "mobil imza", "hat tasima",
                   "sim kart", "numara tasima")


def mask_codes(text: str) -> str:
    """'Doğrulama kodunuz 482913' -> 'Doğrulama kodunuz ••••••' (phone numbers kept)."""
    phones = []

    def keep(m):
        phones.append(m.group(0))
        return f"\x00{len(phones) - 1}\x00"
    tmp = PHONE_RX.sub(keep, text)
    tmp = CODE_RX.sub(lambda m: "•" * len(m.group(0)), tmp)
    return re.sub("\x00(\\d+)\x00", lambda m: phones[int(m.group(1))], tmp)


def is_otp(text: str) -> bool:
    f = fold(text)
    return bool(CODE_RX.search(PHONE_RX.sub(" ", text))) and any(w in f for w in OTP_WORDS)


def brand_of(sender: str, text: str) -> Optional[str]:
    f = fold(f"{sender} {text}")
    for brand, (doms, keys) in BRANDS.items():
        if any(re.search(rf"(?<![a-z]){re.escape(k)}(?![a-z])", f) for k in keys):
            return brand
    return None


def is_important(sender: str, text: str) -> Optional[str]:
    """Bank / e-Devlet / operator messages about money, logins or your SIM."""
    f = fold(text)
    b = brand_of(sender, text)
    if any(w in f for w in IMPORTANT_WORDS) and (b in BANKS or b in ("Turkcell", "Vodafone",
                                                                    "Türk Telekom") or
                                                 "hat" in f or "sim" in f):
        return b or "?"
    return None


@dataclass
class Bomb:
    started: float
    last: float
    count: int = 0
    senders: Dict[str, int] = field(default_factory=dict)
    important: int = 0


class PhoneWatch:
    """Per-device SMS analysis. Returns Sentinel v1 alerts (EN + TR text)."""

    def __init__(self, threshold: int = 5, min_senders: int = 3, window: float = 300.0,
                 quiet: float = 600.0) -> None:
        self.threshold = threshold
        self.min_senders = min_senders
        self.window = window
        self.quiet = quiet
        self.recent: Dict[str, Deque[Tuple[float, str]]] = {}
        self.bombs: Dict[str, Bomb] = {}
        self.messages: Deque[dict] = deque(maxlen=200)

    # ------------------------------------------------------------------ #
    def _alert(self, device: str, kind: str, state: str, severity: str, ts: float,
               title: Tuple[str, str], text: Tuple[str, str], details: dict) -> dict:
        labels = {"sms_bomb": ("SMS bombing", "SMS bombası"),
                  "sms_important": ("Important SMS during the flood", "Sel içinde önemli SMS"),
                  "sms_scam": ("Scam message", "Dolandırıcılık mesajı")}
        return {"v": 1, "type": "alert", "sensor": "phone", "host": device, "kind": kind,
                "label": labels[kind][0], "label_tr": labels[kind][1], "state": state,
                "severity": severity, "ts": ts, "title": title[0], "title_tr": title[1],
                "text": text[0], "text_tr": text[1], "details": details}

    def add(self, device: str, sender: str, text: str, ts: Optional[float] = None) -> List[dict]:
        ts = ts or time.time()
        sender = (sender or "?").strip()[:60]
        out: List[dict] = []
        otp = is_otp(text)
        imp = is_important(sender, text)
        verdict = analyse_text(text)
        self.messages.append({"device": device, "from": sender, "ts": ts,
                              "text": mask_codes(text)[:400], "otp": otp,
                              "important": bool(imp), "verdict": verdict.verdict})

        q = self.recent.setdefault(device, deque())
        if otp:
            q.append((ts, sender))
        while q and ts - q[0][0] > self.window:
            q.popleft()
        bomb = self.bombs.get(device)
        senders = {s for _, s in q}
        if bomb is None and len(q) >= self.threshold and len(senders) >= self.min_senders:
            bomb = self.bombs[device] = Bomb(q[0][0], ts)
            for _, s in q:
                bomb.senders[s] = bomb.senders.get(s, 0) + 1
            bomb.count = len(q)
            mins = max(1, round((ts - q[0][0]) / 60))
            out.append(self._alert(
                device, "sms_bomb", "start", "high", ts,
                ("📱 SMS bombing: stay calm", "📱 SMS bombası: sakin ol"),
                (f"What's happening: {len(q)} verification-code SMS from {len(senders)} "
                 f"different senders in about {mins} min. Someone typed your number into many "
                 f"websites' sign-up forms. These codes alone can't hurt you. "
                 f"Do: put the phone on silent; it usually stops within an hour. "
                 f"Don't: share any code, click any link, or answer calls claiming to be "
                 f"'support'. Watch for: bank or e-Devlet messages about a transaction or login "
                 f"you didn't make; they're shown separately.",
                 f"Ne oluyor: yaklaşık {mins} dakikada {len(senders)} farklı göndericiden "
                 f"{len(q)} doğrulama kodu SMS'i geldi. Biri numaranı birçok sitenin kayıt "
                 f"formuna girmiş. Bu kodlar tek başına sana zarar veremez. "
                 f"Yap: telefonu sessize al; genelde bir saat içinde biter. "
                 f"Yapma: hiçbir kodu paylaşma, linke tıklama, 'destek' diye arayanlara "
                 f"cevap verme. Dikkat et: senin yapmadığın bir işlem ya da giriş hakkında "
                 f"banka veya e-Devlet mesajı gelirse ayrıca gösterilecek."),
                {"count": len(q), "senders": sorted(senders)[:10]}))
        elif bomb is not None and otp:
            bomb.count += 1
            bomb.last = ts
            bomb.senders[sender] = bomb.senders.get(sender, 0) + 1

        if bomb is not None and imp:
            bomb.important += 1
            out.append(self._alert(
                device, "sms_important", "event", "high", ts,
                (f"🔎 Check this one: {imp} message during the SMS flood",
                 f"🔎 Buna bak: SMS seli sırasında {imp} mesajı"),
                (f"From {sender}: \"{mask_codes(text)[:160]}\". If you didn't do this "
                 f"transaction or login, call {imp} from the number on its official site or "
                 f"your card, not from a number in a message. If it was you, ignore this.",
                 f"Gönderen {sender}: \"{mask_codes(text)[:160]}\". Bu işlemi ya da girişi sen "
                 f"yapmadıysan {imp}'yı resmi sitesindeki ya da kartının arkasındaki numaradan "
                 f"ara, mesajdaki numaradan değil. Sen yaptıysan önemsemeyebilirsin."),
                {"from": sender, "brand": imp}))

        if verdict.verdict in ("scam", "suspicious") and not otp:
            reasons_en = "; ".join(r[1] for r in sorted(verdict.reasons, key=lambda r: -r[0])[:3])
            reasons_tr = "; ".join(r[2] for r in sorted(verdict.reasons, key=lambda r: -r[0])[:3])
            scam = verdict.verdict == "scam"
            out.append(self._alert(
                device, "sms_scam", "event", "high" if scam else "medium", ts,
                ((f"🎣 Likely a scam message from {sender}" if scam else
                  f"⚠️ Suspicious message from {sender}"),
                 (f"🎣 {sender} mesajı büyük olasılıkla dolandırıcılık" if scam else
                  f"⚠️ {sender} mesajı şüpheli")),
                (f"\"{mask_codes(text)[:140]}\". Why: {reasons_en}. Stay calm: nothing happens "
                 f"unless you click the link or share information. Delete it; if in doubt, "
                 f"open the official app yourself.",
                 f"\"{mask_codes(text)[:140]}\". Neden: {reasons_tr}. Sakin ol: linke "
                 f"tıklamadıkça ya da bilgi vermedikçe hiçbir şey olmaz. Mesajı sil; emin "
                 f"değilsen resmi uygulamayı kendin aç."),
                {"from": sender, "score": verdict.score}))
        return out

    def tick(self, now: Optional[float] = None) -> List[dict]:
        """Close floods that have gone quiet."""
        now = now or time.time()
        out = []
        for device, b in list(self.bombs.items()):
            if now - b.last >= self.quiet:
                dur = max(1, round((b.last - b.started) / 60))
                top = ", ".join(s for s, _ in sorted(b.senders.items(), key=lambda kv: -kv[1])[:5])
                out.append(self._alert(
                    device, "sms_bomb", "end", "medium", now,
                    ("✅ SMS bombing is over", "✅ SMS bombası bitti"),
                    (f"{b.count} code SMS in about {dur} min, from {len(b.senders)} senders "
                     f"(e.g. {top}). {b.important} important message(s) were flagged. You can "
                     f"delete the code messages. If it keeps happening, tell your operator.",
                     f"Yaklaşık {dur} dakikada {len(b.senders)} göndericiden {b.count} kod "
                     f"SMS'i (ör. {top}). {b.important} önemli mesaj işaretlendi. Kod "
                     f"mesajlarını silebilirsin. Tekrarlarsa operatörüne bildir."),
                    {"count": b.count, "senders": len(b.senders), "important": b.important}))
                del self.bombs[device]
        return out

    def state(self) -> dict:
        return {"bombs": {d: {"started": b.started, "count": b.count,
                              "senders": len(b.senders), "important": b.important}
                          for d, b in self.bombs.items()},
                "messages": list(self.messages)[-60:]}


def demo_flood(device: str = "demo-phone", start: Optional[float] = None) -> List[Tuple[str, str, float]]:
    """A simulated SMS bomb (no real SMS is sent anywhere): code messages from
    many services, one real bank login alert in the middle, one fake cargo SMS."""
    t = start or time.time()
    services = ["Getir", "Yemeksepeti", "Trendyol", "Hepsiburada", "Migros", "BiTaksi",
                "Martı", "Papara", "Instagram", "Twitter", "Sahibinden", "Letgo", "Dolap",
                "Amazon", "Uber", "Bolt", "Turkcell", "LCWaikiki", "Boyner", "D&R"]
    msgs: List[Tuple[str, str, float]] = []
    import random
    rnd = random.Random(42)
    for i, s in enumerate(services):
        code = rnd.randint(100000, 999999)
        msgs.append((s, f"{s} dogrulama kodunuz: {code}. Bu kodu kimseyle paylasmayin.",
                     t + i * 6))
        if i == 9:
            msgs.append(("AKBANK", "Akbank Mobil'e yeni bir cihazdan giris yapildi. Siz "
                                   "degilseniz 0850 222 25 25'i arayin.", t + i * 6 + 3))
        if i == 14:
            msgs.append(("PTT-KARGO", "Kargonuz adres bilginiz eksik oldugu icin teslim "
                                      "edilemedi: ptt-kargo-tr.xyz/a8f", t + i * 6 + 2))
    return msgs
