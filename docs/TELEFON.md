# Telefon modu: SMS bombası ve dolandırıcılık mesajı uyarısı

Sentinel Console telefonuna gelen SMS'leri inceleyip üç şey yapar:

1. **SMS bombasını tanır.** Birkaç dakika içinde birçok farklı göndericiden
   doğrulama kodu SMS'i geliyorsa (varsayılan: 5 dakikada en az 3 göndericiden 5
   kod), biri numaranı onlarca sitenin kayıt formuna girmiş demektir. Uyarı
   seni korkutmak için değil, sakinleştirmek için yazılır: ne oluyor, ne
   yapmalı, ne yapmamalı. Sel bitince "✅ SMS bombası bitti" özeti gelir.
2. **Selin içindeki gerçek tehlikeyi ayırır.** SMS bombası bazen bir perdedir:
   saldırgan hesabına girmeye çalışırken bankanın "yeni cihazdan giriş" ya da
   "işlem yapıldı" mesajını yüzlerce kodun arasında kaçırmanı ister. Böyle bir
   banka / e-Devlet / operatör mesajı ayrıca **"🔎 Buna bak"** diye gösterilir.
3. **Her mesajı dolandırıcılık için kontrol eder.** Sahte kargo, e-Devlet / HGS
   cezası, ödül, "numaram değişti", sahte linkler. Gerçek doğrulama kodu
   SMS'leri ("kimseyle paylaşmayınız") dolandırıcılık sayılmaz.

**Gizlilik:**
- Mesajlar sadece senin bilgisayarındaki konsola gider, başka hiçbir yere gitmez.
- Kodlar (4–8 haneli sayılar) kaydedilmeden ve gösterilmeden önce `••••••` ile
  gizlenir. Telefon numaraları ve tutarlar gizlenmez.
- Hiçbir şey diske yazılmaz; konsol kapanınca mesajlar silinir.
- Ev ağında bağlantı şifresizdir (http), bu yüzden bunu sadece kendi Wi-Fi'ında kullan.

---

## 0. Önce dene (telefon gerekmez)

```bash
sentinel-console --open --lang tr --demo-sms
```

Sahte bir telefona 20 servisten kod SMS'i gelir; aralarında bir "Akbank yeni
cihaz girişi" mesajı ve bir sahte kargo SMS'i vardır. Panelde **📱 Telefon**
grubu, "Telefon: gelen SMS'ler" tablosu ve alarmlar belirir. Gerçek SMS
gönderilmez.

## 1. Konsolu başlat ve adresini öğren

```bash
sentinel-console --open --lang tr
```

Konsol açılırken şunları yazar:
```
Anahtar   : AbC123...
Sensörler : --console http://192.168.1.34:8787 ...
```
`192.168.1.34` bilgisayarının ev ağındaki adresidir. Telefon **aynı Wi-Fi'da**
olmalı. Telefonun tarayıcısından `http://192.168.1.34:8787/phone?key=ANAHTAR`
adresini açıp ana ekrana ekle: mesaj kontrol sayfası ve SMS bombası durumu orada.

> Anahtar her açılışta değişir. Sabit kalsın istiyorsan konsolu başlatmadan önce
> `export SENTINEL_KEY=uzun-bir-anahtar` yaz.

## 2. Android: MacroDroid ile otomatik iletme

MacroDroid ücretsiz bir otomasyon uygulamasıdır (Play Store). Kurduktan sonra:

1. **Makro ekle** → **Tetikleyici** → *Telefon / SMS* → **SMS Alındı** →
   *Herhangi bir numara* → *Herhangi bir içerik*. MacroDroid SMS okuma izni ister: ver.
2. **Eylem** → *Bağlantı* → **HTTP İsteği**:
   - Yöntem: **POST**
   - URL: `http://192.168.1.34:8787/api/sms?key=ANAHTAR&device=android`
   - İçerik türü: `text/plain`
   - Gövde: sihirli metin düğmesinden **SMS mesajı**nı seç
   - Başlık (header) ekle: `X-From` = sihirli metinden **SMS numarası / gönderen**
3. Makroyu kaydet. Kendine bir SMS at: panelde "📱 Telefon · android" belirmeli.

> Menü adları MacroDroid sürümüne göre biraz farklı olabilir. Takılırsan ekran
> görüntüsünü at, beraber bakalım. Tasker ya da açık kaynaklı "SMS forwarder"
> uygulamalarıyla da aynı adrese gönderilebilir; konsol JSON, form ya da düz metin
> kabul eder.

## 3. iPhone: Kestirmeler (Shortcuts) otomasyonu

iPhone uygulamaların SMS okumasına izin vermez. Kestirmeler'deki **Mesaj**
otomasyonu ise "şu kelimeyi içeren mesaj gelince" tetiklenebilir. Bunu kod
SMS'lerini saymak için kullanıyoruz:

1. **Kestirmeler** → **Otomasyon** → **+** → **Mesaj**
2. **Mesaj İçeriği**: `kod` → *Hemen Çalıştır* (varsa) → İleri
3. Eylem: **URL İçeriğini Al**
   - URL: `http://192.168.1.34:8787/api/sms?key=ANAHTAR&device=iphone`
   - Yöntem: **POST**, İstek Gövdesi: **Dosya** → **Kestirme Girdisi**
     (Kestirme Girdisi boş gelirse, Gövde olarak elle `doğrulama kodu 000000` yaz.)
4. Aynı otomasyonu `code` ve `şifre` kelimeleri için de oluştur.

Kestirme Girdisi'nin mesajın tam metnini verip vermediği iOS sürümüne göre
değişiyor. Tam metin gelmese bile her kod SMS'i sayılır, yani SMS bombası yine
tespit edilir. Dolandırıcılık kontrolü için şüpheli mesajı kopyalayıp
`/phone` sayfasına yapıştır.

## 4. Gerçek test

Kendi numarana bir SMS bombası testi yaptığında beklenenler:
- İlk 5 kod SMS'i (en az 3 farklı göndericiden) geldiğinde **📱 SMS bombası: sakin ol**
  bildirimi gelmeli: Mac'te sesli bildirim, panelde kırmızı banner, `--telegram`
  açıksa Telegram mesajı.
- Selin ortasında bankandan bir bildirim gelirse **🔎 Buna bak**.
- Son koddan 10 dakika sonra **✅ SMS bombası bitti** özeti.

Eşikler şimdilik sabit. Gerçek testte çok erken ya da geç uyarıyorsa söyle, ona göre ayarlarız.

## Evin dışındayken

Telefon ev ağında değilken konsola ulaşamaz. İleride iki yol var:
- **Tailscale** (ücretsiz): telefon ve bilgisayar her yerden birbirini görür.
- **Bağımsız Android uygulaması:** bilgisayar gerektirmez. Bu, telefon modunun
  sonraki adımı olabilir.
