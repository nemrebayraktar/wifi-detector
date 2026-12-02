# Kurulum ve test rehberi (Türkçe)

Bu rehber şu düzen için yazıldı:

- **Mac** → Sentinel Console (uyarı ekranı, bildirim + ses, Telegram)
- **Kali Linux (UTM içinde)** → Wi-Fi sensörü, USB Wi-Fi adaptörüyle
- **Windows** (isteğe bağlı) → konsolu tarayıcıdan izler ya da kendi konsolunu çalıştırır

Her şey **Türkçe ve İngilizce**: alarmlar, Telegram mesajları, masaüstü
bildirimleri, rapor, denetim ve panel. Sistem dilin Türkçeyse otomatik Türkçe
olur; değilse `--lang tr` ver (panelde sağ üstte TR/EN düğmesi var).

Sensör sisteminde **kalıcı hiçbir değişiklik yapmaz**: ayar dosyası yazmaz,
servis durdurmaz, adaptörü bulduğu gibi bırakır.

---

## 1. Mac: konsolu kur ve başlat

```bash
git clone https://github.com/nemrebayraktar/wifi-detector.git
cd wifi-detector
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
sentinel-console --open
```

Ekrana şunun gibi bir şey yazar:

```
Dashboard : http://localhost:8787
Key       : Xy7...           <- sensörlerin kullanacağı anahtar
Sensors   : --console http://192.168.1.34:8787 --console-key Xy7...
(UTM 'Shared Network' VMs usually reach this Mac at http://192.168.64.1:8787)
```

- macOS güvenlik duvarı "Python gelen bağlantılara izin versin mi?" diye sorarsa **İzin Ver**.
- Tarayıcıda **🔔 Test**'e bas: Mac'in sağ üstünde ses + bildirim gelmeli.
  Gelmiyorsa: Sistem Ayarları → Bildirimler → **Script Editor** (osascript bildirimleri bu adla gelir) → izin ver.
- **🖥 Masaüstü bildirimi** butonu tarayıcı bildirimlerini de açar.
- Anahtar her açılışta yeni üretilir. Sabit olsun istersen: `export SENTINEL_KEY=istediğin-uzun-bir-anahtar`
  (sadece o terminal için geçerli, kalıcı değil).

### Telegram (isteğe bağlı)

Flood Detector için oluşturduğun botu kullanabilirsin, aynı değişken adları çalışır:

```bash
export FD_TELEGRAM_TOKEN="123456:ABC..."
export FD_TELEGRAM_CHAT_ID="123456789"
sentinel-console --telegram --test
```

Telegram'ı konsolda açınca hem Wi-Fi hem Flood alarmları tek yerden gider;
sensörlerde ayrıca `--telegram` vermene gerek yok.

## 2. Kali (UTM): sensörü kur

```bash
git clone https://github.com/nemrebayraktar/wifi-detector.git
cd wifi-detector
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[live]"
wifi-detector demo            # adaptörsüz dene: tüm saldırılar simüle edilir
```

Kali'den Mac'e erişimi kontrol et (UTM "Shared Network" modunda Mac genelde `192.168.64.1`):

```bash
curl http://192.168.64.1:8787/api/health        # {"ok": true, ...} görmelisin
```

Simülasyonu konsola canlı gönder (Mac'te alarmlar sırayla düşer):

```bash
wifi-detector demo --console http://192.168.64.1:8787 --console-key ANAHTAR --pace 0.3
```

## 3. Canlı izleme

USB adaptörü UTM'de Kali'ye bağla (RT5370 → `wlan0`). İki yol var:

**A) Saldırı araçlarıyla aynı adaptörü paylaşmak (önerilen)**

```bash
sudo airmon-ng start wlan0                    # wlan0mon'u sen oluşturursun
sudo .venv/bin/wifi-detector monitor -i wlan0mon --ssid "AğınınAdı" \
     --console http://192.168.64.1:8787 --console-key ANAHTAR
```

Sensör `wlan0mon`'un modunu ve kanalını **değiştirmez**. Test sırasında
adaptörü ağının kanalına sen ayarladığında sensör de o kanalı dinler.
Sensör, öğrenme bitince ağın farklı bir kanaldaysa uyarır:
`[warn] AğınınAdı is on channel 6, the sensor listens on 1. Use --channel 6.`

**B) Normal modlu `wlan0` ile**

```bash
sudo .venv/bin/wifi-detector monitor -i wlan0 --ssid "AğınınAdı" --console ... --console-key ...
```

Sensör `wlan0`'ı geçici olarak monitor moda alır, ağının kanalını tarayıp bulur,
orada kalır; çıkışta (Ctrl+C dahil) her şeyi eski haline getirir.

İlk **20 saniye öğrenme süresi**: çevredeki gerçek ağlar kaydedilir, bu sürede
alarm verilmez. Sonra kendi test saldırını başlatabilirsin. Konsolda banner
kırmızıya döner, Mac'te ses + bildirim gelir.

Diğer seçenekler:

| | |
|---|---|
| `--channel 6` | bu kanalı dinle |
| `--hop` | tüm kanalları gez (2.4 + adaptör destekliyorsa 5 GHz); daha çok ağ görür ama bazı çerçeveleri kaçırır |
| `--status` | her 5 sn'de bir durum satırı |
| `--report rapor.md` | çıkışta Markdown rapor (dil `--lang` ile) |
| `--lang tr` / `--lang en` | alarm, denetim ve rapor dili |
| `--log-file alarmlar.jsonl` | SIEM için JSON satırları (Wazuh/ELK) |
| `--trust AA:BB:CC:DD:EE:FF` | sonradan eklediğin gerçek bir erişim noktası (mesh vb.) |

Sadece çevredeki ağları notlandırmak için:

```bash
sudo .venv/bin/wifi-detector audit -i wlan0mon --duration 30 --lang tr
```

## 4. Hangi testte ne görmelisin

| Test | Konsolda |
|---|---|
| Deauth | 📡 Deauth saldırısı başladı → bitince ✅ bitti (süre, toplam çerçeve, hedef) |
| Disassociation seli | 🔌 Disassociation seli başladı / bitti |
| Aynı adla sahte AP | 👯 Evil twin (daha zayıf güvenlikse **high**) |
| Bilinen modemin MAC'iyle farklı güvenlik | 🎭 Sahte MAC (BSSID taklidi) |
| Kopar + sahte ağ (twin / sahte MAC / karma / CSA) | ⛓️ **YÜKSEK ÖNCELİK: Saldırı zinciri** (tek alarm) |
| Her ağ adına "evet, o benim" diyen AP | 🎣 Karma / MANA |
| Sahte kanal değiştirme | 🔀 Sahte kanal değiştirme (CSA) |
| Auth/assoc seli | 🌊 Kimlik doğrulama / bağlantı seli |
| Beacon seli | 📶 Beacon seli |

## 5 GHz kart alırsan

Hiçbir şey değiştirmen gerekmiyor. Sensör kanal listesini adaptörün kendisinden
(`iw phy`) okur: `--ssid` ağını 5 GHz'de de bulur, `--hop` 5 GHz kanallarını da
gezer, denetim her ağın bandını gösterir. Monitor modu ve paket enjeksiyonunu
destekleyen bir çipset seç (ör. MediaTek MT7612U / MT7921AU, Atheros AR9271
sadece 2.4 GHz'dir).

Bir şey görünmüyorsa sırasıyla: sensör doğru kanalda mı (`--status` ile beacon
sayısına bak), öğrenme süresi bitti mi, konsol adresi/anahtarı doğru mu
(sensör `[warn] ... delivery failed` yazar).

## 5. Windows'tan izlemek

- **Sadece görmek:** UTM'de Kali ağını **Bridged** yap, konsolu Mac'te çalıştır,
  Windows'tan `http://MAC-IP:8787/?key=ANAHTAR` aç. Tarayıcı bildirimi + ses
  açmak için sayfadaki butonları kullan.
- **Windows'ta yerel bildirim:** konsolu Windows'ta çalıştır (`pip install -e .`
  sonra `sentinel-console`), sensöre Windows'un IP'sini ver. Bildirimler Windows
  10/11 Bildirim Merkezi'ne sesli düşer. Windows Güvenlik Duvarı sorarsa
  **Özel ağlar**'a izin ver.

## 6. Flood Detector'ı aynı ekrana bağla

```bash
sudo flood-detector monitor --console http://192.168.64.1:8787 --console-key ANAHTAR
flood-detector demo --console http://127.0.0.1:8787 --console-key ANAHTAR --pace 0.3   # deneme
```

İki sensör konsolda yan yana görünür; alarm akışında Wi-Fi / Flood filtresi var.
