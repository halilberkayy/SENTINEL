# SENTINEL Kullanım Şartları

SENTINEL'i kurduğunda ya da çalıştırdığında aşağıdakileri kabul etmiş olursun. Bu metin
[LICENSE](../LICENSE) dosyasındaki kullanıcı yükümlülüklerini sade bir dille özetler ve
projenin beklediği çalışma kurallarını ekler. İkisi arasında fark çıkarsa LICENSE geçerlidir.

[English](../TERMS_OF_USE.md)

## 1. Önce yetki

SENTINEL'i yalnızca şu hedeflerde çalıştır:

- sana ait sistemler,
- imzalı iş tanımı (SoW) ve angajman kuralları (RoE) kapsamındaki sistemler,
- bir bug bounty programının kapsam içi saydığı hostlar, o programın kurallarıyla.

Yetkiyi ilk istekten önce yazılı al ve sonuçları sakladığın sürece sakla. SENTINEL'e verdiğin
kapsam (hedef URL, `--scope`, program dosyası, lisanstaki alan adları) bu yetkiden geniş olamaz.

Bunların dışında kalan her şeyi taramak, yoklamak ya da test etmek yasaktır. Çoğu ülkede suçtur
da: Türkiye'de TCK 243/244, ABD'de CFAA, Birleşik Krallık'ta Computer Misuse Act.

## 2. Bug bounty programları

Programın yayımladığı politika yetkinin kendisidir, sınır da odur:

- Programı `sentinel-program add` ile kaydet, politika değişince dosyayı güncelle.
- Hariç tutulan hostları ve zorunlu başlıkları dosyaya ekle. SENTINEL hariç tutulan hostlara
  istek göndermez ve başlıkları her isteğe ekler, ama yalnızca dosyada yazanları bilir.
- Programın hız sınırlarına ve test kısıtlarına uy. İstek hızını (`sentinel` için `--rate-limit`,
  `sentinel-program scan` için `config/scanner_config.json` içindeki `rate_limit`) ve profili buna
  göre seç; program dosyasında olmayan bir kuralı SENTINEL okuyamaz.

## 3. Lisanslı katman

- Aktif test modülleri ve üçüncü parti araç sarmalayıcıları yalnızca sana ya da kurumuna
  verilmiş geçerli bir Ed25519 lisansıyla çalışır.
- Lisans anahtarını paylaşma, satma, alt lisanslama.
- Lisans kontrolünü ya da kapsam kilidini atlatma, yamalama, kapatma.
- İptal edilen ya da süresi dolan lisans bir sonraki kontrolde çalışmaz; ondan önce kullanmayı bırak.

## 4. SENTINEL ne için değil

Webshell yükleme, veri sızdırma, parola kırma, kalıcılık, komuta-kontrol (C2) ve trafik gizleme
projenin kapsamı dışında. SENTINEL'i bunları yapacak şekilde genişletip onun adıyla dağıtma.

## 5. Topladığın veriler

Tarama sonuçları hedefe ait kişisel veri, kimlik bilgisi ve iç adres içerebilir.

- Sonuçlar dışa aktarmadıkça makinende kalır (`output/`). Dışa aktarılan raporları sistem
  sahibinin gizli belgesi gibi koru.
- Harici AI raporlama varsayılan olarak kapalıdır. Yalnızca angajman, temizlenmiş bulguların
  üçüncü taraf bir sağlayıcıya gönderilmesine izin veriyorsa aç.
- Sonuçları angajman şartlarına ve sana uygulanan veri koruma mevzuatına (KVKK, GDPR ya da
  muadili) göre sakla ve sil.

## 6. Bulgular

Bulduğunu, angajmanın ya da programın belirttiği yoldan sistem sahibine veya bug bounty
platformuna bildir. Sana ait olmayan bir sistemle ilgili bulguyu, sahibine düzeltme fırsatı
tanımadan yayımlama; angajman şartları başka bir şey söylemiyorsa.

## 7. Garanti yok

SENTINEL "olduğu gibi" sunulur, hiçbir garanti verilmez. Yetkiyi almak, doğrulamak ve
çalıştırdığın her taramanın sonuçları yalnızca senin sorumluluğundadır (LICENSE §4). Bir bulgu
incelenecek bir kanıttır, kesin hüküm değildir; temiz bir rapor da sistemin güvenli olduğunu
kanıtlamaz.

## 8. Değişiklikler

Bu şartlar sürümler arasında değişebilir. Çalıştırdığın sürümdeki metin geçerlidir; değişiklikler
[CHANGELOG.md](../CHANGELOG.md) dosyasında listelenir.
