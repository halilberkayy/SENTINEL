# SENTINEL

**Yetkili güvenlik değerlendirmeleri ve kurumsal savunma operasyonları için kapsam-kilitli Red + Blue güvenlik platformu.** Tüm istekleri yalnızca izinli kapsamda tutar; **20 ücretsiz savunma modülü + tam Blue Team Workbench** ile **Ed25519 kriptografik lisans korumalı 32 aktif test modülünü** tek bir Web Konsol, CLI ve REST API altında birleştirir.

[English README](../README.md) · [2026 Yönetici & Lisanslama Rehberi (PDF)](SENTINEL_Kullanim_ve_Lisans_Rehberi_2026.pdf)

> ⚠️ **ZORUNLU YASAL VE ETİK UYARI:** Bu yazılımı **YALNIZCA** mülkiyeti size ait sistemlerde, yazılı yetki belgesi (SoW/RoE) bulunan kurumsal sızma testlerinde veya geçerli bug bounty kapsamları dahilinde kullanın. İzinsiz tarama ve aktif testler TCK 243/244 ve uluslararası siber suç mevzuatı kapsamında suçtur. Aktif/ofansif modüller yalnızca yetkili siber güvenlik uzmanlarına verilen Ed25519 imzalı lisans ile çalışır.

![SENTINEL 2026 Ana Operasyon Merkezi](images/web-interface.png)

---

## Öne Çıkan Özellikler (2026 Sürümü)

- **Ed25519 Çift Katmanlı Lisanslama (`sentinel-license`):**
  - **20 Savunma & Pasif Modül + Blue Team Workbench** lisanssız ve ücretsiz çalışır.
  - **32 Aktif/Ofansif Modül ve 3. Parti Araçlar** (`nmap`, `nuclei`, `ffuf`, `gobuster`, `nikto`) yalnızca yönetici tarafından imzalanmış `SENTINEL-LIC-V1` token'ı ile çalışır (süre, domain kapsam kilidi ve iptal listesi destekli).
- **8 Otonom Kurumsal Playbook (`sentinel-playbook`):** Kurumsal dış yüzey, 2026 AI/LLM, uyumluluk ön denetimi, API, web sızma testi, altyapı/3. parti zinciri ve FinTech/E-Ticaret senaryolarını aşama aşama tek tıkla yürütür.
- **2026 Tehdit İstihbaratı & Standartlar:** Canlı **CISA KEV (BOD 26-04)** eşleştirici, **OWASP Web Top 10:2025**, **OWASP LLM/GenAI Top 10:2025**, pasif `ai_surface_scanner` ve konsol içi **MITRE ATT&CK Kapsam Matrisi**.
- **Blue Team Workbench (Ücretsiz):** Aktif Hardening (SRI, CAA, HTTPS Redirect, `security.txt`), Python AST Taint SAST + Secret + Dockerfile/K8s/Terraform IaC denetimi, Apache/Nginx Erişim Logu Tehdit Analizörü, Sigma SIEM / ModSecurity WAF / Nginx Kural Üreticisi, **SHA-256 Değiştirilemez Kanıt Kasası** ve Bağımsız Yanlış-Pozitif Critic.
- **Regresyon Diff & Raporlama:** İki taramayı karşılaştırma (`/api/scans/diff/{a}/{b}`) ve tek tıkla `JSON`, `SARIF`, `Markdown`, `HTML` dışa aktarım.

![SENTINEL Otonom Kurumsal Playbooklar](images/playbooks.png)

---

## Hızlı Başlangıç

```bash
git clone https://github.com/halilberkayy/SENTINEL.git
cd SENTINEL
pip install -e .

# Web Konsolu başlat (http://127.0.0.1:8000)
python3 web_app.py

# Admin kurulumu (Ed25519 anahtar çifti + yerel Enterprise lisans)
sentinel-license admin-init --holder "Ad Soyad" --email "admin@firma.com"

# X kişisine domain kapsamına kilitli lisans üret
sentinel-license issue \
  --holder "Yetkili Uzman" \
  --email "uzman@firma.com" \
  --days 90 \
  --domain "hedef.com" --domain "*.hedef.com"

# Otonom playbookları listele ve çalıştır
sentinel-playbook list
sentinel-playbook run corporate_perimeter_audit -u https://hedef.com
```

**Tasarımı gereği kapsam dışı:** webshell yükleme, veri sızdırma, parola kırma, kalıcılık, C2 ve istemciyi gizleyen trafik. SENTINEL tespit eder, doğrular ve raporlar; silah haline getirmez.

## Lisans

[SENTINEL Çift Katmanlı Kaynak-Açık & Ticari Lisans](../LICENSE) © 2024–2026 Halil Berkay Şahin. Tüm Hakları Saklıdır.
