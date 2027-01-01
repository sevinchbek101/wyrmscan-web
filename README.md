# Wyrmscan Web

Wyrmscan'ning kichik web versiyasi. Buyruqni brauzerda yozasiz, AI agent (Google Gemini) skaner vositalari bilan tekshiradi va o'zbek tilida qisqa javob beradi.

## Imkoniyatlar
- 🔍 `nmap_scan` — ochiq portlar va servislarni aniqlash (nmap)
- ⚡ `rustscan_scan` — tez skan: barcha portlarni RustScan topadi, keyin nmap versiyani aniqlaydi
- 🛰️ `nikto_scan` — saytdagi xato va zaifliklarni tekshirish (Nikto)
- 🧩 `whatweb_scan` — sayt qanday texnologiyada yozilganini aniqlash (WhatWeb)
- 🎚️ Skan turi tugmasi — tez (top 100), eng mashhur 1000 port yoki barcha portlar (to'liq)
- 🛡️ Whitelist — agent faqat `targets.json` dagi saytlarni tekshiradi (web sahifadan qo'shish/o'chirish mumkin)
- 📋 Audit log — barcha harakatlar `audit_log.jsonl` ga yoziladi (maxfiy ma'lumotlar yashiriladi)
- 💬 Jonli chat — agent qadamlari va natijalari sahifada darhol ko'rinadi

## O'rnatish
```bash
git clone <repo-url>
cd wyrmscan-web
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

Kerakli vositalar tizimda o'rnatilgan bo'lishi kerak:
```bash
sudo apt install nmap
# ixtiyoriy vositalar (bo'lmasa ham ilova ishlaydi, faqat o'sha vosita xato beradi)
sudo apt install nikto whatweb
# RustScan: https://github.com/bee-san/RustScan/releases
```

## Sozlash
`.env.example` faylini `.env` ga nusxalab, Gemini API kalitini yozing. Bepul kalit: https://aistudio.google.com
```
GEMINI_API_KEY=sizning_kalitingiz
```
Modelni o'zgartirish (ixtiyoriy): `GEMINI_MODEL=gemini-3.8-flash`

## Ishga tushirish
```bash
./venv/bin/python app.py
```
Brauzerda `http://localhost:3000` ni oching.

## Foydalanish
1. Chap panelda "Ruxsat etilgan targetlar" ro'yxatiga saytni qo'shing (masalan `example.com` yoki `localhost:8080`).
2. Chatga buyruq yozing yoki "Skan turi" tugmasidan skan chuqurligini tanlang:
   - **Tez skan** — eng mashhur 100 port
   - **To'liqroq** — eng mashhur 1000 port
   - **Barcha portlar** — 1-65535 to'liq tekshiruv
3. Agent mos vositani tanlaydi va qisqa javob beradi:
   - `nmap` yoki `rustscan` — ochiq portlar va har bir port orqali nima qilish mumkinligi;
   - `nikto` — topilgan xato va zaifliklar;
   - `whatweb` — sayt texnologiyalari.
4. Qaysi vosita o'rnatilmagan bo'lsa, yuqoridagi badge'da `yo'q` deb ko'rinadi.

## Eslatma
⚠️ **Faqat ruxsat berilgan saytlarni tekshiring. Ruxsatsiz skanerlash qonunga zid.**
Bepul Gemini tarifida Google so'rovlarni mahsulotini yaxshilash uchun ishlatishi mumkin. Maxfiy mijoz ma'lumotlari uchun ishlatmang.

## Litsenziya
MIT
