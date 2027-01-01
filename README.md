# Wyrmscan Web

Wyrmscan'ning kichik web versiyasi. Buyruqni brauzerda yozasiz, AI agent (Google Gemini 3.5) skaner vositalari bilan tekshiradi va o'zbek tilida qisqa javob beradi.

## Imkoniyatlar
- 🔍 `nmap_scan` — ochiq portlar va servislarni aniqlash (nmap)
- ⚡ `rustscan_scan` — tez skan: barcha portlarni RustScan topadi, keyin nmap versiyani aniqlaydi
- 🕵️ `nikto_scan` — saytdagi xato va zaifliklarni tekshirish (Nikto)
- 🧩 `whatweb_scan` — sayt qanday texnologiyada yozilganini aniqlash (WhatWeb)
- 📦 Avtomatik o'rnatish — vosita bo'lmasa, ilova o'zi o'rnatadi (apt yoki RustScan binari)
- 🤖 AI tuzatish — o'rnatishda muammo bo'lsa, Gemini yechim topib qayta o'rnatadi
- 🔑 Parol so'rash — ishga tushganda kompyuter paroli so'raladi (parol faqat xotirada turadi)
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

Kerakli Python paketlarini o'rnating, qolgan vositalarni (nmap, RustScan, Nikto, WhatWeb) ilova ishga tushganda o'zi o'rnatadi:
```bash
sudo apt install nmap
# ixtiyoriy vositalar (bo'lmasa ham ilova ishlaydi, faqat o'sha vosita xato beradi)
sudo apt install nikto whatweb
# RustScan: https://github.com/bee-san/RustScan/releases
```

Agar biror vosita topilmasa, ilova uni avtomatik o'rnatishga urinadi: `apt-get` bilan, RustScan'ni GitHub relizidan `bin/rustscan` ga yuklab oladi. O'rnatishda muammo bo'lsa, Gemini xatoni o'qib tuzatish buyruqlarini bajaradi.

## Sozlash
`.env.example` faylini `.env` ga nusxalab, Gemini API kalitini yozing. Bepul kalit: https://aistudio.google.com
```
GEMINI_API_KEY=sizning_kalitingiz
```
Modelni o'zgartirish (ixtiyoriy): `GEMINI_MODEL=gemini-3.5-flash` (standart model: `gemini-3.5-flash`)

## Ishga tushirish
```bash
./venv/bin/python app.py
```
Ishga tushganda ilova kompyuter parolini so'raydi (dasturlarni o'rnatish uchun sudo kerak bo'ladi). Parol faqat xotirada turadi va logga yozilmaydi. Keyin brauzerda `http://localhost:3000` ni oching.
Agar terminal bo'lmasa (masalan `nohup` bilan), parol so'ralmaydi va o'rnatish `sudo -n` bilan urinadi.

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
4. Vosita mavjud bo'lmasa, ilova uni o'zi o'rnatadi. Agar o'rnatish muvaffaqiyatsiz bo'lsa, badge'da `yo'q` deb ko'rinadi va sabab tool kartochkasida yoziladi.
5. Agar Gemini skanerlash so'rovini rad etsa (masalan "bajara olmayman" deb javob bersa), ilova nishon whitelist'da ekanini va ruxsat borligini eslatib, so'rovni bir marta qayta yuboradi.

## Eslatma
⚠️ **Faqat ruxsat berilgan saytlarni tekshiring. Ruxsatsiz skanerlash qonunga zid.**
Bepul Gemini tarifida Google so'rovlarni mahsulotini yaxshilash uchun ishlatishi mumkin. Maxfiy mijoz ma'lumotlari uchun ishlatmang.

## Litsenziya
MIT
